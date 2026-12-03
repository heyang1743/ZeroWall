#include "netdownloader.h"

#include <QHostAddress>
#include <QLoggingCategory>
#include <QNetworkAccessManager>
#include <QNetworkProxyFactory>
#include <QNetworkRequest>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QUrl>

#include <fort_version.h>

#include <engine/security/securitymanager.h>
#include <util/ioc/ioccontainer.h>

namespace {

const QLoggingCategory LC("util.net.downloader");

inline constexpr int DownloadTimeout = 60 * 1000; // 1 minute
inline constexpr int DownloadMaxSize = 32 * 1024 * 1024;

bool isPrivateOrReservedAddress(const QHostAddress &addr)
{
    if (addr.isNull() || addr.isLoopback() || addr.isLinkLocal() || addr.isMulticast()
            || addr.isBroadcast()) {
        return true;
    }

    bool okV4 = false;
    const quint32 ip4 = addr.toIPv4Address(&okV4);
    if (okV4) {
        const quint8 a = quint8((ip4 >> 24) & 0xFF);
        const quint8 b = quint8((ip4 >> 16) & 0xFF);
        if (a == 0 || a == 10 || a == 127)
            return true;
        if (a == 100 && (b >= 64 && b <= 127)) // CGNAT 100.64.0.0/10
            return true;
        if (a == 169 && b == 254) // Link-local / Cloud metadata 169.254.0.0/16
            return true;
        if (a == 172 && (b >= 16 && b <= 31)) // RFC1918 172.16.0.0/12
            return true;
        if (a == 192 && b == 168) // RFC1918 192.168.0.0/16
            return true;
        if (a >= 224) // Multicast / Reserved
            return true;
        return false;
    }

    if (addr.protocol() == QAbstractSocket::IPv6Protocol) {
        const Q_IPV6ADDR v6 = addr.toIPv6Address();
        // :: (unspecified), fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
        bool allZero = true;
        for (int i = 0; i < 16; ++i) {
            if (v6[i] != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero)
            return true;
        if ((v6[0] & 0xFE) == 0xFC) // fc00::/7 ULA
            return true;
        if (v6[0] == 0xFE && (v6[1] & 0xC0) == 0x80) // fe80::/10
            return true;
        if (v6[0] == 0xFF) // multicast
            return true;
    }
    return false;
}

}

bool NetDownloader::isSafeRemoteUrl(const QUrl &url, QString *reasonOut)
{
    if (!url.isValid()) {
        if (reasonOut)
            *reasonOut = QStringLiteral("Invalid URL");
        return false;
    }
    if (url.scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) != 0) {
        if (reasonOut)
            *reasonOut = QStringLiteral("Only HTTPS URLs are permitted (rejected scheme: %1)")
                                 .arg(url.scheme());
        return false;
    }
    if (!url.userInfo().isEmpty()) {
        if (reasonOut)
            *reasonOut = QStringLiteral("URLs containing credentials/userinfo are rejected");
        return false;
    }

    const QString host = url.host().trimmed().toLower();
    if (host.isEmpty() || host == QLatin1String("localhost")
            || host.endsWith(QLatin1String(".localhost"))
            || host.endsWith(QLatin1String(".local"))
            || host.endsWith(QLatin1String(".internal"))) {
        if (reasonOut)
            *reasonOut = QStringLiteral("Local/internal hostname rejected (anti-SSRF)");
        return false;
    }

    QHostAddress addr;
    if (addr.setAddress(host) && isPrivateOrReservedAddress(addr)) {
        if (reasonOut)
            *reasonOut = QStringLiteral("Private/loopback/reserved IP rejected (anti-SSRF)");
        return false;
    }

    return true;
}

void NetDownloader::applyHardenedTls(QNetworkRequest &request)
{
    QSslConfiguration sslCfg = QSslConfiguration::defaultConfiguration();
    sslCfg.setProtocol(QSsl::TlsV1_2OrLater);
    sslCfg.setPeerVerifyMode(QSslSocket::VerifyPeer);
    request.setSslConfiguration(sslCfg);
}

NetDownloader::NetDownloader(QObject *parent) :
    QObject(parent), m_manager(new QNetworkAccessManager(this))
{
    QNetworkProxyFactory::setUseSystemConfiguration(true);
    m_downloadTimer.setInterval(DownloadTimeout);

    connect(&m_downloadTimer, &QTimer::timeout, this, [&] {
        qCDebug(LC) << "Error: Download timed out";

        finish();
    });
}

void NetDownloader::setStarted(bool v)
{
    if (m_started != v) {
        m_started = v;
        emit startedChanged(v);
    }
}

QByteArray NetDownloader::takeBuffer()
{
    QByteArray buf;
    m_buffer.swap(buf);
    return buf;
}

void NetDownloader::start()
{
    const QUrl targetUrl(url());
    QString urlErr;
    if (!isSafeRemoteUrl(targetUrl, &urlErr)) {
        qCWarning(LC) << "Rejected unsafe download URL:" << url() << "-" << urlErr;
        if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
            sm->recordAudit(QStringLiteral("warn"), QStringLiteral("NET_DOWNLOAD"),
                    QStringLiteral("NetDownloader"),
                    QStringLiteral("Blocked unsafe download URL (%1): %2")
                            .arg(targetUrl.host(), urlErr));
        }
        emit finished(QByteArray(), false);
        return;
    }

    qCDebug(LC) << "Fetch:" << url() << data();

    setStarted(true);
    setAborted(false);

    m_buffer.clear();

    m_downloadTimer.start();

    QNetworkRequest request(targetUrl);
    applyHardenedTls(request);
    request.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    if (!m_data.isEmpty()) {
        request.setHeader(QNetworkRequest::ContentTypeHeader, "application/x-www-form-urlencoded");
        m_reply = m_manager->post(request, data());
    } else {
        m_reply = m_manager->get(request);
    }

    connect(m_reply, &QNetworkReply::redirected, this, [this](const QUrl &redirectUrl) {
        QString redirErr;
        if (!isSafeRemoteUrl(redirectUrl, &redirErr)) {
            qCWarning(LC) << "Blocked unsafe redirect to" << redirectUrl << "-" << redirErr;
            if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
                sm->recordAudit(QStringLiteral("critical"), QStringLiteral("NET_DOWNLOAD"),
                        QStringLiteral("NetDownloader"),
                        QStringLiteral("Blocked unsafe redirect (%1): %2")
                                .arg(redirectUrl.host(), redirErr));
            }
            finish(false);
        }
    });
    connect(m_reply, &QNetworkReply::downloadProgress, this, &NetDownloader::onDownloadProgress);
    connect(m_reply, &QNetworkReply::finished, this, &NetDownloader::onFinished);
    connect(m_reply, &QNetworkReply::errorOccurred, this, &NetDownloader::onErrorOccurred);
    connect(m_reply, &QNetworkReply::sslErrors, this, &NetDownloader::onSslErrors);
}

void NetDownloader::finish(bool success)
{
    if (!started() || aborted())
        return;

    setStarted(false);
    setAborted(true);

    m_downloadTimer.stop();

    if (m_reply) {
        m_reply->abort();
        m_reply->close();

        m_reply->deleteLater();
        m_reply = nullptr;
    }

    emit finished(takeBuffer(), success);
}

void NetDownloader::onDownloadProgress(qint64 bytesReceived, qint64 /*bytesTotal*/)
{
    if (m_aborted || bytesReceived == 0)
        return;

    const QByteArray data = m_reply->read(DownloadMaxSize - m_buffer.size());

    m_buffer.append(data);

    const int bufferSize = m_buffer.size();
    if (bufferSize < DownloadMaxSize) {
        emit dataReceived(bufferSize);
    } else {
        qCWarning(LC) << "Error: Too big file";
        finish();
    }
}

void NetDownloader::onFinished()
{
    if (m_reply && m_buffer.size() < DownloadMaxSize) {
        const QByteArray remaining = m_reply->read(DownloadMaxSize - m_buffer.size());
        if (!remaining.isEmpty()) {
            m_buffer.append(remaining);
        }
    }

    const bool success = (m_reply && m_reply->error() == QNetworkReply::NoError);
    if (!success && m_reply) {
        qCWarning(LC) << "Download failed for" << url() << ":" << m_reply->errorString();
    } else if (success) {
        qCInfo(LC) << "Downloaded" << m_buffer.size() << "bytes from" << url();
    }

    finish(success && !m_buffer.isEmpty());
}

void NetDownloader::onErrorOccurred(QNetworkReply::NetworkError error)
{
    if (m_aborted)
        return;

    qCWarning(LC) << "Error:" << error << m_reply->errorString();

    finish();
}

void NetDownloader::onSslErrors(const QList<QSslError> &errors)
{
    if (m_aborted)
        return;

    QStringList errMsgs;
    for (const QSslError &error : errors) {
        qCWarning(LC) << "SSL Error (fail-closed):" << error.errorString();
        errMsgs.append(error.errorString());
    }

    if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
        sm->recordAudit(QStringLiteral("critical"), QStringLiteral("TLS_ERROR"),
                QStringLiteral("NetDownloader"),
                QStringLiteral("Aborted download from %1 due to TLS verification failure: %2")
                        .arg(QUrl(url()).host(), errMsgs.join(QStringLiteral("; "))));
    }

    // Strictly fail-closed: never ignore TLS certificate errors
    finish(false);
}
