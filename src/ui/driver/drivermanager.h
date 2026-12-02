#ifndef DRIVERMANAGER_H
#define DRIVERMANAGER_H

#include <QByteArray>
#include <QObject>
#include <QTimer>
#include <QVector>

#include <memory>

#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

class QosPolicyManager;
class TelemetryManager;
class WfpBackend;
class WinFwBackend;
struct WfpTempAllow;

class DriverManager : public QObject, public IocService
{
    Q_OBJECT

public:
    explicit DriverManager(QObject *parent = nullptr, bool useEngine = true);
    ~DriverManager() override;
    CLASS_DELETE_COPY_MOVE(DriverManager)

    WfpBackend *wfpBackend() const { return m_wfpBackend.get(); }

    quint32 errorCode() const { return m_errorCode; }
    QString errorMessage() const;
    bool isDeviceError() const;

    virtual bool isDeviceOpened() const;

    void setUp() override;
    void tearDown() override;

signals:
    void errorCodeChanged();
    void isDeviceOpenedChanged();

public slots:
    virtual bool openDevice();
    virtual bool closeDevice();

    bool validate(QByteArray &buf);

    bool writeServices(QByteArray &buf);
    bool writeConf(QByteArray &buf, bool onlyFlags = false);
    bool writeApp(QByteArray &buf, bool remove = false);
    bool writeZones(QByteArray &buf, bool onlyFlags = false);
    bool writeHostIps(QByteArray &buf);
    bool writeRules(QByteArray &buf, bool onlyFlags = false);
    bool writeGroups(QByteArray &buf, bool onlyFlags = false);
    bool writeSpeedLimits(QByteArray &buf, bool onlyFlags = false);
    bool writePeriods(QByteArray &buf);

    bool blockPendingFlows(const QVector<quint64> &flowIds);
    bool allowPendingFlows(const QVector<quint64> &flowIds);
    bool allowPendingFlow(const WfpTempAllow &allow);
    bool reauthPendingFlows(const QVector<quint64> &flowIds);
    bool allowProcess(quint32 processId, quint32 seconds);

    bool setWinFirewallEnabled(bool enabled);
    bool syncNetworkPolicies();

    virtual bool readSpeedLimitStatus(QByteArray &buf);

protected:
    void setErrorCode(quint32 v);

private:
    void setOpened(bool opened);
    void updateBackendError(bool ok);

private:
    bool m_useEngine : 1 = true;
    bool m_isOpened : 1 = false;

    quint32 m_errorCode = 0;

    std::unique_ptr<WfpBackend> m_wfpBackend;
    std::unique_ptr<WinFwBackend> m_winFwBackend;
    std::unique_ptr<QosPolicyManager> m_qosManager;
    std::unique_ptr<TelemetryManager> m_telemetry;
    QTimer m_purgeTimer;
};

#endif // DRIVERMANAGER_H
