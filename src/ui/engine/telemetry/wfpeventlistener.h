#ifndef WFPEVENTLISTENER_H
#define WFPEVENTLISTENER_H

#include <QObject>
#include <QString>

#include <common/common_types.h>

struct WfpNetEventData
{
    bool isDrop : 1 = false;
    bool isIPv6 : 1 = false;
    bool inbound : 1 = false;
    bool isLoopback : 1 = false;

    quint8 ipProto = 0;
    quint16 localPort = 0;
    quint16 remotePort = 0;

    quint64 filterId = 0;

    ip_addr_t localIp = {};
    ip_addr_t remoteIp = {};

    QString kernelAppPath;
};

Q_DECLARE_METATYPE(WfpNetEventData)

class WfpEventListener : public QObject
{
    Q_OBJECT

public:
    explicit WfpEventListener(QObject *parent = nullptr);
    ~WfpEventListener() override;

    bool isSubscribed() const { return m_subHandle != nullptr; }

    bool start(void *wfpEngineHandle);
    void stop();

    void handleNetEvent(const void *rawEvent);

signals:
    void netEventReceived(const WfpNetEventData &event);

private:
    void *m_engineHandle = nullptr;
    void *m_subHandle = nullptr;
};

#endif // WFPEVENTLISTENER_H
