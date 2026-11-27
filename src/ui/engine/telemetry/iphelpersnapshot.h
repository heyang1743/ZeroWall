#ifndef IPHELPERSNAPSHOT_H
#define IPHELPERSNAPSHOT_H

#include <QString>
#include <QVector>

#include <common/common_types.h>

struct SnapshotProcess
{
    quint32 pid = 0;
    quint32 parentPid = 0;
    qint64 createTime = 0;
    QString exePath;
};

struct SnapshotFlow
{
    bool isIPv6 = false;
    quint8 ipProto = 0;
    quint16 localPort = 0;
    quint16 remotePort = 0;
    quint32 pid = 0;
    ip_addr_t localIp = {};
    ip_addr_t remoteIp = {};
};

class IpHelperSnapshot
{
public:
    static QVector<SnapshotProcess> enumerateProcesses();
    static QVector<SnapshotFlow> enumerateFlows();
};

#endif // IPHELPERSNAPSHOT_H
