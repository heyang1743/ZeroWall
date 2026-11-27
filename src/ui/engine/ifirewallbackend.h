#ifndef IFIREWALLBACKEND_H
#define IFIREWALLBACKEND_H

#include <QByteArray>
#include <QString>

class IFirewallBackend
{
public:
    virtual ~IFirewallBackend() = default;

    virtual QString name() const = 0;

    virtual bool isOpen() const = 0;
    virtual quint32 errorCode() const = 0;

    virtual bool open() = 0;
    virtual void close() = 0;

    virtual bool syncAll() = 0;
};

#endif // IFIREWALLBACKEND_H
