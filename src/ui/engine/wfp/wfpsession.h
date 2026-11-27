#ifndef WFPSESSION_H
#define WFPSESSION_H

#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QString>
#include <QVector>

#include "wfpfilterspec.h"

class WfpSession
{
public:
    WfpSession() = default;
    ~WfpSession();

    WfpSession(const WfpSession &) = delete;
    WfpSession &operator=(const WfpSession &) = delete;

    bool isOpen() const { return m_engine != nullptr; }
    void *engineHandle() const { return m_engine; }
    quint32 lastError() const { return m_lastError; }

    bool open(bool bootFilter = false);
    void close();

    bool setBootFilter(bool bootFilter);
    bool applySpecs(const QVector<WfpFilterSpec> &specs);

    bool findMetaByFilterId(quint64 filterId, WfpFilterMeta &outMeta) const;
    int activeFilterCount() const;

private:
    struct ActiveFilter
    {
        quint64 filterId = 0;
        QByteArray fingerprint;
        WfpFilterMeta meta;
    };

    bool registerProviderAndSublayer(bool persistent);
    void purgeStaleProviderFilters();
    bool addFilter(const WfpFilterSpec &spec, quint64 &outFilterId);

private:
    bool m_bootFilter = false;
    quint32 m_lastError = 0;
    void *m_engine = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, ActiveFilter> m_activeByTag;
    QHash<quint64, WfpFilterMeta> m_metaById;
};

#endif // WFPSESSION_H
