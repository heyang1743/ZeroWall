#ifndef WFPSESSION_H
#define WFPSESSION_H

#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QString>
#include <QVector>

#include <atomic>
#include <functional>

#include "wfpfilterspec.h"

class WfpSession
{
public:
    using TamperCallback = std::function<void(const QString &detail)>;

    WfpSession() = default;
    ~WfpSession();

    WfpSession(const WfpSession &) = delete;
    WfpSession &operator=(const WfpSession &) = delete;

    bool isOpen() const { return m_engine != nullptr; }
    void *engineHandle() const { return m_engine; }
    quint32 lastError() const { return m_lastError; }
    bool isTamperGuardActive() const { return m_changeSubHandle != nullptr; }

    void setTamperCallback(TamperCallback cb);

    bool open(bool bootFilter = false);
    void close();

    bool setBootFilter(bool bootFilter);
    bool applySpecs(const QVector<WfpFilterSpec> &specs);

    // Checks whether all currently tracked active filters still exist in the live WFP engine.
    // Returns the number of missing/externally-deleted filters.
    int verifyActiveFiltersIntegrity();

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
    void startTamperWatchdog();
    void stopTamperWatchdog();
    void handleExternalFilterChange(quint32 changeType, quint64 filterId);

private:
    bool m_bootFilter = false;
    quint32 m_lastError = 0;
    void *m_engine = nullptr;
    void *m_changeSubHandle = nullptr;
    void *m_objectSd = nullptr;
    std::atomic<bool> m_applyingSpecs { false };

    mutable QMutex m_mutex;
    TamperCallback m_tamperCb;
    QHash<QString, ActiveFilter> m_activeByTag;
    QHash<quint64, WfpFilterMeta> m_metaById;
};

#endif // WFPSESSION_H
