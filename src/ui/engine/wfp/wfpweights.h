#ifndef WFPWEIGHTS_H
#define WFPWEIGHTS_H

#include <QtGlobal>

namespace WfpWeights {

// 64-bit explicit WFP filter weights (higher weight is evaluated first in ZeroWall's sublayer).
inline constexpr quint64 TierServiceHardPermit = 0xF800000000000000ULL;
inline constexpr quint64 TierLoopbackAllow = 0xF400000000000000ULL;
inline constexpr quint64 TierBlockAll = 0xE800000000000000ULL;
inline constexpr quint64 TierBlockDnsPorts = 0xE000000000000000ULL;
inline constexpr quint64 TierBlockLanInet = 0xD800000000000000ULL;
inline constexpr quint64 TierInetAllowList = 0xD600000000000000ULL;
inline constexpr quint64 TierInetBlockList = 0xD400000000000000ULL;
inline constexpr quint64 TierDomainBlock = 0xD200000000000000ULL;
inline constexpr quint64 TierPortServiceAllow = 0xC600000000000000ULL;
inline constexpr quint64 TierPortServiceBlock = 0xC400000000000000ULL;
inline constexpr quint64 TierPublicInboundBlock = 0xC200000000000000ULL;
inline constexpr quint64 TierGlobalPreBase = 0xC000000000000000ULL;
inline constexpr quint64 TierTempAllowOnce = 0xB800000000000000ULL;
inline constexpr quint64 TierTempAllowProc = 0xB400000000000000ULL;

// Per-App rule sub-tiers (within 0x8000... - 0xAFFF...)
inline constexpr quint64 TierAppHardBlock = 0xA800000000000000ULL;
inline constexpr quint64 TierAppDirLanBlock = 0xA400000000000000ULL;
inline constexpr quint64 TierAppZonesAccept = 0xA200000000000000ULL;
inline constexpr quint64 TierAppZonesReject = 0xA000000000000000ULL;
inline constexpr quint64 TierAppFiltersBase = 0x9800000000000000ULL;
inline constexpr quint64 TierAppRulesBase = 0x9000000000000000ULL;
inline constexpr quint64 TierAppTerminating = 0x8800000000000000ULL;
inline constexpr quint64 TierAppGroupRules = 0x8400000000000000ULL;
inline constexpr quint64 TierAppDefaultAllow = 0x8000000000000000ULL;

inline constexpr quint64 TierGlobalPostBase = 0x4000000000000000ULL;
inline constexpr quint64 TierFilterModeCatchAll = 0x1000000000000000ULL;

inline constexpr quint64 orderedWeight(quint64 tierBase, quint32 orderIndex)
{
    return tierBase - (quint64(orderIndex) << 16);
}

} // namespace WfpWeights

#endif // WFPWEIGHTS_H
