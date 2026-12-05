#include "trafficchart.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>

namespace ZeroWallChart {

namespace {

// Clean multipliers within each binary unit tier (KB/s, MB/s, GB/s, TB/s).
// Every multiplier and its half yield exact, clean axis labels while keeping
// peak visual utilization in the ~60%-87% golden band.
constexpr std::array<int64_t, 23> kNiceMultipliers = {
    1, 2, 3, 4, 5, 6, 8, 10, 15, 20, 30, 40, 50, 60, 80, 100, 150, 200, 300, 400, 500, 600, 800
};

constexpr std::array<int64_t, 4> kBinaryUnits = {
    1024LL,                          // KB/s
    1024LL * 1024LL,                 // MB/s
    1024LL * 1024LL * 1024LL,        // GB/s
    1024LL * 1024LL * 1024LL * 1024LL // TB/s
};

int64_t snapUpToNiceScale(int64_t neededBytesPerSec)
{
    if (neededBytesPerSec <= 1024LL) {
        return 1024LL;
    }

    for (const int64_t unit : kBinaryUnits) {
        for (const int64_t mul : kNiceMultipliers) {
            const int64_t candidate = mul * unit;
            if (candidate >= neededBytesPerSec) {
                return candidate;
            }
        }
    }
    return kNiceMultipliers.back() * kBinaryUnits.back();
}

int64_t previousNiceScale(int64_t currentScale)
{
    int64_t prev = 1024LL;
    for (const int64_t unit : kBinaryUnits) {
        for (const int64_t mul : kNiceMultipliers) {
            const int64_t candidate = mul * unit;
            if (candidate >= currentScale) {
                return prev;
            }
            prev = candidate;
        }
    }
    return prev;
}

inline void appendCoord(std::string &out, float x, float y)
{
    char buf[48];
    const int len = std::snprintf(buf, sizeof(buf), "%.2f %.2f", x, y);
    if (len > 0) {
        out.append(buf, static_cast<size_t>(len));
    }
}

} // namespace

int64_t computeNiceTrafficScale(int64_t maxObservedBytesPerSec)
{
    if (maxObservedBytesPerSec <= 0) {
        return 1024LL;
    }
    // Keep ~15% visual headroom so peaks breathe cleanly below the top gridline
    const double padded = static_cast<double>(maxObservedBytesPerSec) * 1.15;
    const int64_t needed = static_cast<int64_t>(std::ceil(padded));
    return snapUpToNiceScale(needed);
}

int64_t smoothTrafficScale(int64_t currentScale, int64_t targetNiceScale)
{
    const int64_t safeTarget = std::max<int64_t>(1024LL, targetNiceScale);
    if (currentScale <= 1024LL || safeTarget >= currentScale) {
        // Rise immediately so bursts are never clipped
        return safeTarget;
    }

    // Descend gracefully along the Nice Scale ladder (~50% per tick, at least 1 notch)
    const int64_t decayedTarget = std::max(safeTarget, currentScale / 2);
    int64_t next = snapUpToNiceScale(decayedTarget);
    if (next >= currentScale) {
        next = std::max(safeTarget, previousNiceScale(currentScale));
    }
    return std::max(safeTarget, next);
}

std::string formatAxisRate(int64_t bytesPerSec)
{
    if (bytesPerSec <= 0) {
        return "0";
    }
    double v = static_cast<double>(bytesPerSec);
    const char *units[] = { "B/s", "KB/s", "MB/s", "GB/s", "TB/s" };
    int idx = 0;
    while (v >= 1024.0 && idx < 4) {
        v /= 1024.0;
        ++idx;
    }

    char buf[48];
    const double rounded = std::round(v);
    if (idx == 0 || std::fabs(v - rounded) < 0.05) {
        std::snprintf(buf, sizeof(buf), "%.0f %s", rounded, units[idx]);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", v, units[idx]);
    }
    return buf;
}

void computeMonotoneTangents(const std::vector<float> &y, std::vector<float> &outTangents)
{
    const size_t n = y.size();
    outTangents.assign(n, 0.0f);
    if (n < 2) {
        return;
    }

    // Secant slopes d[k] = y[k+1] - y[k] (uniform step = 1)
    std::vector<float> d(n - 1, 0.0f);
    for (size_t k = 0; k + 1 < n; ++k) {
        d[k] = y[k + 1] - y[k];
    }

    // Initial harmonic-mean tangents (zero at local extrema for strict monotonicity)
    outTangents[0] = d[0];
    outTangents[n - 1] = d[n - 2];
    for (size_t k = 1; k + 1 < n; ++k) {
        const float d0 = d[k - 1];
        const float d1 = d[k];
        if (d0 * d1 <= 0.0f) {
            outTangents[k] = 0.0f;
        } else {
            outTangents[k] = (2.0f * d0 * d1) / (d0 + d1);
        }
    }

    // Fritsch-Carlson monotone condition: alpha^2 + beta^2 <= 9
    for (size_t k = 0; k + 1 < n; ++k) {
        const float dk = d[k];
        if (std::fabs(dk) < 1e-6f) {
            outTangents[k] = 0.0f;
            outTangents[k + 1] = 0.0f;
            continue;
        }
        const float alpha = outTangents[k] / dk;
        const float beta = outTangents[k + 1] / dk;
        const float magSq = alpha * alpha + beta * beta;
        if (magSq > 9.0f) {
            const float tau = 3.0f / std::sqrt(magSq);
            outTangents[k] = tau * alpha * dk;
            outTangents[k + 1] = tau * beta * dk;
        }
    }
}

SeriesPaths buildMonotoneCurvePaths(const std::deque<RawTrafficSample> &samples, bool isDownload,
        int64_t scaleMax, float viewW, float viewH)
{
    SeriesPaths res;
    const size_t n = samples.size();
    if (n < 2 || viewW <= 0.0f || viewH <= 0.0f) {
        return res;
    }

    const double denom = static_cast<double>(std::max<int64_t>(1024LL, scaleMax));
    std::vector<float> yPts(n, viewH);
    for (size_t i = 0; i < n; ++i) {
        const int64_t spd = isDownload ? samples[i].inSpeed : samples[i].outSpeed;
        if (spd > 0) {
            res.hasNonZero = true;
        }
        const float ratio = static_cast<float>(std::clamp(static_cast<double>(spd) / denom, 0.0, 1.0));
        yPts[i] = (1.0f - ratio) * viewH;
        if (i + 1 == n) {
            res.lastRatio = ratio;
        }
    }

    std::vector<float> tangents;
    computeMonotoneTangents(yPts, tangents);

    const float stepX = viewW / static_cast<float>(n - 1);
    const float thirdX = stepX / 3.0f;

    // Build exact SVG cubic Bezier curve string: M x0 y0 C cx1 cy1 cx2 cy2 x1 y1 ...
    std::string curveSegs;
    curveSegs.reserve(n * 42);
    for (size_t k = 0; k + 1 < n; ++k) {
        const float x0 = static_cast<float>(k) * stepX;
        const float x1 = static_cast<float>(k + 1) * stepX;
        const float y0 = yPts[k];
        const float y1 = yPts[k + 1];
        const float loY = std::min(y0, y1);
        const float hiY = std::max(y0, y1);

        const float cx1 = x0 + thirdX;
        const float cy1 = std::clamp(y0 + tangents[k] / 3.0f, loY, hiY);
        const float cx2 = x1 - thirdX;
        const float cy2 = std::clamp(y1 - tangents[k + 1] / 3.0f, loY, hiY);

        curveSegs.append(" C ");
        appendCoord(curveSegs, cx1, cy1);
        curveSegs.push_back(' ');
        appendCoord(curveSegs, cx2, cy2);
        curveSegs.push_back(' ');
        appendCoord(curveSegs, x1, y1);
    }

    res.strokePath.reserve(curveSegs.size() + 24);
    res.strokePath.append("M ");
    appendCoord(res.strokePath, 0.0f, yPts[0]);
    res.strokePath.append(curveSegs);

    if (res.hasNonZero) {
        res.areaPath.reserve(curveSegs.size() + 64);
        res.areaPath.append("M ");
        appendCoord(res.areaPath, 0.0f, viewH);
        res.areaPath.append(" L ");
        appendCoord(res.areaPath, 0.0f, yPts[0]);
        res.areaPath.append(curveSegs);
        res.areaPath.append(" L ");
        appendCoord(res.areaPath, viewW, viewH);
        res.areaPath.append(" Z");
    }

    return res;
}

std::vector<BarBucket> buildBarBuckets(
        const std::deque<RawTrafficSample> &samples, int64_t scaleMax, size_t bucketCount)
{
    std::vector<BarBucket> out;
    if (bucketCount == 0 || samples.empty()) {
        return out;
    }

    const size_t total = samples.size();
    const double denom = static_cast<double>(std::max<int64_t>(1024LL, scaleMax));
    out.resize(bucketCount);

    for (size_t b = 0; b < bucketCount; ++b) {
        const size_t sStart = (b * total) / bucketCount;
        const size_t sEnd = std::max(sStart + 1, ((b + 1) * total) / bucketCount);

        int64_t peakIn = 0;
        int64_t peakOut = 0;
        for (size_t i = sStart; i < sEnd && i < total; ++i) {
            peakIn = std::max(peakIn, samples[i].inSpeed);
            peakOut = std::max(peakOut, samples[i].outSpeed);
        }

        BarBucket &dst = out[b];
        dst.inSpeed = peakIn;
        dst.outSpeed = peakOut;
        dst.inRatio = static_cast<float>(std::clamp(static_cast<double>(peakIn) / denom, 0.0, 1.0));
        dst.outRatio = static_cast<float>(std::clamp(static_cast<double>(peakOut) / denom, 0.0, 1.0));
        dst.startSecAgo = static_cast<int>((total > 1) ? (total - 1 - sStart) : 0);
        const size_t lastIdx = std::min(total - 1, sEnd - 1);
        dst.endSecAgo = static_cast<int>((total > 1) ? (total - 1 - lastIdx) : 0);
    }

    return out;
}

} // namespace ZeroWallChart
