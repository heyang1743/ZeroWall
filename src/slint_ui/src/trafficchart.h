#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace ZeroWallChart {

// Shared logical SVG viewbox dimensions for GPU-vector Slint Path rendering.
// Slint maps [0..ChartViewBoxW] x [0..ChartViewBoxH] cleanly to the plot inner area
// while stroking at exact screen-DPI-aware logical pixel width (zero bitmap mosaic).
inline constexpr float ChartViewBoxW = 1000.0f;
inline constexpr float ChartViewBoxH = 400.0f;

// 30 two-second buckets covering the full 60-second history window for bold, readable bars.
inline constexpr size_t BarBucketCount = 30;

struct RawTrafficSample
{
    int64_t inSpeed = 0;
    int64_t outSpeed = 0;
};

struct SeriesPaths
{
    std::string strokePath;
    std::string areaPath;
    float lastRatio = 0.0f;
    bool hasNonZero = false;
};

struct BarBucket
{
    int64_t inSpeed = 0;
    int64_t outSpeed = 0;
    float inRatio = 0.0f;
    float outRatio = 0.0f;
    int startSecAgo = 0;
    int endSecAgo = 0;
};

// Compute a clean binary-unit Y-axis upper bound (with ~15% headroom, min 1 KB/s)
// such that both scaleMax and scaleMax/2 format cleanly (e.g. 10 KB/s & 5 KB/s).
int64_t computeNiceTrafficScale(int64_t maxObservedBytesPerSec);

// Smoothly track targetNiceScale: instant rise on bursts (zero clipping),
// gentle step-down along the Nice Scale ladder when bursts exit the window.
int64_t smoothTrafficScale(int64_t currentScale, int64_t targetNiceScale);

// Format Y-axis tick values concisely (drops redundant ".0" like "10 KB/s", keeps "2.5 MB/s").
std::string formatAxisRate(int64_t bytesPerSec);

// Compute Fritsch-Carlson monotone Hermite tangents m[k] for uniformly spaced y[0..n-1].
// Strictly guarantees every Bezier control point stays inside [min(y_k, y_{k+1}), max(y_k, y_{k+1})].
void computeMonotoneTangents(const std::vector<float> &y, std::vector<float> &outTangents);

// Build exact SVG cubic Bezier stroke & closed area-fill commands from raw traffic samples.
SeriesPaths buildMonotoneCurvePaths(const std::deque<RawTrafficSample> &samples, bool isDownload,
        int64_t scaleMax, float viewW = ChartViewBoxW, float viewH = ChartViewBoxH);

// Aggregate 60 one-second samples into 30 two-second peak buckets for crisp, bold dual/single bars.
std::vector<BarBucket> buildBarBuckets(const std::deque<RawTrafficSample> &samples,
        int64_t scaleMax, size_t bucketCount = BarBucketCount);

} // namespace ZeroWallChart
