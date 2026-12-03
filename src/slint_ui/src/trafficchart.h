#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <vector>

#include <slint.h>

namespace ZeroWallChart {

// Shared logical-pixel plot inset constants (must stay identical to dashboard.slint)
inline constexpr float PlotPadLeft = 4.0f;
inline constexpr float PlotPadRight = 6.0f;
inline constexpr float PlotPadTop = 6.0f;
inline constexpr float PlotPadBottom = 4.0f;

struct RawTrafficSample
{
    int64_t inSpeed = 0;
    int64_t outSpeed = 0;
};

struct ChartRenderOptions
{
    int logicalWidth = 520;
    int logicalHeight = 160;
    float scaleFactor = 2.0f;
    int chartMode = 0; // 0 = Smooth Area Curve, 1 = Precision Bars
    bool darkMode = true;
    bool showDownload = true;
    bool showUpload = true;
    bool connected = false;
    int64_t scaleMax = 1024;
};

// Compute a clean binary-unit Y-axis upper bound (with ~15% headroom, min 1 KB/s)
// such that both scaleMax and scaleMax/2 format cleanly (e.g. 10 KB/s & 5 KB/s).
int64_t computeNiceTrafficScale(int64_t maxObservedBytesPerSec);

// Smoothly track targetNiceScale: instant rise on bursts (zero clipping),
// gentle step-down along the Nice Scale ladder when bursts exit the window.
int64_t smoothTrafficScale(int64_t currentScale, int64_t targetNiceScale);

// Format Y-axis tick values concisely (drops redundant ".0" like "10 KB/s", keeps "2.5 MB/s").
std::string formatAxisRate(int64_t bytesPerSec);

// Fritsch-Carlson monotone cubic Hermite spline evaluation over uniformly spaced values.
// Strictly preserves monotonicity on every interval (no negative undershoot or false peaks)
// while keeping C1 continuity (no hard clamp kinks).
void evaluateMonotoneHermite(
        const std::vector<float> &vals, int numOutSamples, std::vector<float> &outValues);

// Unified high-DPI anti-aliased renderer for both Smooth Area Curve (mode 0)
// and Precision Top-Rounded Bars (mode 1) sharing identical coordinate mapping.
slint::Image renderTrafficChartImage(
        const std::deque<RawTrafficSample> &samples, const ChartRenderOptions &opt);

} // namespace ZeroWallChart
