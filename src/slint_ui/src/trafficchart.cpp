#include "trafficchart.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace ZeroWallChart {

namespace {

struct Rgb
{
    uint8_t r;
    uint8_t g;
    uint8_t b;
};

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

inline void blendPixel(slint::Rgba8Pixel &dst, uint8_t sr, uint8_t sg, uint8_t sb, float sa)
{
    if (sa <= 0.001f) {
        return;
    }
    const float da = dst.a / 255.0f;
    const float invSa = 1.0f - sa;
    const float outA = sa + da * invSa;
    if (outA <= 0.001f) {
        return;
    }
    const float inv = 1.0f / outA;
    dst.r = static_cast<uint8_t>(std::clamp((sr * sa + dst.r * da * invSa) * inv + 0.5f, 0.0f, 255.0f));
    dst.g = static_cast<uint8_t>(std::clamp((sg * sa + dst.g * da * invSa) * inv + 0.5f, 0.0f, 255.0f));
    dst.b = static_cast<uint8_t>(std::clamp((sb * sa + dst.b * da * invSa) * inv + 0.5f, 0.0f, 255.0f));
    dst.a = static_cast<uint8_t>(std::clamp(outA * 255.0f + 0.5f, 0.0f, 255.0f));
}

inline float distPointToSegment(
        float px, float py, float ax, float ay, float bx, float by)
{
    const float vx = bx - ax;
    const float vy = by - ay;
    const float wx = px - ax;
    const float wy = py - ay;
    const float lenSq = vx * vx + vy * vy;
    float t = 0.0f;
    if (lenSq > 1e-6f) {
        t = std::clamp((wx * vx + wy * vy) / lenSq, 0.0f, 1.0f);
    }
    const float dx = px - (ax + t * vx);
    const float dy = py - (ay + t * vy);
    return std::sqrt(dx * dx + dy * dy);
}

// Signed distance to a rectangle with rounded top corners and flat bottom edge.
// Negative inside, positive outside.
inline float sdfTopRoundedRect(
        float px, float py, float x0, float y0, float x1, float y1, float r)
{
    const float w = x1 - x0;
    const float h = y1 - y0;
    const float rr = std::clamp(r, 0.0f, std::min(w * 0.5f, h));

    // Inside top corner region?
    if (py < y0 + rr) {
        if (px < x0 + rr) {
            const float dx = px - (x0 + rr);
            const float dy = py - (y0 + rr);
            return std::sqrt(dx * dx + dy * dy) - rr;
        }
        if (px > x1 - rr) {
            const float dx = px - (x1 - rr);
            const float dy = py - (y0 + rr);
            return std::sqrt(dx * dx + dy * dy) - rr;
        }
    }

    const float dx = std::max(x0 - px, px - x1);
    const float dy = std::max(y0 - py, py - y1);
    if (dx > 0.0f && dy > 0.0f) {
        return std::sqrt(dx * dx + dy * dy);
    }
    return std::max(dx, dy);
}

void drawCurveArea(slint::Rgba8Pixel *px, int W, int H, int xStart, int xCount,
        const std::vector<float> &curveY, float bottomY, Rgb col, float topAlpha)
{
    const int yBottom = std::min(H - 1, static_cast<int>(std::ceil(bottomY)));
    for (int i = 0; i < xCount; ++i) {
        const int x = xStart + i;
        if (x < 0 || x >= W) {
            continue;
        }
        const float cy = curveY[static_cast<size_t>(i)];
        const float span = bottomY - cy;
        if (span <= 0.75f) {
            // Flat zero segment: keep baseline crisp without fuzzy gradient bleed
            continue;
        }
        const int yTop = std::max(0, static_cast<int>(std::floor(cy)));
        for (int y = yTop; y <= yBottom; ++y) {
            const float fy = static_cast<float>(y);
            // Subpixel anti-aliasing at top edge & bottom baseline
            const float topCov = std::clamp(fy + 0.5f - cy, 0.0f, 1.0f);
            const float botCov = std::clamp(bottomY - (fy - 0.5f), 0.0f, 1.0f);
            const float edgeCov = std::min(topCov, botCov);
            if (edgeCov <= 0.001f) {
                continue;
            }
            const float frac = std::clamp((fy - cy) / std::max(1.0f, span), 0.0f, 1.0f);
            // Smooth ease-out gradient from curve down to transparent baseline
            const float grad = (1.0f - frac) * (1.0f - frac * 0.45f);
            const float alpha = topAlpha * grad * edgeCov;
            blendPixel(px[y * W + x], col.r, col.g, col.b, alpha);
        }
    }
}

void drawCurveStroke(slint::Rgba8Pixel *px, int W, int H, int xStart, int xCount,
        const std::vector<float> &curveY, float dpr, Rgb col, float opacity)
{
    if (xCount < 2) {
        return;
    }

    const float halfWidth = std::max(0.85f, 1.05f * dpr);
    const float feather = std::max(0.75f, 0.65f * dpr);
    const float maxR = halfWidth + feather;
    const int rPad = static_cast<int>(std::ceil(maxR)) + 1;

    // Accumulate maximum coverage per pixel across adjacent segments to avoid double-blending joins
    std::vector<float> covBuf(static_cast<size_t>(W) * static_cast<size_t>(H), 0.0f);

    for (int i = 0; i < xCount - 1; ++i) {
        const float ax = static_cast<float>(xStart + i);
        const float ay = curveY[static_cast<size_t>(i)];
        const float bx = static_cast<float>(xStart + i + 1);
        const float by = curveY[static_cast<size_t>(i + 1)];

        const int minX = std::max(0, static_cast<int>(std::floor(std::min(ax, bx))) - rPad);
        const int maxX = std::min(W - 1, static_cast<int>(std::ceil(std::max(ax, bx))) + rPad);
        const int minY = std::max(0, static_cast<int>(std::floor(std::min(ay, by))) - rPad);
        const int maxY = std::min(H - 1, static_cast<int>(std::ceil(std::max(ay, by))) + rPad);

        for (int y = minY; y <= maxY; ++y) {
            const float py = static_cast<float>(y);
            float *row = &covBuf[static_cast<size_t>(y) * static_cast<size_t>(W)];
            for (int x = minX; x <= maxX; ++x) {
                const float d = distPointToSegment(static_cast<float>(x), py, ax, ay, bx, by);
                if (d < maxR) {
                    const float c = std::clamp((maxR - d) / feather, 0.0f, 1.0f);
                    if (c > row[x]) {
                        row[x] = c;
                    }
                }
            }
        }
    }

    for (int y = 0; y < H; ++y) {
        const size_t off = static_cast<size_t>(y) * static_cast<size_t>(W);
        for (int x = 0; x < W; ++x) {
            const float c = covBuf[off + static_cast<size_t>(x)];
            if (c > 0.001f) {
                blendPixel(px[off + static_cast<size_t>(x)], col.r, col.g, col.b, c * opacity);
            }
        }
    }
}

void drawEndpointDot(slint::Rgba8Pixel *px, int W, int H, float cx, float cy, float dpr,
        Rgb col, bool darkMode)
{
    const float haloR = 5.4f * dpr;
    const float ringR = 3.2f * dpr;
    const float coreR = 2.3f * dpr;
    const float innerR = 0.9f * dpr;
    const int pad = static_cast<int>(std::ceil(haloR)) + 1;

    const int minX = std::max(0, static_cast<int>(std::floor(cx)) - pad);
    const int maxX = std::min(W - 1, static_cast<int>(std::ceil(cx)) + pad);
    const int minY = std::max(0, static_cast<int>(std::floor(cy)) - pad);
    const int maxY = std::min(H - 1, static_cast<int>(std::ceil(cy)) + pad);

    const Rgb ringCol = darkMode ? Rgb { 9, 15, 28 } : Rgb { 255, 255, 255 };

    for (int y = minY; y <= maxY; ++y) {
        for (int x = minX; x <= maxX; ++x) {
            const float dx = static_cast<float>(x) - cx;
            const float dy = static_cast<float>(y) - cy;
            const float d = std::sqrt(dx * dx + dy * dy);
            if (d >= haloR) {
                continue;
            }
            auto &dst = px[static_cast<size_t>(y) * static_cast<size_t>(W) + static_cast<size_t>(x)];
            const float halo = std::pow(1.0f - d / haloR, 1.8f) * (darkMode ? 0.36f : 0.24f);
            blendPixel(dst, col.r, col.g, col.b, halo);

            if (d < ringR + 0.7f) {
                const float ringCov = std::clamp(ringR + 0.5f - d, 0.0f, 1.0f);
                blendPixel(dst, ringCol.r, ringCol.g, ringCol.b, ringCov * 0.92f);
            }
            if (d < coreR + 0.7f) {
                const float coreCov = std::clamp(coreR + 0.5f - d, 0.0f, 1.0f);
                blendPixel(dst, col.r, col.g, col.b, coreCov);
            }
            if (darkMode && d < innerR + 0.5f) {
                const float hiCov = std::clamp(innerR + 0.5f - d, 0.0f, 1.0f) * 0.55f;
                blendPixel(dst, 255, 255, 255, hiCov);
            }
        }
    }
}

void drawSingleBar(slint::Rgba8Pixel *px, int W, int H, float x0, float y0, float x1, float y1,
        float radius, Rgb col, bool darkMode)
{
    if (x1 <= x0 || y1 <= y0) {
        return;
    }

    const int minX = std::max(0, static_cast<int>(std::floor(x0)) - 1);
    const int maxX = std::min(W - 1, static_cast<int>(std::ceil(x1)) + 1);
    const int minY = std::max(0, static_cast<int>(std::floor(y0)) - 1);
    const int maxY = std::min(H - 1, static_cast<int>(std::ceil(y1)) + 1);
    const float span = std::max(1.0f, y1 - y0);

    for (int y = minY; y <= maxY; ++y) {
        const float py = static_cast<float>(y) + 0.5f;
        const float frac = std::clamp((py - y0) / span, 0.0f, 1.0f);
        const float gradAlpha = darkMode
                ? (0.95f - frac * 0.30f)
                : (0.94f - frac * 0.22f);
        const size_t rowOff = static_cast<size_t>(y) * static_cast<size_t>(W);

        for (int x = minX; x <= maxX; ++x) {
            const float pxCenter = static_cast<float>(x) + 0.5f;
            const float sd = sdfTopRoundedRect(pxCenter, py, x0, y0, x1, y1, radius);
            if (sd >= 0.65f) {
                continue;
            }
            const float cov = std::clamp(0.65f - sd, 0.0f, 1.0f);
            if (cov > 0.001f) {
                blendPixel(px[rowOff + static_cast<size_t>(x)], col.r, col.g, col.b,
                        cov * gradAlpha);
            }
        }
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

void evaluateMonotoneHermite(
        const std::vector<float> &vals, int numOutSamples, std::vector<float> &outValues)
{
    outValues.clear();
    if (numOutSamples <= 0) {
        return;
    }
    outValues.resize(static_cast<size_t>(numOutSamples), 0.0f);

    const int n = static_cast<int>(vals.size());
    if (n == 0) {
        return;
    }
    if (n == 1 || numOutSamples == 1) {
        std::fill(outValues.begin(), outValues.end(), vals.back());
        return;
    }

    // Step 1: Secant slopes d[k] = vals[k+1] - vals[k] (uniform h = 1)
    std::vector<float> d(static_cast<size_t>(n - 1), 0.0f);
    for (int k = 0; k < n - 1; ++k) {
        d[static_cast<size_t>(k)] = vals[static_cast<size_t>(k + 1)] - vals[static_cast<size_t>(k)];
    }

    // Step 2: Initial tangent slopes m[k] using harmonic mean for monotonicity
    std::vector<float> m(static_cast<size_t>(n), 0.0f);
    m[0] = d[0];
    m[static_cast<size_t>(n - 1)] = d[static_cast<size_t>(n - 2)];
    for (int k = 1; k < n - 1; ++k) {
        const float d0 = d[static_cast<size_t>(k - 1)];
        const float d1 = d[static_cast<size_t>(k)];
        if (d0 * d1 <= 0.0f) {
            m[static_cast<size_t>(k)] = 0.0f;
        } else {
            m[static_cast<size_t>(k)] = (2.0f * d0 * d1) / (d0 + d1);
        }
    }

    // Step 3: Fritsch-Carlson monotone constraint (alpha^2 + beta^2 <= 9)
    for (int k = 0; k < n - 1; ++k) {
        const float dk = d[static_cast<size_t>(k)];
        if (std::fabs(dk) < 1e-7f) {
            m[static_cast<size_t>(k)] = 0.0f;
            m[static_cast<size_t>(k + 1)] = 0.0f;
            continue;
        }
        const float alpha = m[static_cast<size_t>(k)] / dk;
        const float beta = m[static_cast<size_t>(k + 1)] / dk;
        const float magSq = alpha * alpha + beta * beta;
        if (magSq > 9.0f) {
            const float tau = 3.0f / std::sqrt(magSq);
            m[static_cast<size_t>(k)] = tau * alpha * dk;
            m[static_cast<size_t>(k + 1)] = tau * beta * dk;
        }
    }

    // Step 4: Evaluate cubic Hermite basis across output pixels
    for (int x = 0; x < numOutSamples; ++x) {
        const float u = static_cast<float>(x) / static_cast<float>(numOutSamples - 1)
                * static_cast<float>(n - 1);
        const int k = std::clamp(static_cast<int>(std::floor(u)), 0, n - 2);
        const float t = std::clamp(u - static_cast<float>(k), 0.0f, 1.0f);
        const float t2 = t * t;
        const float t3 = t2 * t;

        const float h00 = 2.0f * t3 - 3.0f * t2 + 1.0f;
        const float h10 = t3 - 2.0f * t2 + t;
        const float h01 = -2.0f * t3 + 3.0f * t2;
        const float h11 = t3 - t2;

        const float y0 = vals[static_cast<size_t>(k)];
        const float y1 = vals[static_cast<size_t>(k + 1)];
        const float v = h00 * y0 + h10 * m[static_cast<size_t>(k)] + h01 * y1
                + h11 * m[static_cast<size_t>(k + 1)];

        // Numerical safety guard within exact monotone interval
        outValues[static_cast<size_t>(x)] = std::clamp(v, std::min(y0, y1), std::max(y0, y1));
    }
}

slint::Image renderTrafficChartImage(
        const std::deque<RawTrafficSample> &samples, const ChartRenderOptions &opt)
{
    const float dpr = std::clamp(opt.scaleFactor, 1.0f, 2.5f);
    const int logW = std::clamp(opt.logicalWidth, 160, 1600);
    const int logH = std::clamp(opt.logicalHeight, 80, 720);
    const int W = std::clamp(static_cast<int>(std::lround(logW * dpr)), 240, 1920);
    const int H = std::clamp(static_cast<int>(std::lround(logH * dpr)), 120, 960);

    // Derive exact effective scale factors so padding matches Slint logical layout 1:1
    const float sx = static_cast<float>(W) / static_cast<float>(logW);
    const float sy = static_cast<float>(H) / static_cast<float>(logH);
    const float effDpr = 0.5f * (sx + sy);

    const float padL = PlotPadLeft * sx;
    const float padR = PlotPadRight * sx;
    const float padT = PlotPadTop * sy;
    const float padB = PlotPadBottom * sy;
    const float innerW = std::max(4.0f, static_cast<float>(W) - padL - padR);
    const float innerH = std::max(4.0f, static_cast<float>(H) - padT - padB);
    const float bottomY = padT + innerH;

    slint::SharedPixelBuffer<slint::Rgba8Pixel> buf(W, H);
    std::memset(buf.begin(), 0, static_cast<size_t>(W) * static_cast<size_t>(H) * sizeof(slint::Rgba8Pixel));

    const int n = static_cast<int>(samples.size());
    const int64_t scaleMax = std::max<int64_t>(1024LL, opt.scaleMax);
    if (n < 2 || (!opt.showDownload && !opt.showUpload)) {
        return slint::Image(buf);
    }

    // Theme-aware high-contrast palette (deeper tones in light mode for crisp readability)
    const Rgb dlColor = opt.darkMode ? Rgb { 14, 165, 233 } : Rgb { 2, 132, 199 };  // #0ea5e9 / #0284c7
    const Rgb ulColor = opt.darkMode ? Rgb { 167, 139, 250 } : Rgb { 124, 58, 237 }; // #a78bfa / #7c3aed

    slint::Rgba8Pixel *px = buf.begin();

    if (opt.chartMode == 0) {
        // Mode 0: Smooth Monotone Hermite Area Curve
        const int xStart = std::max(0, static_cast<int>(std::lround(padL)));
        const int xEnd = std::min(W - 1, static_cast<int>(std::lround(padL + innerW)));
        const int xCount = std::max(2, xEnd - xStart + 1);

        auto buildCurveY = [&](bool isIn) {
            std::vector<float> norm(static_cast<size_t>(n), 0.0f);
            for (int i = 0; i < n; ++i) {
                const int64_t spd = isIn ? samples[static_cast<size_t>(i)].inSpeed
                                         : samples[static_cast<size_t>(i)].outSpeed;
                norm[static_cast<size_t>(i)] = static_cast<float>(
                        std::clamp(static_cast<double>(spd) / static_cast<double>(scaleMax), 0.0, 1.0));
            }
            std::vector<float> interp;
            evaluateMonotoneHermite(norm, xCount, interp);
            for (float &v : interp) {
                v = padT + (1.0f - v) * innerH;
            }
            return interp;
        };

        std::vector<float> ulY;
        std::vector<float> dlY;
        if (opt.showUpload) {
            ulY = buildCurveY(false);
        }
        if (opt.showDownload) {
            dlY = buildCurveY(true);
        }

        // Layer 1: Both area fills first so neither series' fill muddies the other's stroke
        if (opt.showUpload) {
            drawCurveArea(px, W, H, xStart, xCount, ulY, bottomY, ulColor,
                    opt.darkMode ? 0.24f : 0.16f);
        }
        if (opt.showDownload) {
            drawCurveArea(px, W, H, xStart, xCount, dlY, bottomY, dlColor,
                    opt.darkMode ? 0.30f : 0.20f);
        }

        // Layer 2: Crisp SDF anti-aliased strokes (Upload beneath Download)
        if (opt.showUpload) {
            drawCurveStroke(px, W, H, xStart, xCount, ulY, effDpr, ulColor, 0.96f);
        }
        if (opt.showDownload) {
            drawCurveStroke(px, W, H, xStart, xCount, dlY, effDpr, dlColor, 0.98f);
        }

        // Layer 3: Precision live endpoint dots aligned exactly to rightmost curve sample
        if (opt.connected) {
            const float endX = static_cast<float>(xEnd);
            if (opt.showUpload && !ulY.empty()) {
                drawEndpointDot(px, W, H, endX, ulY.back(), effDpr, ulColor, opt.darkMode);
            }
            if (opt.showDownload && !dlY.empty()) {
                drawEndpointDot(px, W, H, endX, dlY.back(), effDpr, dlColor, opt.darkMode);
            }
        }
    } else {
        // Mode 1: High-DPI Top-Rounded Precision Bars
        const float slotW = innerW / static_cast<float>(n);
        const bool dual = opt.showDownload && opt.showUpload;
        const float minVisibleH = 2.2f * sy;

        for (int i = 0; i < n; ++i) {
            const float slotX0 = padL + static_cast<float>(i) * slotW;
            const auto &s = samples[static_cast<size_t>(i)];

            if (dual) {
                const float groupGap = std::clamp(slotW * 0.18f, 1.0f * sx, 4.0f * sx);
                const float innerGap = std::clamp(slotW * 0.08f, 0.8f * sx, 2.5f * sx);
                const float barW = std::max(1.4f * sx, (slotW - groupGap - innerGap) * 0.5f);
                const float leftX0 = slotX0 + groupGap * 0.5f;
                const float rightX0 = leftX0 + barW + innerGap;
                const float radius = std::min(barW * 0.45f, 2.4f * effDpr);

                if (s.inSpeed > 0) {
                    const float ratio = static_cast<float>(std::clamp(
                            static_cast<double>(s.inSpeed) / static_cast<double>(scaleMax), 0.0, 1.0));
                    const float h = std::clamp(std::max(minVisibleH, ratio * innerH), 0.0f, innerH);
                    drawSingleBar(px, W, H, leftX0, bottomY - h, leftX0 + barW, bottomY,
                            std::min(radius, h * 0.5f), dlColor, opt.darkMode);
                }
                if (s.outSpeed > 0) {
                    const float ratio = static_cast<float>(std::clamp(
                            static_cast<double>(s.outSpeed) / static_cast<double>(scaleMax), 0.0, 1.0));
                    const float h = std::clamp(std::max(minVisibleH, ratio * innerH), 0.0f, innerH);
                    drawSingleBar(px, W, H, rightX0, bottomY - h, rightX0 + barW, bottomY,
                            std::min(radius, h * 0.5f), ulColor, opt.darkMode);
                }
            } else {
                const bool isDl = opt.showDownload;
                const int64_t spd = isDl ? s.inSpeed : s.outSpeed;
                if (spd <= 0) {
                    continue;
                }
                const float groupGap = std::clamp(slotW * 0.26f, 1.5f * sx, 6.0f * sx);
                const float barW = std::max(2.0f * sx, slotW - groupGap);
                const float bx0 = slotX0 + (slotW - barW) * 0.5f;
                const float radius = std::min(barW * 0.40f, 3.0f * effDpr);
                const float ratio = static_cast<float>(std::clamp(
                        static_cast<double>(spd) / static_cast<double>(scaleMax), 0.0, 1.0));
                const float h = std::clamp(std::max(minVisibleH, ratio * innerH), 0.0f, innerH);
                drawSingleBar(px, W, H, bx0, bottomY - h, bx0 + barW, bottomY,
                        std::min(radius, h * 0.5f), isDl ? dlColor : ulColor, opt.darkMode);
            }
        }
    }

    return slint::Image(buf);
}

} // namespace ZeroWallChart
