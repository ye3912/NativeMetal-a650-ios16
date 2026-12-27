// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#import <Metal/Metal.h>
#include <TargetConditionals.h>
#include <stdint.h>
#include <stdlib.h>
#include <string_view>

// WindowServer (macOS) and backboardd (iOS) can request XR10 formats even when
// extended XR formats are not advertised. FP16 is a private rendering
// convention, not the memory representation of a generic XR10 texture or an
// Apple compression codec.
namespace nm_v2_xr10 {

constexpr bool windowServer(const char *program) {
#if TARGET_OS_OSX
    return program && std::string_view(program) == "WindowServer";
#else
    return program && std::string_view(program) == "backboardd";
#endif
}

inline bool currentProcess() {
    static const bool enabled = windowServer(getprogname());
    return enabled;
}

constexpr bool usesFP16(MTLPixelFormat format, bool compositor = currentProcess()) {
    if (!compositor) return false;
#if TARGET_OS_OSX
    return format == MTLPixelFormatBGRA10_XR;
#else
    // iOS 16 (20H392) QuartzCore in backboardd unconditionally compiles render
    // pipelines such as display_overdrive_lut_gen_lph against
    // RGB10A8_2P_XR10_sRGB (551) even when supportsExtendedXR10Formats is NO
    // and /product/artwork-display-gamut is sRGB. Alias private/public XR10
    // codes (550..555) strictly for backboardd without exposing them in
    // nm_v2_map_mtl_pixel_format or raw IOSurface imports.
    const uint64_t raw = static_cast<uint64_t>(format);
    return raw >= 550ULL && raw <= 555ULL;
#endif
}

constexpr bool private2D(MTLStorageMode storage, MTLTextureType type) {
    return storage == MTLStorageModePrivate && type == MTLTextureType2D;
}

// A display driver may opt in to the same private representation for an
// exact scanout layout. Never infer it from the FourCC or row pitch alone.
using PanelLayout = bool (*)(uint32_t, uint32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

constexpr bool scanout(PanelLayout accepts, uint32_t fourCC, uint64_t planes, uint64_t plane,
                       uint64_t width, uint64_t height, uint64_t planeHeight, uint64_t offset,
                       uint64_t pitch, uint64_t allocation, uint64_t available) {
    if (!accepts || planes != 1 || plane != 0 || offset != 0 || !width || !height || !pitch ||
        planeHeight != height || pitch / 8 < width || allocation / pitch < height ||
        available < (height - 1) * pitch + width * 8) return false;
    return accepts(fourCC, 1, width, height, offset, pitch, allocation);
}

} // namespace nm_v2_xr10
