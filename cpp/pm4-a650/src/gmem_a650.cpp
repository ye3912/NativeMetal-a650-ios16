/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Dedicated Adreno 650v2 (0x06050002, A6XX Gen3) GMEM Path.
 * Reference: Mesa 85fda3b36405 tu_cmd_buffer.cc, tu_clear_blit.cc, tu_pass.cc, fd6_gmem.cc.
 */
#include "pm4_a740/gmem_a650.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <utility>

#include "a6xx-pack.xml.h"
#include "a6xx.xml.h"
#include "adreno-pm4-pack.xml.h"
#include "adreno_pm4.xml.h"
#include "pm4_a740/ubwc_a740.h"

namespace {

using nm::pm4::IbWriter;
using nm::pm4::a650_seqno_dummy_va;

constexpr uint32_t kA650GmemAlignW = 16u;
constexpr uint32_t kA650GmemAlignH = 4u;

constexpr uint32_t align_up_u32(uint32_t v, uint32_t a) {
    return (v + a - 1u) / a * a;
}

uint32_t pixel_format_cpp(uint16_t fmt) {
    switch (fmt) {
        case NM_FMT_A8_UNORM:
        case NM_FMT_R8_UNORM:
        case NM_FMT_R8_UNORM_SRGB:
        case NM_FMT_R8_SNORM:
        case NM_FMT_R8_UINT:
        case NM_FMT_R8_SINT:
        case NM_FMT_STENCIL8:               return 1u;
        case NM_FMT_R16_UNORM:
        case NM_FMT_R16_SNORM:
        case NM_FMT_R16_UINT:
        case NM_FMT_R16_SINT:
        case NM_FMT_R16_FLOAT:
        case NM_FMT_RG8_UNORM:
        case NM_FMT_RG8_UNORM_SRGB:
        case NM_FMT_RG8_SNORM:
        case NM_FMT_RG8_UINT:
        case NM_FMT_RG8_SINT:
        case NM_FMT_B5G6R5_UNORM:
        case NM_FMT_A1BGR5_UNORM:
        case NM_FMT_ABGR4_UNORM:
        case NM_FMT_BGR5A1_UNORM:
        case NM_FMT_DEPTH16_UNORM:          return 2u;
        case NM_FMT_R32_UINT:
        case NM_FMT_R32_SINT:
        case NM_FMT_R32_FLOAT:
        case NM_FMT_RG16_UNORM:
        case NM_FMT_RG16_SNORM:
        case NM_FMT_RG16_UINT:
        case NM_FMT_RG16_SINT:
        case NM_FMT_RG16_FLOAT:
        case NM_FMT_RGBA8_UNORM:
        case NM_FMT_RGBA8_UNORM_SRGB:
        case NM_FMT_RGBA8_SNORM:
        case NM_FMT_RGBA8_UINT:
        case NM_FMT_RGBA8_SINT:
        case NM_FMT_BGRA8_UNORM:
        case NM_FMT_BGRA8_UNORM_SRGB:
        case NM_FMT_RGB10A2_UNORM:
        case NM_FMT_RGB10A2_UINT:
        case NM_FMT_BGR10A2_UNORM:
        case NM_FMT_RG11B10_FLOAT:
        case NM_FMT_RGB9E5_FLOAT:
        case NM_FMT_DEPTH32_FLOAT:          return 4u;
        case NM_FMT_RG32_UINT:
        case NM_FMT_RG32_SINT:
        case NM_FMT_RG32_FLOAT:
        case NM_FMT_RGBA16_UNORM:
        case NM_FMT_RGBA16_SNORM:
        case NM_FMT_RGBA16_UINT:
        case NM_FMT_RGBA16_SINT:
        case NM_FMT_RGBA16_FLOAT:           return 8u;
        case NM_FMT_RGBA32_UINT:
        case NM_FMT_RGBA32_SINT:
        case NM_FMT_RGBA32_FLOAT:           return 16u;
        case NM_FMT_DEPTH32_FLOAT_STENCIL8: return 4u;
        default:                            return 0u;
    }
}

bool is_pure_uint(uint16_t fmt) {
    switch (fmt) {
        case NM_FMT_R8_UINT:
        case NM_FMT_R16_UINT:
        case NM_FMT_RG8_UINT:
        case NM_FMT_R32_UINT:
        case NM_FMT_RG16_UINT:
        case NM_FMT_RGBA8_UINT:
        case NM_FMT_RGB10A2_UINT:
        case NM_FMT_RG32_UINT:
        case NM_FMT_RGBA16_UINT:
        case NM_FMT_RGBA32_UINT:
            return true;
        default:
            return false;
    }
}

bool is_pure_sint(uint16_t fmt) {
    switch (fmt) {
        case NM_FMT_R8_SINT:
        case NM_FMT_R16_SINT:
        case NM_FMT_RG8_SINT:
        case NM_FMT_R32_SINT:
        case NM_FMT_RG16_SINT:
        case NM_FMT_RGBA8_SINT:
        case NM_FMT_RG32_SINT:
        case NM_FMT_RGBA16_SINT:
        case NM_FMT_RGBA32_SINT:
            return true;
        default:
            return false;
    }
}

bool is_pure_int(uint16_t fmt) {
    return is_pure_uint(fmt) || is_pure_sint(fmt);
}

enum a6xx_format map_color_fmt(uint16_t fmt, enum a3xx_color_swap &swap, bool &srgb) {
    swap = WZYX;
    srgb = false;
    switch (fmt) {
        case NM_FMT_A8_UNORM:          return FMT6_A8_UNORM;
        case NM_FMT_R8_UNORM:          return FMT6_8_UNORM;
        case NM_FMT_R8_UNORM_SRGB:     srgb = true; return FMT6_8_UNORM;
        case NM_FMT_R8_SNORM:          return FMT6_8_SNORM;
        case NM_FMT_R8_UINT:           return FMT6_8_UINT;
        case NM_FMT_R8_SINT:           return FMT6_8_SINT;
        case NM_FMT_R16_UNORM:         return FMT6_16_UNORM;
        case NM_FMT_R16_SNORM:         return FMT6_16_SNORM;
        case NM_FMT_R16_UINT:          return FMT6_16_UINT;
        case NM_FMT_R16_SINT:          return FMT6_16_SINT;
        case NM_FMT_R16_FLOAT:         return FMT6_16_FLOAT;
        case NM_FMT_RG8_UNORM:         return FMT6_8_8_UNORM;
        case NM_FMT_RG8_UNORM_SRGB:    srgb = true; return FMT6_8_8_UNORM;
        case NM_FMT_RG8_SNORM:         return FMT6_8_8_SNORM;
        case NM_FMT_RG8_UINT:          return FMT6_8_8_UINT;
        case NM_FMT_RG8_SINT:          return FMT6_8_8_SINT;
        case NM_FMT_B5G6R5_UNORM:      swap = WXYZ; return FMT6_5_6_5_UNORM;
        case NM_FMT_A1BGR5_UNORM:      swap = XYZW; return FMT6_5_5_5_1_UNORM;
        case NM_FMT_ABGR4_UNORM:       swap = XYZW; return FMT6_4_4_4_4_UNORM;
        case NM_FMT_BGR5A1_UNORM:      swap = WXYZ; return FMT6_5_5_5_1_UNORM;
        case NM_FMT_R32_UINT:          return FMT6_32_UINT;
        case NM_FMT_R32_SINT:          return FMT6_32_SINT;
        case NM_FMT_R32_FLOAT:         return FMT6_32_FLOAT;
        case NM_FMT_RG16_UNORM:        return FMT6_16_16_UNORM;
        case NM_FMT_RG16_SNORM:        return FMT6_16_16_SNORM;
        case NM_FMT_RG16_UINT:         return FMT6_16_16_UINT;
        case NM_FMT_RG16_SINT:         return FMT6_16_16_SINT;
        case NM_FMT_RG16_FLOAT:        return FMT6_16_16_FLOAT;
        case NM_FMT_RGBA8_UNORM:       return FMT6_8_8_8_8_UNORM;
        case NM_FMT_RGBA8_UNORM_SRGB:  srgb = true; return FMT6_8_8_8_8_UNORM;
        case NM_FMT_RGBA8_SNORM:       return FMT6_8_8_8_8_SNORM;
        case NM_FMT_RGBA8_UINT:        return FMT6_8_8_8_8_UINT;
        case NM_FMT_RGBA8_SINT:        return FMT6_8_8_8_8_SINT;
        case NM_FMT_BGRA8_UNORM:       swap = WXYZ; return FMT6_8_8_8_8_UNORM;
        case NM_FMT_BGRA8_UNORM_SRGB:  swap = WXYZ; srgb = true; return FMT6_8_8_8_8_UNORM;
        case NM_FMT_RGB10A2_UNORM:     return FMT6_10_10_10_2_UNORM_DEST;
        case NM_FMT_RGB10A2_UINT:      return FMT6_10_10_10_2_UINT;
        case NM_FMT_BGR10A2_UNORM:     swap = WXYZ; return FMT6_10_10_10_2_UNORM_DEST;
        case NM_FMT_RG11B10_FLOAT:     return FMT6_11_11_10_FLOAT;
        case NM_FMT_RGB9E5_FLOAT:      return FMT6_9_9_9_E5_FLOAT;
        case NM_FMT_RG32_UINT:         return FMT6_32_32_UINT;
        case NM_FMT_RG32_SINT:         return FMT6_32_32_SINT;
        case NM_FMT_RG32_FLOAT:        return FMT6_32_32_FLOAT;
        case NM_FMT_RGBA16_UNORM:      return FMT6_16_16_16_16_UNORM;
        case NM_FMT_RGBA16_SNORM:      return FMT6_16_16_16_16_SNORM;
        case NM_FMT_RGBA16_UINT:       return FMT6_16_16_16_16_UINT;
        case NM_FMT_RGBA16_SINT:       return FMT6_16_16_16_16_SINT;
        case NM_FMT_RGBA16_FLOAT:      return FMT6_16_16_16_16_FLOAT;
        case NM_FMT_RGBA32_UINT:       return FMT6_32_32_32_32_UINT;
        case NM_FMT_RGBA32_SINT:       return FMT6_32_32_32_32_SINT;
        case NM_FMT_RGBA32_FLOAT:      return FMT6_32_32_32_32_FLOAT;
        default:                       return FMT6_NONE;
    }
}

enum a6xx_depth_format map_depth_fmt(uint16_t fmt) {
    switch (fmt) {
        case NM_FMT_DEPTH16_UNORM:          return DEPTH6_16;
        case NM_FMT_DEPTH32_FLOAT:
        case NM_FMT_DEPTH32_FLOAT_STENCIL8: return DEPTH6_32;
        default:                            return DEPTH6_NONE;
    }
}

enum a3xx_msaa_samples map_samples(uint32_t sample_count, bool &msaa_disable) {
    switch (sample_count) {
        case 2:  msaa_disable = false; return MSAA_TWO;
        case 4:  msaa_disable = false; return MSAA_FOUR;
        default: msaa_disable = true;  return MSAA_ONE;
    }
}

enum a6xx_2d_ifmt map_a2d_ifmt(uint16_t fmt, bool srgb) {
    if (srgb) return R2D_UNORM8_SRGB;
    switch (fmt) {
        case NM_FMT_R8_SNORM:
        case NM_FMT_RG8_SNORM:
        case NM_FMT_RGBA8_SNORM:
            return R2D_UNORM8;
        case NM_FMT_R8_UINT:
        case NM_FMT_R8_SINT:
        case NM_FMT_RG8_UINT:
        case NM_FMT_RG8_SINT:
        case NM_FMT_RGBA8_UINT:
        case NM_FMT_RGBA8_SINT:
            return R2D_INT8;
        case NM_FMT_R16_UINT:
        case NM_FMT_R16_SINT:
        case NM_FMT_RG16_UINT:
        case NM_FMT_RG16_SINT:
        case NM_FMT_RGBA16_UINT:
        case NM_FMT_RGBA16_SINT:
            return R2D_INT16;
        case NM_FMT_R32_UINT:
        case NM_FMT_R32_SINT:
        case NM_FMT_RG32_UINT:
        case NM_FMT_RG32_SINT:
        case NM_FMT_RGBA32_UINT:
        case NM_FMT_RGBA32_SINT:
            return R2D_INT32;
        case NM_FMT_R16_FLOAT:
        case NM_FMT_RG16_FLOAT:
        case NM_FMT_RGBA16_FLOAT:
        case NM_FMT_RGB10A2_UNORM:
        case NM_FMT_BGR10A2_UNORM:
        case NM_FMT_RG11B10_FLOAT:
            return R2D_FLOAT16;
        case NM_FMT_R16_UNORM:
        case NM_FMT_RG16_UNORM:
        case NM_FMT_RGBA16_UNORM:
        case NM_FMT_R32_FLOAT:
        case NM_FMT_RG32_FLOAT:
        case NM_FMT_RGBA32_FLOAT:
            return R2D_FLOAT32;
        default:
            return R2D_UNORM8;
    }
}

enum a6xx_sp_a2d_output_ifmt_type map_a2d_output_ifmt_type(uint16_t fmt) {
    if (is_pure_uint(fmt)) return OUTPUT_IFMT_2D_UINT;
    if (is_pure_sint(fmt)) return OUTPUT_IFMT_2D_SINT;
    return OUTPUT_IFMT_2D_FLOAT;
}

uint32_t pack_marker(enum a6xx_marker mode, bool uses_gmem) {
    return A6XX_CP_SET_MARKER_0_MODE(mode) |
           (uses_gmem ? A6XX_CP_SET_MARKER_0_USES_GMEM : 0u);
}

/* Direct Mesa tu_emit_raw_event_write<A6XX> (tu_cmd_buffer.cc:170-186):
 * emits native CP_EVENT_WRITE (never A7XX CP_EVENT_WRITE7). */
NmEmitStatus emit_a6_event(IbWriter &writer, enum vgt_event_type ev, bool needs_seqno) {
    if (needs_seqno) {
        const uint64_t seqno_va = a650_seqno_dummy_va();
        if (seqno_va == 0ULL) {
            return writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
        }
        const uint32_t pkt[4] = {
            CP_EVENT_WRITE_0_EVENT(ev),
            static_cast<uint32_t>(seqno_va & 0xFFFFFFFFULL),
            static_cast<uint32_t>((seqno_va >> 32u) & 0xFFFFFFFFULL),
            0u,
        };
        return writer.emit_a6xx_event_raw(pkt, 4);
    }
    const uint32_t w0 = CP_EVENT_WRITE_0_EVENT(ev);
    return writer.emit_a6xx_event_raw(&w0, 1);
}

void extract_stencil_actions(const NmRenderPassAttachmentDesc &ds,
                             uint32_t &out_load, uint32_t &out_store) {
    if ((ds.flags & NM_ATT_FLAG_HAS_STENCIL_ACTIONS) != 0u) {
        out_load = (ds.flags >> NM_ATT_FLAG_STENCIL_LOAD_SHIFT) & 0x3u;
        out_store = (ds.flags >> NM_ATT_FLAG_STENCIL_STORE_SHIFT) & 0x3u;
    } else {
        out_load = ds.load_action;
        out_store = ds.store_action;
    }
}

bool color_store_uses_cp_blit(const NmRenderPassAttachmentDesc &att,
                              uint32_t sample_count,
                              uint32_t render_w,
                              uint32_t render_h) {
    if ((sample_count ? sample_count : 1u) != 1u || att.va == 0ULL) return false;
    if (att.store_action != NM_STORE_ACTION_STORE) return false;
    if (att.layout != NM_LAYOUT_LINEAR && att.layout != NM_LAYOUT_TILED_6_3 &&
        att.layout != NM_LAYOUT_UBWC_4) {
        return false;
    }
    enum a3xx_color_swap sw = WZYX;
    bool srgb = false;
    if (map_color_fmt(att.pixel_format, sw, srgb) == FMT6_NONE) return false;
    const uint64_t cpp = pixel_format_cpp(att.pixel_format);
    if (cpp == 0u) return false;
    const uint32_t aligned_w = align_up_u32(render_w, kA650GmemAlignW);
    const uint32_t aligned_h = align_up_u32(render_h, kA650GmemAlignH);
    if (att.layout == NM_LAYOUT_LINEAR &&
        !(att.stride_bytes >= static_cast<uint64_t>(aligned_w) * cpp &&
          att.size_bytes >= static_cast<uint64_t>(att.stride_bytes) * aligned_h)) {
        return true;
    }
    if (att.load_action == NM_LOAD_ACTION_LOAD) return false;
    return (aligned_w > render_w && att.width > render_w) ||
           (aligned_h > render_h && att.height > render_h);
}

bool resolve_needs_cp_blit(const NmRenderPassAttachmentDesc &dst,
                           uint32_t render_w, uint32_t render_h) {
    if (!nm_a650_gmem_blit_can_resolve(dst.pixel_format)) return true;
    if (dst.layout != NM_LAYOUT_LINEAR) return false;
    const uint64_t cpp = pixel_format_cpp(dst.pixel_format);
    const uint64_t aligned_w = align_up_u32(render_w, kA650GmemAlignW);
    const uint64_t aligned_h = align_up_u32(render_h, kA650GmemAlignH);
    return !(dst.stride_bytes >= aligned_w * cpp &&
             dst.size_bytes >= static_cast<uint64_t>(dst.stride_bytes) * aligned_h);
}

bool att_safe_for_a650_gmem(const NmRenderPassAttachmentDesc &att,
                            uint32_t render_w, uint32_t render_h,
                            uint32_t cpp, uint32_t samples,
                            bool is_color, bool is_resolve_target) {
    if (att.width < render_w || att.height < render_h) return false;
    if (att.layout != NM_LAYOUT_LINEAR && att.layout != NM_LAYOUT_TILED_6_3 &&
        att.layout != NM_LAYOUT_UBWC_4) {
        return false;
    }
    if (cpp == 0u) return false;
    const uint32_t eff_samples = samples ? samples : 1u;

    if (!is_resolve_target) {
        if (att.load_action != NM_LOAD_ACTION_DONT_CARE &&
            att.load_action != NM_LOAD_ACTION_LOAD &&
            att.load_action != NM_LOAD_ACTION_CLEAR) {
            return false;
        }
        const bool is_msaa_res =
            (att.store_action == NM_STORE_ACTION_MULTISAMPLE_RESOLVE ||
             att.store_action == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE);
        if (att.store_action != NM_STORE_ACTION_DONT_CARE &&
            att.store_action != NM_STORE_ACTION_STORE &&
            !(is_color && is_msaa_res && eff_samples > 1u)) {
            return false;
        }
    }

    if (att.pixel_format == NM_FMT_STENCIL8 || att.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8) {
        const bool is_s8_only = (att.pixel_format == NM_FMT_STENCIL8);
        if (is_resolve_target || (is_s8_only && att.layout == NM_LAYOUT_UBWC_4)) return false;
        uint32_t s_load = 0u, s_store = 0u;
        extract_stencil_actions(att, s_load, s_store);
        if (s_load > NM_LOAD_ACTION_CLEAR ||
            (s_store != NM_STORE_ACTION_DONT_CARE && s_store != NM_STORE_ACTION_STORE)) {
            return false;
        }
        const bool depth_io = !is_s8_only &&
            (att.load_action == NM_LOAD_ACTION_LOAD || att.store_action == NM_STORE_ACTION_STORE);
        const bool stencil_io = (s_load == NM_LOAD_ACTION_LOAD || s_store == NM_STORE_ACTION_STORE);
        if (!depth_io && !stencil_io) {
            return (att.va & 0x3FULL) == 0ULL && (att.stride_bytes & 0x3Fu) == 0u;
        }
        const uint32_t aw = align_up_u32(render_w, kA650GmemAlignW);
        const uint32_t ah = align_up_u32(render_h, kA650GmemAlignH);
        if (!is_s8_only && att.layout == NM_LAYOUT_UBWC_4) {
            NmA740Ubwc4Layout ubwc{};
            uint64_t pva = 0ULL, fva = 0ULL;
            if (nm_a740_resolve_att_ubwc4(&att, eff_samples, &pva, &fva, &ubwc) != NM_EMIT_OK) return false;
            if (ubwc.pixel_pitch < static_cast<uint64_t>(aw) * ubwc.cpp || ubwc.pixel_height_aligned < ah) return false;
            uint64_t st_off = 0ULL;
            NmA740Tiled63Layout st_l{};
            if (nm_a740_compute_d32s8_stencil_plane_ubwc(att.width, att.height, eff_samples, &st_off, &st_l) != NM_EMIT_OK) return false;
            return st_l.pixel_pitch >= static_cast<uint64_t>(aw) * st_l.cpp &&
                   st_l.pixel_height_aligned >= ah && att.size_bytes >= st_off + st_l.layer_size;
        }
        if (att.layout != NM_LAYOUT_TILED_6_3) return false;
        NmA740Tiled63Layout tiled{};
        if (nm_a740_validate_tiled63_surface(att.va, att.size_bytes, 1u, att.width, att.height,
                                             att.stride_bytes, att.pixel_format, eff_samples, 1u, &tiled) != NM_EMIT_OK) {
            return false;
        }
        if (tiled.pixel_pitch < static_cast<uint64_t>(aw) * tiled.cpp || tiled.pixel_height_aligned < ah) return false;
        if (!is_s8_only) {
            uint64_t st_off = 0ULL;
            NmA740Tiled63Layout st_l{};
            if (nm_a740_compute_d32s8_stencil_plane(att.width, att.height, att.stride_bytes, eff_samples, &st_off, &st_l) != NM_EMIT_OK) return false;
            if (st_l.pixel_pitch < static_cast<uint64_t>(aw) * st_l.cpp || st_l.pixel_height_aligned < ah ||
                att.size_bytes < st_off + st_l.layer_size) {
                return false;
            }
        }
        return true;
    }

    const bool needs_mem_io = is_resolve_target ||
        (att.load_action == NM_LOAD_ACTION_LOAD) ||
        (att.store_action == NM_STORE_ACTION_STORE) ||
        (att.store_action == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE);
    if (!is_color && needs_mem_io && att.layout == NM_LAYOUT_LINEAR) return false;

    const uint32_t aw = align_up_u32(render_w, kA650GmemAlignW);
    const uint32_t ah = align_up_u32(render_h, kA650GmemAlignH);
    if (att.layout == NM_LAYOUT_UBWC_4) {
        if (!needs_mem_io && att.va == 0ULL) return (att.stride_bytes & 0x3Fu) == 0u;
        NmA740Ubwc4Layout ubwc{};
        uint64_t pva = 0ULL, fva = 0ULL;
        if (nm_a740_resolve_att_ubwc4(&att, eff_samples, &pva, &fva, &ubwc) != NM_EMIT_OK) return false;
        return ubwc.pixel_pitch >= static_cast<uint64_t>(aw) * ubwc.cpp && ubwc.pixel_height_aligned >= ah;
    }
    if (att.layout == NM_LAYOUT_TILED_6_3) {
        if (!needs_mem_io && att.va == 0ULL) return (att.stride_bytes & 0x3Fu) == 0u;
        NmA740Tiled63Layout tiled{};
        if (nm_a740_validate_tiled63_surface(att.va, att.size_bytes, 1u, att.width, att.height,
                                             att.stride_bytes, att.pixel_format, eff_samples, 1u, &tiled) != NM_EMIT_OK) {
            return false;
        }
        return tiled.pixel_pitch >= static_cast<uint64_t>(aw) * tiled.cpp && tiled.pixel_height_aligned >= ah;
    }
    if (!needs_mem_io) {
        return (att.va & 0x3FULL) == 0ULL && (att.stride_bytes & 0x3Fu) == 0u;
    }
    if (att.va == 0ULL || (att.va & 0x3FULL) != 0ULL) return false;
    if (att.stride_bytes == 0u || (att.stride_bytes & 0x3Fu) != 0u) return false;

    if (is_resolve_target && !nm_a650_gmem_blit_can_resolve(att.pixel_format)) {
        const uint64_t min_row = static_cast<uint64_t>(render_w) * cpp;
        return att.stride_bytes >= min_row && att.size_bytes >= static_cast<uint64_t>(att.stride_bytes) * render_h;
    }
    if (!is_resolve_target && is_color && eff_samples == 1u && att.layout == NM_LAYOUT_LINEAR &&
        att.load_action != NM_LOAD_ACTION_LOAD && att.store_action == NM_STORE_ACTION_STORE) {
        const uint64_t row_bytes = static_cast<uint64_t>(render_w) * cpp;
        const uint64_t min_bytes = static_cast<uint64_t>(render_h - 1u) * att.stride_bytes + row_bytes;
        return att.stride_bytes >= row_bytes && att.size_bytes >= min_bytes;
    }
    const uint64_t eff_cpp = static_cast<uint64_t>(cpp) * eff_samples;
    if ((render_w % kA650GmemAlignW == 0u) && (render_h % kA650GmemAlignH == 0u)) {
        return att.stride_bytes >= static_cast<uint64_t>(render_w) * eff_cpp &&
               att.size_bytes >= static_cast<uint64_t>(att.stride_bytes) * render_h;
    }
    return att.stride_bytes >= static_cast<uint64_t>(aw) * eff_cpp &&
           att.size_bytes >= static_cast<uint64_t>(att.stride_bytes) * ah;
}

enum class Aspect { Color, Depth, Stencil };

struct Rects {
    struct R { uint32_t x0, y0, x2, y2; };
    R mem;
    R clr;
};

bool compute_rects(const NmRenderPassBeginPayload &rp, const NmA740GmemTilePlan &plan,
                   const nm::pm4::NmA740GmemClipRect *clip, Rects &out) {
    if (rp.render_width == 0u || rp.render_height == 0u ||
        plan.resolve_w_aligned == 0u || plan.resolve_h_aligned == 0u) {
        return false;
    }
    if (!clip) {
        out.mem = {0u, 0u, plan.resolve_w_aligned - 1u, plan.resolve_h_aligned - 1u};
        out.clr = {0u, 0u, rp.render_width - 1u, rp.render_height - 1u};
        return true;
    }
    if (clip->x0 >= clip->x1 || clip->y0 >= clip->y1 ||
        (clip->x0 % kA650GmemAlignW) != 0u || (clip->x1 % kA650GmemAlignW) != 0u ||
        (clip->y0 % kA650GmemAlignH) != 0u || (clip->y1 % kA650GmemAlignH) != 0u ||
        clip->x1 > plan.resolve_w_aligned || clip->y1 > plan.resolve_h_aligned ||
        clip->x0 >= rp.render_width || clip->y0 >= rp.render_height) {
        return false;
    }
    out.mem = {clip->x0, clip->y0, clip->x1 - 1u, clip->y1 - 1u};
    out.clr = {clip->x0, clip->y0,
               std::min(clip->x1, rp.render_width) - 1u,
               std::min(clip->y1, rp.render_height) - 1u};
    return true;
}

NmEmitStatus emit_a650_blit_clear(IbWriter &writer,
                                  const NmRenderPassAttachmentDesc &att,
                                  uint32_t gmem_offset,
                                  uint32_t sample_count,
                                  uint32_t buffer_id,
                                  Aspect aspect,
                                  const uint32_t clear_vals[4],
                                  uint32_t x0, uint32_t y0, uint32_t x2, uint32_t y2) {
    bool msaa_dis = true;
    const auto hw_samples = map_samples(sample_count ? sample_count : 1u, msaa_dis);
    enum a3xx_color_swap sw = WZYX;
    bool srgb = false;
    enum a6xx_format hw_fmt = FMT6_NONE;
    if (aspect == Aspect::Stencil) {
        hw_fmt = FMT6_8_UINT;
    } else if (aspect == Aspect::Depth) {
        if (att.pixel_format == NM_FMT_DEPTH16_UNORM) hw_fmt = FMT6_16_UNORM;
        else if (att.pixel_format == NM_FMT_DEPTH32_FLOAT ||
                 att.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8) hw_fmt = FMT6_32_FLOAT;
        else return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    } else {
        hw_fmt = map_color_fmt(att.pixel_format, sw, srgb);
        if (hw_fmt == FMT6_NONE) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    }

    const auto rc1 = A6XX_RB_RESOLVE_CNTL_1(.x = x0, .y = y0);
    const auto rc2 = A6XX_RB_RESOLVE_CNTL_2(.x = x2, .y = y2);
    const uint32_t rc12[2] = {static_cast<uint32_t>(rc1.value), static_cast<uint32_t>(rc2.value)};
    NmEmitStatus st = writer.emit_pkt4(rc1.reg, rc12, 2);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_RB_RESOLVE_GMEM_BUFFER_INFO(.samples = hw_samples));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_RB_RESOLVE_SYSTEM_BUFFER_INFO(.color_format = hw_fmt));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_RB_RESOLVE_OPERATION(
        .type = BLIT_EVENT_CLEAR, .clear_mask = 0xFu, .buffer_id = buffer_id));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_RB_RESOLVE_GMEM_BUFFER_BASE(.dword = gmem_offset));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_RB_RESOLVE_CNTL_0(.yuv_plane_id = 0));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt4(REG_A6XX_RB_RESOLVE_CLEAR_COLOR_DW0, clear_vals, 4);
    if (st != NM_EMIT_OK) return st;
    return emit_a6_event(writer, CCU_RESOLVE, false);
}

NmEmitStatus emit_a650_blit_load_store(IbWriter &writer,
                                       const NmRenderPassAttachmentDesc &att,
                                       uint32_t gmem_offset,
                                       uint32_t gmem_sample_count,
                                       uint32_t sys_sample_count,
                                       uint32_t buffer_id,
                                       Aspect aspect,
                                       enum a6xx_blit_event_type op_type,
                                       uint32_t x0, uint32_t y0, uint32_t x2, uint32_t y2) {
    bool gmem_dis = true, sys_dis = true;
    const auto gmem_hw_samples = map_samples(gmem_sample_count ? gmem_sample_count : 1u, gmem_dis);
    const uint32_t eff_sys_samples = sys_sample_count ? sys_sample_count : 1u;
    const auto sys_hw_samples = map_samples(eff_sys_samples, sys_dis);

    const bool is_ds = (aspect != Aspect::Color);
    enum a3xx_color_swap sw = WZYX;
    bool srgb = false;
    enum a6xx_format hw_fmt = FMT6_NONE;
    bool is_ubwc = false;
    uint64_t pixel_va = att.va;
    uint64_t flag_va = att.va;
    uint32_t eff_pitch = att.stride_bytes;
    NmA740Ubwc4Layout ubwc{};

    if (aspect == Aspect::Stencil) {
        if (att.layout != NM_LAYOUT_TILED_6_3 &&
            !(att.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 && att.layout == NM_LAYOUT_UBWC_4)) {
            return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        }
        hw_fmt = FMT6_8_UINT;
        if (att.pixel_format == NM_FMT_STENCIL8) {
            NmA740Tiled63Layout t{};
            NmEmitStatus tst = nm_a740_validate_tiled63_surface(att.va, att.size_bytes, 1u,
                att.width, att.height, att.stride_bytes, NM_FMT_STENCIL8, eff_sys_samples, 1u, &t);
            if (tst != NM_EMIT_OK) return tst;
            pixel_va = att.va;
            eff_pitch = t.pixel_pitch;
        } else if (att.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 && att.layout == NM_LAYOUT_UBWC_4) {
            NmA740Ubwc4Layout d{};
            NmEmitStatus ust = nm_a740_validate_ubwc4_surface(att.va, att.size_bytes, 1u,
                att.width, att.height, att.stride_bytes, NM_FMT_DEPTH32_FLOAT_STENCIL8,
                eff_sys_samples, 1u, 1u, &d);
            if (ust != NM_EMIT_OK) return ust;
            uint64_t st_off = 0ULL;
            NmA740Tiled63Layout st_l{};
            ust = nm_a740_compute_d32s8_stencil_plane_ubwc(att.width, att.height, eff_sys_samples, &st_off, &st_l);
            if (ust != NM_EMIT_OK) return ust;
            pixel_va = att.va + st_off;
            eff_pitch = st_l.pixel_pitch;
        } else if (att.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8) {
            NmA740Tiled63Layout d{};
            NmEmitStatus tst = nm_a740_validate_tiled63_surface(att.va, att.size_bytes, 1u,
                att.width, att.height, att.stride_bytes, NM_FMT_DEPTH32_FLOAT_STENCIL8,
                eff_sys_samples, 1u, &d);
            if (tst != NM_EMIT_OK) return tst;
            uint64_t st_off = 0ULL;
            NmA740Tiled63Layout st_l{};
            tst = nm_a740_compute_d32s8_stencil_plane(att.width, att.height, att.stride_bytes,
                                                      eff_sys_samples, &st_off, &st_l);
            if (tst != NM_EMIT_OK) return tst;
            pixel_va = att.va + st_off;
            eff_pitch = st_l.pixel_pitch;
        } else {
            return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        }
    } else if (aspect == Aspect::Depth) {
        if (att.layout == NM_LAYOUT_LINEAR) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        if (att.pixel_format == NM_FMT_DEPTH16_UNORM) hw_fmt = FMT6_16_UNORM;
        else if (att.pixel_format == NM_FMT_DEPTH32_FLOAT ||
                 att.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8) hw_fmt = FMT6_32_FLOAT;
        else return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        is_ubwc = (att.layout == NM_LAYOUT_UBWC_4);
        if (is_ubwc) {
            NmEmitStatus ust = nm_a740_resolve_att_ubwc4(&att, eff_sys_samples, &pixel_va, &flag_va, &ubwc);
            if (ust != NM_EMIT_OK) return ust;
        } else if (att.layout == NM_LAYOUT_TILED_6_3) {
            NmA740Tiled63Layout t{};
            NmEmitStatus tst = nm_a740_validate_tiled63_surface(att.va, att.size_bytes, 1u,
                att.width, att.height, att.stride_bytes, att.pixel_format, eff_sys_samples, 1u, &t);
            if (tst != NM_EMIT_OK) return tst;
        }
    } else {
        hw_fmt = map_color_fmt(att.pixel_format, sw, srgb);
        if (hw_fmt == FMT6_NONE) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        is_ubwc = (att.layout == NM_LAYOUT_UBWC_4);
        if (is_ubwc) {
            NmEmitStatus ust = nm_a740_resolve_att_ubwc4(&att, eff_sys_samples, &pixel_va, &flag_va, &ubwc);
            if (ust != NM_EMIT_OK) return ust;
        } else if (att.layout == NM_LAYOUT_TILED_6_3) {
            NmA740Tiled63Layout t{};
            NmEmitStatus tst = nm_a740_validate_tiled63_surface(att.va, att.size_bytes, 1u,
                att.width, att.height, att.stride_bytes, att.pixel_format, eff_sys_samples, 1u, &t);
            if (tst != NM_EMIT_OK) return tst;
        }
    }

    const auto tile_mode = (is_ds || is_ubwc || att.layout == NM_LAYOUT_TILED_6_3) ? TILE6_3 : TILE6_LINEAR;
    const enum a3xx_color_swap eff_sw = (tile_mode != TILE6_LINEAR) ? WZYX : sw;

    const auto rc1 = A6XX_RB_RESOLVE_CNTL_1(.x = x0, .y = y0);
    const auto rc2 = A6XX_RB_RESOLVE_CNTL_2(.x = x2, .y = y2);
    const uint32_t rc12[2] = {static_cast<uint32_t>(rc1.value), static_cast<uint32_t>(rc2.value)};
    NmEmitStatus st = writer.emit_pkt4(rc1.reg, rc12, 2);
    if (st != NM_EMIT_OK) return st;

    st = writer.emit_reg32(A6XX_RB_RESOLVE_GMEM_BUFFER_INFO(.samples = gmem_hw_samples));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_RB_RESOLVE_CNTL_0(.yuv_plane_id = 0));
    if (st != NM_EMIT_OK) return st;
    const bool pure_int = !is_ds && is_pure_int(att.pixel_format);
    st = writer.emit_reg32(A6XX_RB_RESOLVE_OPERATION(
        .type = op_type,
        .sample_0 = is_ds || pure_int,
        .depth = is_ds,
        .clear_mask = 0u,
        .buffer_id = buffer_id));
    if (st != NM_EMIT_OK) return st;

    const auto sys_info = A6XX_RB_RESOLVE_SYSTEM_BUFFER_INFO(
        .tile_mode = tile_mode, .flags = is_ubwc, .samples = sys_hw_samples,
        .color_swap = eff_sw, .color_format = hw_fmt);
    const auto sys_base = pack_A6XX_RB_RESOLVE_SYSTEM_BUFFER_BASE({.qword = pixel_va});
    const auto sys_pitch = A6XX_RB_RESOLVE_SYSTEM_BUFFER_PITCH(.rb_resolve_system_buffer_pitch = eff_pitch);
    const uint32_t sys_words[4] = {
        static_cast<uint32_t>(sys_info.value),
        static_cast<uint32_t>(sys_base.value & 0xFFFFFFFFu),
        static_cast<uint32_t>((sys_base.value >> 32u) & 0xFFFFFFFFu),
        static_cast<uint32_t>(sys_pitch.value),
    };
    st = writer.emit_pkt4(REG_A6XX_RB_RESOLVE_SYSTEM_BUFFER_INFO, sys_words, 4);
    if (st != NM_EMIT_OK) return st;

    const uint32_t flag_words[3] = {
        is_ubwc ? static_cast<uint32_t>(flag_va & 0xFFFFFFFFu) : 0u,
        is_ubwc ? static_cast<uint32_t>((flag_va >> 32u) & 0xFFFFFFFFu) : 0u,
        is_ubwc ? ubwc.flag_pitch_reg_val : 0u,
    };
    st = writer.emit_pkt4(REG_A6XX_RB_RESOLVE_SYSTEM_FLAG_BUFFER_BASE, flag_words, 3);
    if (st != NM_EMIT_OK) return st;

    st = writer.emit_reg32(A6XX_RB_RESOLVE_GMEM_BUFFER_BASE(.dword = gmem_offset));
    if (st != NM_EMIT_OK) return st;

    return emit_a6_event(writer, CCU_RESOLVE, false);
}

/* Exact Mesa tu_clear_blit.cc:5791-5887 store_cp_blit<A6XX> with A650 gmem_base = 0x0. */
NmEmitStatus emit_a650_store_cp_blit(IbWriter &writer,
                                     const NmRenderPassAttachmentDesc &dst_1x,
                                     uint32_t gmem_offset,
                                     uint32_t gmem_sample_count,
                                     uint32_t gmem_cpp,
                                     uint32_t bin_w,
                                     uint32_t render_w,
                                     uint32_t render_h) {
    if (gmem_sample_count == 0u || render_w == 0u || render_h == 0u ||
        dst_1x.width < render_w || dst_1x.height < render_h) {
        return NM_EMIT_ERR_INVALID_ARGUMENT;
    }
    enum a3xx_color_swap dst_sw = WZYX;
    bool dst_srgb = false;
    const auto dst_hw_fmt = map_color_fmt(dst_1x.pixel_format, dst_sw, dst_srgb);
    if (dst_hw_fmt == FMT6_NONE) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    const auto src_hw_fmt = (dst_hw_fmt == FMT6_10_10_10_2_UNORM_DEST)
        ? FMT6_10_10_10_2_UNORM : dst_hw_fmt;
    const auto sp_hw_fmt = (dst_hw_fmt == FMT6_10_10_10_2_UNORM_DEST)
        ? FMT6_16_16_16_16_FLOAT : dst_hw_fmt;
    const auto dst_ifmt = map_a2d_ifmt(dst_1x.pixel_format, dst_srgb);

    const bool dst_ubwc = (dst_1x.layout == NM_LAYOUT_UBWC_4);
    NmA740Ubwc4Layout ubwc{};
    uint64_t dst_ubwc_pva = dst_1x.va, dst_ubwc_fva = 0ULL;
    if (dst_ubwc) {
        NmEmitStatus ust = nm_a740_resolve_att_ubwc4(&dst_1x, 1u, &dst_ubwc_pva, &dst_ubwc_fva, &ubwc);
        if (ust != NM_EMIT_OK) return ust;
    } else if (dst_1x.layout == NM_LAYOUT_TILED_6_3) {
        NmA740Tiled63Layout t{};
        NmEmitStatus tst = nm_a740_validate_tiled63_surface(dst_1x.va, dst_1x.size_bytes, 1u,
            dst_1x.width, dst_1x.height, dst_1x.stride_bytes, dst_1x.pixel_format, 1u, 1u, &t);
        if (tst != NM_EMIT_OK) return tst;
    } else if (dst_1x.va == 0ULL || (dst_1x.va & 0x3FULL) != 0ULL ||
               dst_1x.stride_bytes == 0u || (dst_1x.stride_bytes & 0x3Fu) != 0u) {
        return NM_EMIT_ERR_INVALID_ALIGNMENT;
    }

    const auto dst_tile = (dst_ubwc || dst_1x.layout == NM_LAYOUT_TILED_6_3) ? TILE6_3 : TILE6_LINEAR;
    const enum a3xx_color_swap dst_eff_sw = (dst_tile != TILE6_LINEAR) ? WZYX : dst_sw;
    const uint64_t dst_pixel_va = dst_ubwc ? dst_ubwc_pva : dst_1x.va;

    bool dummy_dis = false;
    const auto gmem_hw_samples = map_samples(gmem_sample_count, dummy_dis);
    /* A650 CRITICAL: gmem_base = 0x0 (NOT A740's 0x01000000)! */
    const uint64_t gmem_va = NM_A650_GMEM_BASE_VA + static_cast<uint64_t>(gmem_offset);

    const auto d_tl = GRAS_A2D_DEST_TL(A6XX, .x = 0, .y = 0);
    const auto d_br = GRAS_A2D_DEST_BR(A6XX, .x = render_w - 1u, .y = render_h - 1u);
    const uint32_t dest_rect[2] = {static_cast<uint32_t>(d_tl.value), static_cast<uint32_t>(d_br.value)};
    NmEmitStatus st = writer.emit_pkt4(d_tl.reg, dest_rect, 2);
    if (st != NM_EMIT_OK) return st;

    const auto sx0 = GRAS_A2D_SRC_XMIN(A6XX, .gras_a2d_src_xmin = 0);
    const auto sx1 = GRAS_A2D_SRC_XMAX(A6XX, .gras_a2d_src_xmax = static_cast<int32_t>(render_w - 1u));
    const auto sy0 = GRAS_A2D_SRC_YMIN(A6XX, .gras_a2d_src_ymin = 0);
    const auto sy1 = GRAS_A2D_SRC_YMAX(A6XX, .gras_a2d_src_ymax = static_cast<int32_t>(render_h - 1u));
    const uint32_t src_rect[4] = {
        static_cast<uint32_t>(sx0.value), static_cast<uint32_t>(sx1.value),
        static_cast<uint32_t>(sy0.value), static_cast<uint32_t>(sy1.value),
    };
    st = writer.emit_pkt4(sx0.reg, src_rect, 4);
    if (st != NM_EMIT_OK) return st;

    st = writer.emit_reg32(A6XX_RB_A2D_PIXEL_CNTL(.pixel_op = PIXEL_OP_DISABLED));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_RB_A2D_BLT_CNTL(
        .rotate = ROTATE_0, .solid_color = false, .color_format = dst_hw_fmt,
        .scissor = true, .mask = 0xFu, .ifmt = dst_ifmt));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(GRAS_A2D_BLT_CNTL(
        A6XX, .rotate = ROTATE_0, .solid_color = false, .color_format = dst_hw_fmt,
        .scissor = true, .mask = 0xFu, .ifmt = dst_ifmt));
    if (st != NM_EMIT_OK) return st;
    const bool dst_half_prec =
        (dst_1x.pixel_format == NM_FMT_R16_FLOAT || dst_1x.pixel_format == NM_FMT_RG16_FLOAT ||
         dst_1x.pixel_format == NM_FMT_RGBA16_FLOAT || dst_1x.pixel_format == NM_FMT_RG11B10_FLOAT);
    st = writer.emit_reg32(SP_A2D_OUTPUT_INFO(
        A6XX, .half_precision = dst_half_prec,
        .ifmt_type = map_a2d_output_ifmt_type(dst_1x.pixel_format),
        .color_format = sp_hw_fmt, .srgb = dst_srgb, .mask = 0xFu));
    if (st != NM_EMIT_OK) return st;

    const auto dst_info = A6XX_RB_A2D_DEST_BUFFER_INFO(
        .color_format = dst_hw_fmt, .tile_mode = dst_tile, .color_swap = dst_eff_sw,
        .flags = dst_ubwc, .srgb = dst_srgb);
    const auto dst_pitch = A6XX_RB_A2D_DEST_BUFFER_PITCH(.rb_a2d_dest_buffer_pitch = dst_1x.stride_bytes);
    const uint32_t dst_regs[4] = {
        static_cast<uint32_t>(dst_info.value),
        static_cast<uint32_t>(dst_pixel_va & 0xFFFFFFFFu),
        static_cast<uint32_t>((dst_pixel_va >> 32u) & 0xFFFFFFFFu),
        static_cast<uint32_t>(dst_pitch.value),
    };
    st = writer.emit_pkt4(dst_info.reg, dst_regs, 4);
    if (st != NM_EMIT_OK) return st;

    const uint32_t dst_flag_regs[3] = {
        dst_ubwc ? static_cast<uint32_t>(dst_ubwc_fva & 0xFFFFFFFFu) : 0u,
        dst_ubwc ? static_cast<uint32_t>((dst_ubwc_fva >> 32u) & 0xFFFFFFFFu) : 0u,
        dst_ubwc ? ubwc.flag_pitch_reg_val : 0u,
    };
    st = writer.emit_pkt4(REG_A6XX_RB_A2D_DEST_FLAG_BUFFER_BASE, dst_flag_regs, 3);
    if (st != NM_EMIT_OK) return st;

    const bool pure_int = is_pure_int(dst_1x.pixel_format);
    const auto src_info = TPL1_A2D_SRC_TEXTURE_INFO(
        A6XX, .color_format = src_hw_fmt, .tile_mode = TILE6_2, .color_swap = WZYX,
        .flags = false, .srgb = dst_srgb, .samples = gmem_hw_samples,
        .samples_average = (gmem_sample_count > 1u) && !pure_int,
        .unk20 = true, .unk22 = true);
    const auto src_size = TPL1_A2D_SRC_TEXTURE_SIZE(A6XX, .width = render_w, .height = render_h);
    const auto src_pitch = TPL1_A2D_SRC_TEXTURE_PITCH(A6XX, .pitch = bin_w * gmem_cpp);
    const uint32_t src_regs[5] = {
        static_cast<uint32_t>(src_info.value),
        static_cast<uint32_t>(src_size.value),
        static_cast<uint32_t>(gmem_va & 0xFFFFFFFFu),
        static_cast<uint32_t>((gmem_va >> 32u) & 0xFFFFFFFFu),
        static_cast<uint32_t>(src_pitch.value),
    };
    st = writer.emit_pkt4(src_info.reg, src_regs, 5);
    if (st != NM_EMIT_OK) return st;

    const uint32_t src_flag_reg = __TPL1_A2D_SRC_TEXTURE_FLAG_BASE<A6XX>({}).reg;
    const uint32_t zero_flags[3] = {0u, 0u, 0u};
    st = writer.emit_pkt4(src_flag_reg, zero_flags, 3);
    if (st != NM_EMIT_OK) return st;

    /* Exact Mesa tu_clear_blit.cc:5870-5886 sync sequence (native A6XX CP_EVENT_WRITE). */
    st = emit_a6_event(writer, CACHE_INVALIDATE, false);
    if (st != NM_EMIT_OK) return st;
    st = emit_a6_event(writer, PC_CCU_RESOLVE_TS, true);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
    if (st != NM_EMIT_OK) return st;

    const uint32_t blit_w = static_cast<uint32_t>(CP_BLIT_0(.op = BLIT_OP_SCALE).value);
    st = writer.emit_pkt7(CP_BLIT, &blit_w, 1);
    if (st != NM_EMIT_OK) return st;

    st = emit_a6_event(writer, PC_CCU_FLUSH_COLOR_TS, true);
    if (st != NM_EMIT_OK) return st;
    return writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
}

NmEmitStatus emit_a650_bin_size(IbWriter &writer, uint32_t bin_w, uint32_t bin_h,
                                enum a6xx_render_mode render_mode,
                                enum a6xx_buffers_location loc,
                                enum a6xx_lrz_feedback_mask lrz_fb) {
    NmEmitStatus st = writer.emit_reg32(GRAS_SC_BIN_CNTL(
        A6XX, .binw = bin_w, .binh = bin_h, .render_mode = render_mode,
        .buffers_location = loc, .lrz_feedback_zmode_mask = lrz_fb));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(RB_CNTL(
        A6XX, .binw = bin_w, .binh = bin_h, .render_mode = render_mode,
        .buffers_location = loc, .lrz_feedback_zmode_mask = lrz_fb));
    if (st != NM_EMIT_OK) return st;
    return writer.emit_reg32(RB_RESOLVE_CNTL_3(A6XX, .binw = bin_w, .binh = bin_h));
}

NmEmitStatus emit_a650_vsc_base_regs(IbWriter &writer, uint64_t vsc_bo_va, const NmA740VscPlan &vsc) {
    /* Exact Mesa tu_cmd_buffer.cc:285-291 (CHIP == A6XX): write VSC_*_BASE via PKT4 directly. */
    const uint64_t size_base = vsc_bo_va + vsc.size_offset;
    const uint64_t prim_base = vsc_bo_va + vsc.prim_offset;
    const uint64_t draw_base = vsc_bo_va + vsc.draw_offset;
    const uint32_t size_w[2] = {static_cast<uint32_t>(size_base & 0xFFFFFFFFu), static_cast<uint32_t>(size_base >> 32u)};
    const uint32_t prim_w[2] = {static_cast<uint32_t>(prim_base & 0xFFFFFFFFu), static_cast<uint32_t>(prim_base >> 32u)};
    const uint32_t draw_w[2] = {static_cast<uint32_t>(draw_base & 0xFFFFFFFFu), static_cast<uint32_t>(draw_base >> 32u)};
    NmEmitStatus st = writer.emit_pkt4(REG_A6XX_VSC_SIZE_BASE, size_w, 2);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt4(REG_A6XX_VSC_PIPE_DATA_PRIM_BASE, prim_w, 2);
    if (st != NM_EMIT_OK) return st;
    return writer.emit_pkt4(REG_A6XX_VSC_PIPE_DATA_DRAW_BASE, draw_w, 2);
}

} // namespace

extern "C" {

int nm_a650_gmem_color_store_uses_cp_blit(const NmRenderPassAttachmentDesc *att,
                                          uint32_t sample_count,
                                          uint32_t render_w,
                                          uint32_t render_h) {
    return (att && color_store_uses_cp_blit(*att, sample_count, render_w, render_h)) ? 1 : 0;
}

int nm_a650_gmem_blit_can_resolve(uint16_t pixel_format) {
    /* Exact match to Mesa tu_clear_blit.cc:5526-5558 (blit_can_resolve). */
    switch (pixel_format) {
        case NM_FMT_A8_UNORM:
        case NM_FMT_R8_UNORM:
        case NM_FMT_RGBA8_UNORM:
        case NM_FMT_RGBA8_UNORM_SRGB:
        case NM_FMT_BGRA8_UNORM:
        case NM_FMT_BGRA8_UNORM_SRGB:
        case NM_FMT_RGB10A2_UNORM:
        case NM_FMT_BGR10A2_UNORM:
            return 1;
        default:
            return 0;
    }
}

NmEmitStatus nm_a650_plan_gmem_tiles(const NmRenderPassBeginPayload *rp,
                                     const NmRenderPassAttachmentDesc *resolve_colors,
                                     uint32_t resolve_mask,
                                     const NmRenderPassAttachmentDesc *sep_stencil,
                                     NmA740GmemTilePlan *out_plan) {
    if (!rp || !out_plan) return NM_EMIT_ERR_INVALID_ARGUMENT;
    std::memset(out_plan, 0, sizeof(*out_plan));

    const uint32_t samples = rp->sample_count ? rp->sample_count : 1u;
    if (samples != 1u && samples != 2u && samples != 4u) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    if (rp->render_width == 0u || rp->render_height == 0u ||
        rp->render_width > 16384u || rp->render_height > 16384u) {
        return NM_EMIT_ERR_INVALID_ARGUMENT;
    }
    if (rp->color_count > 8u || (rp->color_count == 0u && !rp->has_depth_stencil)) {
        return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    }

    uint32_t cpp_total = 0u;
    uint32_t min_cpp = UINT32_MAX;
    uint32_t c_cpp[8]{};
    uint32_t ds_cpp = 0u;
    uint32_t stencil_cpp = 0u;
    uint32_t active_colors = 0u;

    for (uint32_t i = 0u; i < rp->color_count; ++i) {
        const auto &ci = rp->colors[i];
        if (ci.pixel_format == NM_FMT_NONE) continue;
        enum a3xx_color_swap sw = WZYX;
        bool srgb = false;
        if (map_color_fmt(ci.pixel_format, sw, srgb) == FMT6_NONE) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        const uint32_t base_cpp = pixel_format_cpp(ci.pixel_format);
        if (base_cpp == 0u) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        if (!att_safe_for_a650_gmem(ci, rp->render_width, rp->render_height, base_cpp, samples, true, false)) {
            return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        }
        const bool does_resolve =
            (ci.store_action == NM_STORE_ACTION_MULTISAMPLE_RESOLVE ||
             ci.store_action == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE);
        if (does_resolve) {
            if (!resolve_colors || (resolve_mask & (1u << i)) == 0u) return NM_EMIT_ERR_INVALID_ARGUMENT;
            const auto &res = resolve_colors[i];
            if (res.pixel_format != ci.pixel_format) return NM_EMIT_ERR_INVALID_ARGUMENT;
            if (!att_safe_for_a650_gmem(res, rp->render_width, rp->render_height, base_cpp, 1u, true, true)) {
                return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
            }
        }
        c_cpp[i] = base_cpp * samples;
        cpp_total += c_cpp[i];
        min_cpp = std::min(min_cpp, c_cpp[i]);
        ++active_colors;
    }

    if (rp->has_depth_stencil) {
        const auto &ds = rp->depth_stencil;
        const bool is_s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
        const bool has_sep_stencil = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
        if (has_sep_stencil && (!sep_stencil || is_s8_only)) return NM_EMIT_ERR_INVALID_ARGUMENT;
        const uint32_t base_cpp = pixel_format_cpp(ds.pixel_format);
        if (base_cpp == 0u || (!is_s8_only && map_depth_fmt(ds.pixel_format) == DEPTH6_NONE)) {
            return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        }
        if (!att_safe_for_a650_gmem(ds, rp->render_width, rp->render_height, base_cpp, samples, false, false)) {
            return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
        }
        if (is_s8_only) {
            stencil_cpp = samples;
            cpp_total += stencil_cpp;
            min_cpp = std::min(min_cpp, stencil_cpp);
        } else {
            ds_cpp = base_cpp * samples;
            cpp_total += ds_cpp;
            min_cpp = std::min(min_cpp, ds_cpp);
            if (ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep_stencil) {
                if (has_sep_stencil) {
                    const auto &st = *sep_stencil;
                    if (st.pixel_format != NM_FMT_STENCIL8 && st.pixel_format != NM_FMT_DEPTH32_FLOAT_STENCIL8) {
                        return NM_EMIT_ERR_INVALID_ARGUMENT;
                    }
                    if (!att_safe_for_a650_gmem(st, rp->render_width, rp->render_height,
                                                pixel_format_cpp(st.pixel_format), samples, false, false)) {
                        return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
                    }
                }
                stencil_cpp = samples;
                cpp_total += stencil_cpp;
                min_cpp = std::min(min_cpp, stencil_cpp);
            }
        }
    }

    if (cpp_total == 0u || (active_colors == 0u && ds_cpp == 0u && stencil_cpp == 0u)) {
        return NM_EMIT_ERR_INVALID_ARGUMENT;
    }

    /* Exact Mesa tu_pass.cc:747-835 for A650 (tile_align_w=96, 192 if cpp==1; tile_align_h=16;
     * gmem_align = 8 * tile_align_w * tile_align_h = 0x3000; usable = 0x114000). */
    uint32_t tile_align_w = NM_A650_TILE_ALIGN_W;
    uint32_t block_align_shift = 3u;
    if (min_cpp == 1u && (tile_align_w % 64u) != 0u) {
        tile_align_w *= 2u;
        block_align_shift -= 1u;
    }
    const uint32_t tile_align_h = NM_A650_TILE_ALIGN_H;
    const uint32_t gmem_align = (1u << block_align_shift) * tile_align_w * tile_align_h;
    uint32_t gmem_blocks = NM_A650_GMEM_USABLE_BYTES / gmem_align;

    uint32_t rem_cpp = cpp_total;
    uint32_t offset = 0u;
    uint32_t max_pixels = UINT32_MAX;
    uint32_t c_off[8]{};
    uint32_t ds_off = 0u;
    uint32_t st_off = 0u;

    auto alloc_att = [&](uint32_t cpp, uint32_t &out_off) -> bool {
        if (cpp == 0u) return true;
        const uint32_t align = std::max<uint32_t>(1u, cpp >> block_align_shift);
        const uint32_t raw_blocks = (gmem_blocks * cpp) / rem_cpp;
        const uint32_t nblocks = std::max<uint32_t>(raw_blocks & ~(align - 1u), align);
        if (nblocks > gmem_blocks) return false;
        out_off = offset;
        offset += nblocks * gmem_align;
        gmem_blocks -= nblocks;
        rem_cpp -= cpp;
        max_pixels = std::min(max_pixels, (nblocks * gmem_align) / cpp);
        return true;
    };

    for (uint32_t i = 0u; i < rp->color_count; ++i) {
        if (!alloc_att(c_cpp[i], c_off[i])) return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    }
    if (!alloc_att(ds_cpp, ds_off) || !alloc_att(stencil_cpp, st_off) || max_pixels == UINT32_MAX) {
        return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    }

    const uint32_t max_w = (std::min(NM_A650_TILE_MAX_W, align_up_u32(rp->render_width, tile_align_w)) / tile_align_w) * tile_align_w;
    const uint32_t max_h = (std::min(NM_A650_TILE_MAX_H, align_up_u32(rp->render_height, tile_align_h)) / tile_align_h) * tile_align_h;
    const bool prefer_wide_linear = (active_colors == 1u) && !rp->has_depth_stencil &&
                                    (rp->color_count > 0u && rp->colors[0].layout == NM_LAYOUT_LINEAR);

    uint32_t best_w = 0u, best_h = 0u, best_tiles = UINT32_MAX, best_aspect = UINT32_MAX, best_tx = UINT32_MAX;
    for (uint32_t bw = tile_align_w; bw <= max_w; bw += tile_align_w) {
        const uint32_t bh = (std::min(max_h, max_pixels / bw) / tile_align_h) * tile_align_h;
        if (bh < tile_align_h) continue;
        const uint32_t tx = (rp->render_width + bw - 1u) / bw;
        const uint32_t ty = (rp->render_height + bh - 1u) / bh;
        const uint32_t n = tx * ty;
        const uint32_t aspect = (bw > bh) ? (bw - bh) : (bh - bw);
        bool better = (n < best_tiles);
        if (!better && n == best_tiles) {
            better = prefer_wide_linear ? ((tx < best_tx) || (tx == best_tx && bw < best_w))
                                        : (aspect < best_aspect);
        }
        if (better) {
            best_w = bw; best_h = bh; best_tiles = n; best_aspect = aspect; best_tx = tx;
        }
    }
    if (best_w == 0u || best_h == 0u || best_tiles == 0u || best_tiles > NM_A740_GMEM_MAX_TILES) {
        return NM_EMIT_ERR_UNSUPPORTED_FEATURE;
    }
    if ((best_w % tile_align_w) != 0u || (best_h % tile_align_h) != 0u) {
        return NM_EMIT_ERR_INVALID_ARGUMENT;
    }

    out_plan->bin_w = best_w;
    out_plan->bin_h = best_h;
    out_plan->tile_count_x = (rp->render_width + best_w - 1u) / best_w;
    out_plan->tile_count_y = (rp->render_height + best_h - 1u) / best_h;
    out_plan->total_tiles = best_tiles;
    out_plan->color0_gmem_offset = c_off[0];
    out_plan->depth_gmem_offset = ds_off;
    out_plan->stencil_gmem_offset = st_off;
    out_plan->gmem_bytes_used = offset;
    out_plan->color0_cpp = c_cpp[0];
    out_plan->depth_cpp = ds_cpp;
    out_plan->resolve_w_aligned = align_up_u32(rp->render_width, kA650GmemAlignW);
    out_plan->resolve_h_aligned = align_up_u32(rp->render_height, kA650GmemAlignH);
    out_plan->color_count = rp->color_count;
    for (uint32_t i = 0u; i < 8u; ++i) {
        out_plan->color_gmem_offset[i] = c_off[i];
        out_plan->color_cpp[i] = c_cpp[i];
    }
    return NM_EMIT_OK;
}

} // extern "C"

namespace nm::pm4 {

NmEmitStatus emit_a650_ccu_transition(IbWriter &writer, bool to_gmem, bool force_clean_and_inv,
                                      bool already_idle) {
    /* Exact Mesa tu_emit_cache_flush_ccu<A6XX> (tu_cmd_buffer.cc:676-737):
     * A6XX RB_CCU_CNTL (0x8e07) is non-pipelined -> MUST clean + inv + WFI before PKT4 write
     * when transitioning modes; skip redundant WFI/PKT4 when mode is already active. */
    const int8_t target = to_gmem ? 1 : 0;
    const bool mode_changed = (writer.a650_ccu_mode() != target);
    if (!force_clean_and_inv && !mode_changed) {
        return NM_EMIT_OK;
    }
    NmEmitStatus st = NM_EMIT_OK;
    if (force_clean_and_inv) {
        st = emit_a6_event(writer, PC_CCU_FLUSH_COLOR_TS, true);
        if (st != NM_EMIT_OK) return st;
        st = emit_a6_event(writer, PC_CCU_FLUSH_DEPTH_TS, true);
        if (st != NM_EMIT_OK) return st;
        st = emit_a6_event(writer, PC_CCU_RESOLVE_TS, true);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
        st = emit_a6_event(writer, PC_CCU_INVALIDATE_COLOR, false);
        if (st != NM_EMIT_OK) return st;
        st = emit_a6_event(writer, PC_CCU_INVALIDATE_DEPTH, false);
        if (st != NM_EMIT_OK) return st;
    }
    if (mode_changed) {
        if (!already_idle) {
            st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
            if (st != NM_EMIT_OK) return st;
        }
        const auto ccu_cntl = RB_CCU_CNTL(
            A6XX,
            .gmem_fast_clear_disable = false,
            .concurrent_resolve = false,
            .depth_offset_hi = 0u,
            .color_offset_hi = 0u,
            .depth_cache_size = CCU_CACHE_SIZE_FULL,
            .depth_offset = 0u,
            .color_cache_size = to_gmem ? CCU_CACHE_SIZE_QUARTER : CCU_CACHE_SIZE_FULL,
            .color_offset = to_gmem ? NM_A650_GMEM_COLOR_CCU_OFFSET : NM_A650_SYSMEM_COLOR_CCU_OFFSET,
        );
        st = writer.emit_reg32(ccu_cntl);
        if (st != NM_EMIT_OK) return st;
        writer.set_a650_ccu_mode(target);
    }
    if (!writer.ccu_cntl_emitted()) {
        writer.mark_ccu_cntl_emitted();
    }
    return NM_EMIT_OK;
}

NmEmitStatus emit_gmem_a650_pass_preamble(IbWriter &writer,
                                          const NmRenderPassBeginPayload &rp,
                                          const NmA740GmemTilePlan &plan,
                                          bool raster_order_feedback,
                                          bool skip_ccu_setup,
                                          const NmRenderPassAttachmentDesc *sep_stencil,
                                          bool skip_clean_and_inv) {
    writer.reset_sysmem_mrt_dirty_mask();
    writer.invalidate_sysmem_fast_chain();
    NmEmitStatus st = NM_EMIT_OK;

    if (!skip_ccu_setup) {
        st = emit_a650_ccu_transition(writer, true, !skip_clean_and_inv, false);
        if (st != NM_EMIT_OK) return st;
    }

    const uint32_t zero = 0u;
    st = writer.emit_pkt7(CP_SKIP_IB2_ENABLE_GLOBAL, &zero, 1);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_SKIP_IB2_ENABLE_LOCAL, &zero, 1);
    if (st != NM_EMIT_OK) return st;

    bool msaa_disable = true;
    const auto hw_samples = map_samples(rp.sample_count ? rp.sample_count : 1u, msaa_disable);

    uint8_t flag_mrts = 0u;
    for (uint32_t i = 0u; i < rp.color_count && i < 8u; ++i) {
        const auto &att = rp.colors[i];
        if (att.pixel_format != NM_FMT_NONE && att.layout == NM_LAYOUT_UBWC_4 && att.va != 0ULL) {
            flag_mrts |= static_cast<uint8_t>(1u << i);
        }
    }
    const bool flag_depth =
        rp.has_depth_stencil && rp.depth_stencil.pixel_format != NM_FMT_STENCIL8 &&
        rp.depth_stencil.layout == NM_LAYOUT_UBWC_4 && rp.depth_stencil.va != 0ULL;
    writer.set_a650_rb_render_ubwc(flag_mrts, flag_depth);

    const auto rb_render = RB_RENDER_CNTL(
        A6XX,
        .ccusinglecachelinesize = 2u,
        .fs_disable = false,
        .raster_mode = TYPE_TILED,
        .raster_direction = LR_TB,
        .flag_depth = flag_depth,
        .flag_mrts = flag_mrts,
    );
    const auto gras_sc = GRAS_SC_CNTL(
        A6XX,
        .single_prim_mode = raster_order_feedback ? FLUSH_PER_OVERLAP_AND_OVERWRITE : NO_FLUSH,
        .raster_mode = TYPE_TILED,
        .raster_direction = LR_TB,
        .sequenced_thread_distribution = DIST_SCREEN_COORD,
        .ccusinglecachelinesize = 2u,
    );
    auto rt_active = [&](uint32_t idx) -> uint32_t {
        return (idx < rp.color_count && rp.colors[idx].pixel_format != NM_FMT_NONE) ? 0xFu : 0u;
    };
    const bool s8_only = rp.has_depth_stencil && (rp.depth_stencil.pixel_format == NM_FMT_STENCIL8);
    const auto init_z_mode = s8_only ? A6XX_LATE_Z : A6XX_EARLY_Z;

    st = emit_metal_default_dynamic_state(writer, rp.render_width, rp.render_height, NM_DYN_RESET_ALL);
    if (st != NM_EMIT_OK) return st;

    const struct fd_reg_pair rp_pkt4[] = {
        rb_render,
        gras_sc,
        A6XX_RB_PS_SAMPLEFREQ_CNTL(.per_samp_mode = false),
        A6XX_GRAS_LRZ_PS_SAMPLEFREQ_CNTL(.per_samp_mode = false),
        A6XX_RB_PS_MRT_CNTL(.mrt = rp.color_count),
        A6XX_RB_PS_OUTPUT_MASK(
            .rt0 = rt_active(0), .rt1 = rt_active(1), .rt2 = rt_active(2), .rt3 = rt_active(3),
            .rt4 = rt_active(4), .rt5 = rt_active(5), .rt6 = rt_active(6), .rt7 = rt_active(7)),
        A6XX_RB_DEPTH_PLANE_CNTL(.z_mode = init_z_mode),
        GRAS_SU_DEPTH_PLANE_CNTL(A6XX, .z_mode = init_z_mode),
    };
    for (const auto &r : rp_pkt4) {
        st = writer.emit_reg32(r);
        if (st != NM_EMIT_OK) return st;
    }

    std::pair<uint32_t, uint32_t> bunch[100];
    size_t n = 0;
    auto push = [&](uint32_t reg, uint32_t val) { bunch[n++] = {reg, val}; };
    const auto g_ras = GRAS_SC_RAS_MSAA_CNTL(A6XX, .samples = hw_samples);
    const auto g_dst = GRAS_SC_DEST_MSAA_CNTL(A6XX, .samples = hw_samples, .msaa_disable = msaa_disable);
    const auto r_ras = A6XX_RB_RAS_MSAA_CNTL(.samples = hw_samples);
    const auto r_dst = A6XX_RB_DEST_MSAA_CNTL(.samples = hw_samples, .msaa_disable = msaa_disable);
    const auto t_ras = A6XX_TPL1_RAS_MSAA_CNTL(.samples = hw_samples);
    const auto t_dst = A6XX_TPL1_DEST_MSAA_CNTL(.samples = hw_samples, .msaa_disable = msaa_disable);
    const auto g_sp = GRAS_SC_MSAA_SAMPLE_POS_CNTL(A6XX, .location_enable = false);
    const auto r_sp = A6XX_RB_MSAA_SAMPLE_POS_CNTL(.location_enable = false);
    const auto t_sp = TPL1_MSAA_SAMPLE_POS_CNTL(A6XX, .location_enable = false);
    const auto dither = A6XX_RB_DITHER_CNTL(.dword = 0u);
    const uint32_t arr_sz = (rp.reserved > 1u) ? std::min<uint32_t>(rp.reserved - 1u, 2047u) : 0u;
    const auto arr_r = GRAS_CL_ARRAY_SIZE(A6XX, .gras_cl_array_size = arr_sz);

    push(g_ras.reg, static_cast<uint32_t>(g_ras.value));
    push(g_dst.reg, static_cast<uint32_t>(g_dst.value));
    push(r_ras.reg, static_cast<uint32_t>(r_ras.value));
    push(r_dst.reg, static_cast<uint32_t>(r_dst.value));
    push(t_ras.reg, static_cast<uint32_t>(t_ras.value));
    push(t_dst.reg, static_cast<uint32_t>(t_dst.value));
    push(g_sp.reg, static_cast<uint32_t>(g_sp.value));
    push(r_sp.reg, static_cast<uint32_t>(r_sp.value));
    push(t_sp.reg, static_cast<uint32_t>(t_sp.value));
    push(dither.reg, static_cast<uint32_t>(dither.value));
    push(arr_r.reg, static_cast<uint32_t>(arr_r.value));

    const uint32_t samples = rp.sample_count ? rp.sample_count : 1u;
    enum a6xx_format mrt0_hw_fmt = FMT6_NONE;
    for (uint32_t i = 0u; i < 8u; ++i) {
        if (i < rp.color_count && rp.colors[i].pixel_format != NM_FMT_NONE) {
            const auto &att = rp.colors[i];
            enum a3xx_color_swap sw = WZYX;
            bool srgb = false;
            const auto hw_fmt = map_color_fmt(att.pixel_format, sw, srgb);
            if (i == 0u) mrt0_hw_fmt = hw_fmt;
            const bool is_ubwc = (att.layout == NM_LAYOUT_UBWC_4 && att.va != 0ULL);
            NmA740Ubwc4Layout ubwc{};
            uint64_t c_pva = att.va, c_fva = 0ULL;
            if (is_ubwc) {
                st = nm_a740_resolve_att_ubwc4(&att, samples, &c_pva, &c_fva, &ubwc);
                if (st != NM_EMIT_OK) return st;
            }
            const auto tile = (is_ubwc || att.layout == NM_LAYOUT_TILED_6_3) ? TILE6_3 : TILE6_LINEAR;
            const enum a3xx_color_swap eff_sw = (tile != TILE6_LINEAR) ? WZYX : sw;
            const uint64_t pixel_va = is_ubwc ? c_pva : att.va;
            const auto info = RB_MRT_BUF_INFO(A6XX, i, .color_format = hw_fmt, .color_tile_mode = tile,
                                              .color_swap = eff_sw, .losslesscompen = is_ubwc);
            const auto pitch = A6XX_RB_MRT_PITCH(i, .rb_mrt_pitch = att.stride_bytes);
            const uint32_t ap = is_ubwc ? ubwc.pixel_layer_size
                                        : (att.array_pitch_bytes ? att.array_pitch_bytes : (att.stride_bytes * att.height));
            const auto apitch = A6XX_RB_MRT_ARRAY_PITCH(i, .rb_mrt_array_pitch = ap);
            const auto base = pack_A6XX_RB_MRT_BASE(i, {.qword = pixel_va});
            const auto gmem = A6XX_RB_MRT_BASE_GMEM(i, .dword = plan.color_gmem_offset[i]);
            const auto sp_mrt = A6XX_SP_PS_MRT_REG(i, .color_format = hw_fmt,
                                                   .color_sint = is_pure_sint(att.pixel_format),
                                                   .color_uint = is_pure_uint(att.pixel_format));
            const auto cfa = pack_A6XX_RB_COLOR_FLAG_BUFFER_ADDR(i, {.qword = is_ubwc ? c_fva : 0u});
            const auto cfp = A6XX_RB_COLOR_FLAG_BUFFER_PITCH(i, .dword = is_ubwc ? ubwc.flag_pitch_reg_val : 0u);
            push(info.reg, static_cast<uint32_t>(info.value));
            push(pitch.reg, static_cast<uint32_t>(pitch.value));
            push(apitch.reg, static_cast<uint32_t>(apitch.value));
            push(base.reg, static_cast<uint32_t>(base.value & 0xFFFFFFFFu));
            push(base.reg + 1u, static_cast<uint32_t>((base.value >> 32u) & 0xFFFFFFFFu));
            push(gmem.reg, static_cast<uint32_t>(gmem.value));
            push(sp_mrt.reg, static_cast<uint32_t>(sp_mrt.value));
            push(cfa.reg, static_cast<uint32_t>(cfa.value & 0xFFFFFFFFu));
            push(cfa.reg + 1u, static_cast<uint32_t>((cfa.value >> 32u) & 0xFFFFFFFFu));
            push(cfp.reg, static_cast<uint32_t>(cfp.value));
        } else {
            const auto info = RB_MRT_BUF_INFO(A6XX, i, .dword = 0u);
            const auto gmem = A6XX_RB_MRT_BASE_GMEM(i, .dword = 0u);
            const auto sp_mrt = A6XX_SP_PS_MRT_REG(i, .dword = 0u);
            const auto cfa = pack_A6XX_RB_COLOR_FLAG_BUFFER_ADDR(i, {.qword = 0u});
            const auto cfp = A6XX_RB_COLOR_FLAG_BUFFER_PITCH(i, .dword = 0u);
            push(info.reg, 0u);
            push(gmem.reg, 0u);
            push(sp_mrt.reg, 0u);
            push(cfa.reg, 0u);
            push(cfa.reg + 1u, 0u);
            push(cfp.reg, 0u);
        }
    }
    const auto lrz_mrt0 = GRAS_LRZ_MRT_BUFFER_INFO_0(A6XX, .color_format = mrt0_hw_fmt);
    push(lrz_mrt0.reg, static_cast<uint32_t>(lrz_mrt0.value));
    st = writer.emit_context_reg_bunch(bunch, n);
    if (st != NM_EMIT_OK) return st;

    if (!rp.has_depth_stencil) {
        st = writer.emit_reg32(RB_DEPTH_BUFFER_INFO(A6XX, .depth_format = DEPTH6_NONE, .tilemode = TILE6_LINEAR));
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_reg32(GRAS_SU_DEPTH_BUFFER_INFO(A6XX, .depth_format = DEPTH6_NONE));
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_reg32(A6XX_RB_DEPTH_GMEM_BASE(.dword = 0u));
        if (st != NM_EMIT_OK) return st;
        const uint32_t df_zero[3] = {0u, 0u, 0u};
        st = writer.emit_pkt4(pack_A6XX_RB_DEPTH_FLAG_BUFFER_BASE({.qword = 0u}).reg, df_zero, 3);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_reg32(RB_STENCIL_BUFFER_INFO(A6XX, .dword = 0u));
        if (st != NM_EMIT_OK) return st;
        return writer.emit_reg32(A6XX_RB_STENCIL_GMEM_BASE(.dword = 0u));
    }

    const auto &ds = rp.depth_stencil;
    const bool has_sep_stencil = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
    if (has_sep_stencil && (!sep_stencil || s8_only)) return NM_EMIT_ERR_INVALID_ARGUMENT;
    const bool has_stencil = s8_only || (ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8) || has_sep_stencil;
    const bool is_ubwc = (!s8_only && ds.layout == NM_LAYOUT_UBWC_4 && ds.va != 0ULL);
    const bool is_tiled63 = (!is_ubwc && ds.layout == NM_LAYOUT_TILED_6_3 && ds.va != 0ULL);
    NmA740Ubwc4Layout ubwc{};
    NmA740Tiled63Layout tiled{};
    uint64_t ds_pva = ds.va, ds_fva = 0ULL;
    if (is_ubwc) {
        st = nm_a740_resolve_att_ubwc4(&ds, samples, &ds_pva, &ds_fva, &ubwc);
        if (st != NM_EMIT_OK) return st;
    } else if (is_tiled63) {
        st = nm_a740_validate_tiled63_surface(ds.va, ds.size_bytes, 0u, ds.width, ds.height,
                                              ds.stride_bytes, ds.pixel_format, samples, 1u, &tiled);
        if (st != NM_EMIT_OK) return st;
    }

    if (s8_only) {
        const uint64_t st_va = is_tiled63 ? ds.va : 0ULL;
        const uint32_t sp = is_tiled63 ? tiled.pixel_pitch : 0u;
        const uint32_t sa = is_tiled63 ? tiled.layer_size : 0u;
        st = writer.emit_reg32(GRAS_SU_DEPTH_BUFFER_INFO(A6XX, .depth_format = DEPTH6_32));
        if (st != NM_EMIT_OK) return st;
        const auto dinfo = RB_DEPTH_BUFFER_INFO(A6XX, .depth_format = DEPTH6_32, .tilemode = TILE6_3, .losslesscompen = false);
        const auto dbase = pack_A6XX_RB_DEPTH_BUFFER_BASE({.qword = st_va});
        const uint32_t d_regs[6] = {
            static_cast<uint32_t>(dinfo.value),
            static_cast<uint32_t>(A6XX_RB_DEPTH_BUFFER_PITCH(.rb_depth_buffer_pitch = sp).value),
            static_cast<uint32_t>(A6XX_RB_DEPTH_BUFFER_ARRAY_PITCH(.rb_depth_buffer_array_pitch = sa).value),
            static_cast<uint32_t>(dbase.value & 0xFFFFFFFFu),
            static_cast<uint32_t>((dbase.value >> 32u) & 0xFFFFFFFFu),
            static_cast<uint32_t>(A6XX_RB_DEPTH_GMEM_BASE(.dword = plan.stencil_gmem_offset).value),
        };
        st = writer.emit_pkt4(dinfo.reg, d_regs, 6);
        if (st != NM_EMIT_OK) return st;
        const uint32_t df_zero[3] = {0u, 0u, 0u};
        st = writer.emit_pkt4(pack_A6XX_RB_DEPTH_FLAG_BUFFER_BASE({.qword = 0u}).reg, df_zero, 3);
        if (st != NM_EMIT_OK) return st;
        const auto sinfo = RB_STENCIL_BUFFER_INFO(A6XX, .separate_stencil = true, .tilemode = TILE6_3);
        const auto sbase = pack_A6XX_RB_STENCIL_BUFFER_BASE({.qword = st_va});
        const uint32_t s_regs[6] = {
            static_cast<uint32_t>(sinfo.value),
            static_cast<uint32_t>(A6XX_RB_STENCIL_BUFFER_PITCH(.rb_stencil_buffer_pitch = sp).value),
            static_cast<uint32_t>(A6XX_RB_STENCIL_BUFFER_ARRAY_PITCH(.rb_stencil_buffer_array_pitch = sa).value),
            static_cast<uint32_t>(sbase.value & 0xFFFFFFFFu),
            static_cast<uint32_t>((sbase.value >> 32u) & 0xFFFFFFFFu),
            static_cast<uint32_t>(A6XX_RB_STENCIL_GMEM_BASE(.dword = plan.stencil_gmem_offset).value),
        };
        return writer.emit_pkt4(sinfo.reg, s_regs, 6);
    }

    const auto dfmt = map_depth_fmt(ds.pixel_format);
    const auto dinfo = RB_DEPTH_BUFFER_INFO(A6XX, .depth_format = dfmt, .tilemode = TILE6_3, .losslesscompen = is_ubwc);
    const uint32_t darr = is_ubwc ? ubwc.pixel_layer_size
                                  : (is_tiled63 ? tiled.layer_size
                                                : (ds.array_pitch_bytes ? ds.array_pitch_bytes : (ds.stride_bytes * ds.height)));
    const auto dbase = pack_A6XX_RB_DEPTH_BUFFER_BASE({.qword = is_ubwc ? ds_pva : ds.va});
    const auto dfb = pack_A6XX_RB_DEPTH_FLAG_BUFFER_BASE({.qword = is_ubwc ? ds_fva : 0ULL});
    st = writer.emit_reg32(GRAS_SU_DEPTH_BUFFER_INFO(A6XX, .depth_format = dfmt));
    if (st != NM_EMIT_OK) return st;
    const uint32_t d_regs[6] = {
        static_cast<uint32_t>(dinfo.value),
        static_cast<uint32_t>(A6XX_RB_DEPTH_BUFFER_PITCH(.rb_depth_buffer_pitch = ds.stride_bytes).value),
        static_cast<uint32_t>(A6XX_RB_DEPTH_BUFFER_ARRAY_PITCH(.rb_depth_buffer_array_pitch = darr).value),
        static_cast<uint32_t>(dbase.value & 0xFFFFFFFFu),
        static_cast<uint32_t>((dbase.value >> 32u) & 0xFFFFFFFFu),
        static_cast<uint32_t>(A6XX_RB_DEPTH_GMEM_BASE(.dword = plan.depth_gmem_offset).value),
    };
    st = writer.emit_pkt4(dinfo.reg, d_regs, 6);
    if (st != NM_EMIT_OK) return st;
    const uint32_t df_regs[3] = {
        static_cast<uint32_t>(dfb.value & 0xFFFFFFFFu),
        static_cast<uint32_t>((dfb.value >> 32u) & 0xFFFFFFFFu),
        is_ubwc ? ubwc.flag_pitch_reg_val : 0u,
    };
    st = writer.emit_pkt4(dfb.reg, df_regs, 3);
    if (st != NM_EMIT_OK) return st;

    if (!has_stencil) {
        st = writer.emit_reg32(RB_STENCIL_BUFFER_INFO(A6XX, .dword = 0u));
        if (st != NM_EMIT_OK) return st;
        return writer.emit_reg32(A6XX_RB_STENCIL_GMEM_BASE(.dword = 0u));
    }

    uint64_t st_va = 0ULL;
    uint32_t sp = 0u, sa = 0u;
    if (has_sep_stencil) {
        if (sep_stencil->layout == NM_LAYOUT_TILED_6_3 && sep_stencil->va != 0ULL) {
            NmA740Tiled63Layout base_t{};
            if (nm_a740_validate_tiled63_surface(sep_stencil->va, sep_stencil->size_bytes, 0u,
                    sep_stencil->width, sep_stencil->height, sep_stencil->stride_bytes,
                    sep_stencil->pixel_format, samples, 1u, &base_t) == NM_EMIT_OK) {
                if (sep_stencil->pixel_format == NM_FMT_STENCIL8) {
                    st_va = sep_stencil->va; sp = base_t.pixel_pitch; sa = base_t.layer_size;
                } else if (sep_stencil->pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8) {
                    uint64_t st_off = 0ULL; NmA740Tiled63Layout st_l{};
                    if (nm_a740_compute_d32s8_stencil_plane(sep_stencil->width, sep_stencil->height,
                            sep_stencil->stride_bytes, samples, &st_off, &st_l) == NM_EMIT_OK &&
                        sep_stencil->size_bytes >= st_off + st_l.layer_size) {
                        st_va = sep_stencil->va + st_off; sp = st_l.pixel_pitch; sa = base_t.layer_size;
                    }
                }
            }
        } else if (sep_stencil->layout == NM_LAYOUT_UBWC_4 &&
                   sep_stencil->pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 && sep_stencil->va != 0ULL) {
            NmA740Ubwc4Layout base_u{}; uint64_t st_off = 0ULL; NmA740Tiled63Layout st_l{};
            if (nm_a740_validate_ubwc4_surface(sep_stencil->va, sep_stencil->size_bytes, 1u,
                    sep_stencil->width, sep_stencil->height, sep_stencil->stride_bytes,
                    sep_stencil->pixel_format, samples, 1u, 1u, &base_u) == NM_EMIT_OK &&
                nm_a740_compute_d32s8_stencil_plane_ubwc(sep_stencil->width, sep_stencil->height, samples,
                                                         &st_off, &st_l) == NM_EMIT_OK &&
                sep_stencil->size_bytes >= st_off + st_l.layer_size) {
                st_va = sep_stencil->va + st_off; sp = st_l.pixel_pitch; sa = st_l.layer_size;
            }
        }
    } else if (is_ubwc && ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8) {
        uint64_t st_off = 0ULL; NmA740Tiled63Layout st_l{};
        if (nm_a740_compute_d32s8_stencil_plane_ubwc(ds.width, ds.height, samples, &st_off, &st_l) == NM_EMIT_OK &&
            ds.size_bytes >= st_off + st_l.layer_size) {
            st_va = ds.va + st_off; sp = st_l.pixel_pitch; sa = st_l.layer_size;
        }
    } else if (is_tiled63) {
        uint64_t st_off = 0ULL; NmA740Tiled63Layout st_l{};
        if (nm_a740_compute_d32s8_stencil_plane(ds.width, ds.height, ds.stride_bytes, samples, &st_off, &st_l) == NM_EMIT_OK &&
            ds.size_bytes >= st_off + st_l.layer_size) {
            st_va = ds.va + st_off; sp = st_l.pixel_pitch; sa = tiled.layer_size;
        }
    }
    const auto sinfo = RB_STENCIL_BUFFER_INFO(A6XX, .separate_stencil = true, .tilemode = TILE6_3);
    const auto sbase = pack_A6XX_RB_STENCIL_BUFFER_BASE({.qword = st_va});
    const uint32_t s_regs[6] = {
        static_cast<uint32_t>(sinfo.value),
        static_cast<uint32_t>(A6XX_RB_STENCIL_BUFFER_PITCH(.rb_stencil_buffer_pitch = sp).value),
        static_cast<uint32_t>(A6XX_RB_STENCIL_BUFFER_ARRAY_PITCH(.rb_stencil_buffer_array_pitch = sa).value),
        static_cast<uint32_t>(sbase.value & 0xFFFFFFFFu),
        static_cast<uint32_t>((sbase.value >> 32u) & 0xFFFFFFFFu),
        static_cast<uint32_t>(A6XX_RB_STENCIL_GMEM_BASE(.dword = plan.stencil_gmem_offset).value),
    };
    return writer.emit_pkt4(sinfo.reg, s_regs, 6);
}

bool plan_gmem_a650_vsc_pipes(const NmA740GmemTilePlan &plan,
                              NmA740VscPlan &out_vsc,
                              uint32_t vsc_bo_bytes) {
    out_vsc = {};
    if (plan.tile_count_x == 0u || plan.tile_count_y == 0u || plan.total_tiles < 2u ||
        vsc_bo_bytes < NM_A740_VSC_MIN_BO_BYTES) {
        return false;
    }
    uint32_t scale = vsc_bo_bytes / (8u * 1024u * 1024u);
    if (scale < 1u) scale = 1u;
    if (scale > 8u) scale = 8u;
    const uint32_t prim_pitch = NM_A740_VSC_PRIM_STRM_PITCH * scale;
    const uint32_t draw_pitch = NM_A740_VSC_DRAW_STRM_PITCH * scale;
    const uint32_t prim_offset = 0u;
    const uint32_t draw_offset = NM_A740_VSC_MAX_PIPES * prim_pitch;
    const uint32_t size_offset = draw_offset + NM_A740_VSC_MAX_PIPES * draw_pitch;
    if (size_offset + 0x2000u > vsc_bo_bytes) return false;

    uint32_t pw = 1u, ph = 1u;
    uint32_t pcx = plan.tile_count_x, pcy = plan.tile_count_y;
    while (pcx * pcy > NM_A740_VSC_MAX_PIPES) {
        if (pw < ph) { ++pw; pcx = (plan.tile_count_x + pw - 1u) / pw; }
        else         { ++ph; pcy = (plan.tile_count_y + ph - 1u) / ph; }
        if (pw * ph > 32u) return false;
    }
    const uint32_t used = pcx * pcy;
    if (used == 0u || used > NM_A740_VSC_MAX_PIPES || pw * ph > 32u) return false;

    const uint32_t last_w = ((plan.tile_count_x - 1u) % pw) + 1u;
    const uint32_t last_h = ((plan.tile_count_y - 1u) % ph) + 1u;
    for (uint32_t py = 0u; py < pcy; ++py) {
        for (uint32_t px = 0u; px < pcx; ++px) {
            const uint32_t n = py * pcx + px;
            const uint32_t x0 = px * pw, y0 = py * ph;
            const uint32_t w = (px + 1u == pcx) ? last_w : pw;
            const uint32_t h = (py + 1u == pcy) ? last_h : ph;
            if (x0 >= 1024u || y0 >= 1024u || w >= 64u || h >= 64u) return false;
            out_vsc.pipe_config[n] = static_cast<uint32_t>(
                A6XX_VSC_PIPE_CONFIG_REG(n, .x = x0, .y = y0, .w = w, .h = h).value);
            out_vsc.pipe_sizes[n] = CP_SET_BIN_DATA5_0_VSC_SIZE(w * h);
        }
    }
    out_vsc.pipe_w = pw; out_vsc.pipe_h = ph;
    out_vsc.pipe_count_x = pcx; out_vsc.pipe_count_y = pcy;
    out_vsc.used_pipes = used;
    out_vsc.prim_strm_pitch = prim_pitch; out_vsc.draw_strm_pitch = draw_pitch;
    out_vsc.prim_offset = prim_offset; out_vsc.draw_offset = draw_offset; out_vsc.size_offset = size_offset;
    return true;
}

NmEmitStatus emit_gmem_a650_binning_begin(IbWriter &writer,
                                          const NmRenderPassBeginPayload &rp,
                                          const NmA740GmemTilePlan &plan,
                                          const NmA740VscPlan &vsc,
                                          uint64_t vsc_bo_va) {
    if (vsc_bo_va == 0ULL || vsc.used_pipes == 0u || rp.render_width == 0u || rp.render_height == 0u) {
        return NM_EMIT_ERR_INVALID_ARGUMENT;
    }
    if (vsc.prim_strm_pitch <= NM_A740_VSC_PAD_BYTES || vsc.draw_strm_pitch <= NM_A740_VSC_PAD_BYTES) {
        return NM_EMIT_ERR_INVALID_ARGUMENT;
    }

    /* Exact Mesa tu_cmd_buffer.cc:285-291, 3556 (CHIP == A6XX): PKT4 VSC base regs BEFORE CP_SET_MODE(1). */
    NmEmitStatus st = emit_a650_vsc_base_regs(writer, vsc_bo_va, vsc);
    if (st != NM_EMIT_OK) return st;

    st = writer.emit_reg32(VPC_SO_OVERRIDE(A6XX, .disable = false));
    if (st != NM_EMIT_OK) return st;
    st = emit_a650_bin_size(writer, plan.bin_w, plan.bin_h, BINNING_PASS,
                            BUFFERS_IN_GMEM, LRZ_FEEDBACK_EARLY_Z_LATE_Z);
    if (st != NM_EMIT_OK) return st;

    const uint32_t wx2 = std::min<uint32_t>(rp.render_width, 16384u) - 1u;
    const uint32_t wy2 = std::min<uint32_t>(rp.render_height, 16384u) - 1u;
    const uint32_t win_sc[2] = {
        static_cast<uint32_t>(GRAS_SC_WINDOW_SCISSOR_TL(A6XX, .x = 0, .y = 0).value),
        static_cast<uint32_t>(GRAS_SC_WINDOW_SCISSOR_BR(A6XX, .x = wx2, .y = wy2).value),
    };
    st = writer.emit_pkt4(REG_A6XX_GRAS_SC_WINDOW_SCISSOR_TL, win_sc, 2);
    if (st != NM_EMIT_OK) return st;

    const uint32_t m_vis = pack_marker(RM6_BIN_VISIBILITY, false);
    st = writer.emit_pkt7(CP_SET_MARKER, &m_vis, 1);
    if (st != NM_EMIT_OK) return st;
    const uint32_t one = 1u;
    st = writer.emit_pkt7(CP_SET_VISIBILITY_OVERRIDE, &one, 1);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_SET_MODE, &one, 1);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_VFD_RENDER_MODE(.render_mode = BINNING_PASS));
    if (st != NM_EMIT_OK) return st;

    st = writer.emit_reg32(VSC_BIN_SIZE(A6XX, .binw = plan.bin_w, .binh = plan.bin_h));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_VSC_EXPANDED_BIN_CNTL(.nx = plan.tile_count_x, .ny = plan.tile_count_y));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt4(REG_A6XX_VSC_PIPE_CONFIG_REG(0), vsc.pipe_config, NM_A740_VSC_MAX_PIPES);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_VSC_PIPE_DATA_PRIM_STRIDE(.dword = vsc.prim_strm_pitch));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_VSC_PIPE_DATA_PRIM_LENGTH(.dword = vsc.prim_strm_pitch - NM_A740_VSC_PAD_BYTES));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_VSC_PIPE_DATA_DRAW_STRIDE(.dword = vsc.draw_strm_pitch));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_VSC_PIPE_DATA_DRAW_LENGTH(.dword = vsc.draw_strm_pitch - NM_A740_VSC_PAD_BYTES));
    if (st != NM_EMIT_OK) return st;
    /* 0x0d08 (VSC_UNKNOWN_0D08) is A7XX-only (Mesa a6xx.xml:1405); omit on A650. */

    /* Disable FS during binning pass (Mesa tu_cmd_buffer.cc:1022-1025). */
    st = writer.emit_reg32(A6XX_SP_PS_CNTL_0(.dword = 0u));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_SP_PS_CONFIG(.enabled = false));
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(SP_PS_CONST_CONFIG(A6XX, .constlen = 4u, .enabled = false));
    if (st != NM_EMIT_OK) return st;

    st = emit_a6_event(writer, VSC_BINNING_START, false);
    if (st != NM_EMIT_OK) return st;
    const auto rb_wo = A6XX_RB_WINDOW_OFFSET(.x = 0, .y = 0);
    const auto tpl_wo = A6XX_TPL1_WINDOW_OFFSET(.x = 0, .y = 0);
    const std::pair<uint32_t, uint32_t> bin_wo[2] = {
        {rb_wo.reg, static_cast<uint32_t>(rb_wo.value)},
        {tpl_wo.reg, static_cast<uint32_t>(tpl_wo.value)},
    };
    return writer.emit_context_reg_bunch(bin_wo, 2);
}

NmEmitStatus emit_gmem_a650_binning_end(IbWriter &writer,
                                        uint64_t vsc_bo_va,
                                        bool flush_lrz,
                                        const NmA740VscPlan *vsc) {
    if (vsc_bo_va == 0ULL) return NM_EMIT_ERR_INVALID_ARGUMENT;
    NmEmitStatus st = writer.emit_disable_all_draw_states();
    if (st != NM_EMIT_OK) return st;
    if (flush_lrz) {
        st = emit_a6_event(writer, LRZ_FLUSH_INVALIDATE, false);
        if (st != NM_EMIT_OK) return st;
    }
    st = emit_a6_event(writer, VSC_BINNING_END, false);
    if (st != NM_EMIT_OK) return st;
    /* Exact Mesa tu_cmd_buffer.cc:2775-2787: FD_CACHE_CLEAN -> CACHE_FLUSH_TS, WFI, WFM, ovf test. */
    st = emit_a6_event(writer, CACHE_FLUSH_TS, true);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_WAIT_FOR_ME, nullptr, 0);
    if (st != NM_EMIT_OK) return st;

    if (vsc && vsc->used_pipes > 0u) {
        const uint32_t state_off = vsc->size_offset + 0x1000u;
        const uint64_t draw_ovf_va = vsc_bo_va + state_off + 0x100ULL;
        const uint64_t prim_ovf_va = vsc_bo_va + state_off + 0x104ULL;
        const uint32_t cw0 = CP_COND_WRITE5_0_FUNCTION(WRITE_GE) | CP_COND_WRITE5_0_WRITE_MEMORY;
        for (uint32_t i = 0u; i < vsc->used_pipes; ++i) {
            const uint32_t dpkt[8] = {
                cw0, REG_A6XX_VSC_PIPE_DATA_DRAW_SIZE(i), 0u,
                vsc->draw_strm_pitch - NM_A740_VSC_PAD_BYTES, 0xFFFFFFFFu,
                static_cast<uint32_t>(draw_ovf_va & 0xFFFFFFFFu), static_cast<uint32_t>(draw_ovf_va >> 32u),
                vsc->draw_strm_pitch,
            };
            st = writer.emit_pkt7(CP_COND_WRITE5, dpkt, 8);
            if (st != NM_EMIT_OK) return st;
            const uint32_t ppkt[8] = {
                cw0, REG_A6XX_VSC_PIPE_DATA_PRIM_SIZE(i), 0u,
                vsc->prim_strm_pitch - NM_A740_VSC_PAD_BYTES, 0xFFFFFFFFu,
                static_cast<uint32_t>(prim_ovf_va & 0xFFFFFFFFu), static_cast<uint32_t>(prim_ovf_va >> 32u),
                vsc->prim_strm_pitch,
            };
            st = writer.emit_pkt7(CP_COND_WRITE5, ppkt, 8);
            if (st != NM_EMIT_OK) return st;
        }
        st = writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
    }

    const uint32_t zero = 0u;
    st = writer.emit_pkt7(CP_SET_VISIBILITY_OVERRIDE, &zero, 1);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_SET_MODE, &zero, 1);
    if (st != NM_EMIT_OK) return st;
    return writer.emit_reg32(VPC_SO_OVERRIDE(A6XX, .disable = true));
}

NmEmitStatus emit_gmem_a650_vsc_reg_test(IbWriter &writer, uint32_t pipe, uint32_t slot, bool skip_wfm) {
    /* Exact Mesa tu_cmd_buffer.cc:1485-1488 (CHIP == A6XX): test VSC_CHANNEL_VISIBILITY reg directly. */
    const uint32_t rt =
        A6XX_CP_REG_TEST_0_REG(REG_A6XX_VSC_CHANNEL_VISIBILITY(pipe)) |
        A6XX_CP_REG_TEST_0_BIT(slot) |
        (skip_wfm ? A6XX_CP_REG_TEST_0_SKIP_WAIT_FOR_ME : 0u);
    return writer.emit_pkt7(CP_REG_TEST, &rt, 1);
}

NmEmitStatus emit_gmem_a650_tile_begin(IbWriter &writer,
                                       const NmRenderPassBeginPayload &rp,
                                       const NmA740GmemTilePlan &plan,
                                       uint32_t tx,
                                       uint32_t ty,
                                       uint32_t dynamic_reset_mask,
                                       uint32_t fb_fetch_desc_off,
                                       uint32_t fb_fetch_tex_count,
                                       bool emit_fb_fetch_load,
                                       const NmA740GmemClipRect *clip,
                                       const NmA740VscPlan *vsc,
                                       bool disable_sample_counter,
                                       const NmRenderPassAttachmentDesc *sep_stencil,
                                       bool skip_fb_tile_begin_sync,
                                       bool emit_a2d_scissor,
                                       NmGmemTileCondSkip *partial_cond_skip) {
    Rects rects{};
    if (!compute_rects(rp, plan, clip, rects)) return NM_EMIT_ERR_INVALID_ARGUMENT;
    const auto &mem = rects.mem;
    const auto &clr = rects.clr;

    const uint32_t m_start = pack_marker(RM6_BIN_RENDER_START, true);
    NmEmitStatus st = writer.emit_pkt7(CP_SET_MARKER, &m_start, 1);
    if (st != NM_EMIT_OK) return st;

    const uint32_t x1 = tx * plan.bin_w;
    const uint32_t y1 = ty * plan.bin_h;
    const uint32_t x2 = std::min<uint32_t>(x1 + plan.bin_w, 16384u) - 1u;
    const uint32_t y2 = std::min<uint32_t>(y1 + plan.bin_h, 16384u) - 1u;

    const auto lrz_fb = (vsc != nullptr) ? LRZ_FEEDBACK_EARLY_Z_OR_EARLY_Z_LATE_Z : LRZ_FEEDBACK_EARLY_Z_LATE_Z;
    st = emit_a650_bin_size(writer, plan.bin_w, plan.bin_h, RENDERING_PASS, BUFFERS_IN_GMEM, lrz_fb);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(A6XX_VFD_RENDER_MODE(.render_mode = RENDERING_PASS));
    if (st != NM_EMIT_OK) return st;

    const uint32_t win_sc[2] = {
        static_cast<uint32_t>(GRAS_SC_WINDOW_SCISSOR_TL(A6XX, .x = x1, .y = y1).value),
        static_cast<uint32_t>(GRAS_SC_WINDOW_SCISSOR_BR(A6XX, .x = x2, .y = y2).value),
    };
    st = writer.emit_pkt4(REG_A6XX_GRAS_SC_WINDOW_SCISSOR_TL, win_sc, 2);
    if (st != NM_EMIT_OK) return st;

    if (emit_a2d_scissor) {
        const uint32_t a2d_sc[2] = {
            static_cast<uint32_t>(GRAS_A2D_SCISSOR_TL(A6XX, .x = x1, .y = y1).value),
            static_cast<uint32_t>(GRAS_A2D_SCISSOR_BR(A6XX, .x = x2, .y = y2).value),
        };
        st = writer.emit_pkt4(REG_A6XX_GRAS_A2D_SCISSOR_TL, a2d_sc, 2);
        if (st != NM_EMIT_OK) return st;
    }

    /* A650: SP_WINDOW_OFFSET (0xb4d1) is non-context (PKT4 only!). TPL1_A2D_WINDOW_OFFSET is A8XX-only. */
    st = writer.emit_reg32(SP_WINDOW_OFFSET(A6XX, .x = x1, .y = y1));
    if (st != NM_EMIT_OK) return st;
    const auto rb_wo = A6XX_RB_WINDOW_OFFSET(.x = x1, .y = y1);
    const auto rbr_wo = A6XX_RB_RESOLVE_WINDOW_OFFSET(.x = x1, .y = y1);
    const auto tpl_wo = A6XX_TPL1_WINDOW_OFFSET(.x = x1, .y = y1);
    const std::pair<uint32_t, uint32_t> wo[3] = {
        {rb_wo.reg, static_cast<uint32_t>(rb_wo.value)},
        {rbr_wo.reg, static_cast<uint32_t>(rbr_wo.value)},
        {tpl_wo.reg, static_cast<uint32_t>(tpl_wo.value)},
    };
    st = writer.emit_context_reg_bunch(wo, 3);
    if (st != NM_EMIT_OK) return st;

    if (vsc && vsc->used_pipes > 0u) {
        const uint32_t px = tx / vsc->pipe_w, py = ty / vsc->pipe_h;
        const uint32_t pipe = py * vsc->pipe_count_x + px;
        const uint32_t lx = tx % vsc->pipe_w, ly = ty % vsc->pipe_h;
        const uint32_t last_w = ((plan.tile_count_x - 1u) % vsc->pipe_w) + 1u;
        const uint32_t pw = (px + 1u == vsc->pipe_count_x) ? last_w : vsc->pipe_w;
        const uint32_t slot = ly * pw + lx;
        st = writer.emit_pkt7(CP_WAIT_FOR_ME, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
        const uint32_t mode0 = 0u;
        st = writer.emit_pkt7(CP_SET_MODE, &mode0, 1);
        if (st != NM_EMIT_OK) return st;
        const uint32_t bin_pkt[4] = {
            vsc->pipe_sizes[pipe] | CP_SET_BIN_DATA5_0_VSC_N(slot) | CP_SET_BIN_DATA5_0_VSC_MASK(1u),
            pipe * vsc->draw_strm_pitch,
            pipe * 4u,
            pipe * vsc->prim_strm_pitch,
        };
        st = writer.emit_pkt7(CP_SET_BIN_DATA5_OFFSET, bin_pkt, 4);
        if (st != NM_EMIT_OK) return st;
        const uint32_t vis_off = 0u;
        st = writer.emit_pkt7(CP_SET_VISIBILITY_OVERRIDE, &vis_off, 1);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_pkt7(CP_SET_MODE, &mode0, 1);
        if (st != NM_EMIT_OK) return st;
    } else {
        const uint32_t vis_on = 1u, mode0 = 0u;
        st = writer.emit_pkt7(CP_SET_VISIBILITY_OVERRIDE, &vis_on, 1);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_pkt7(CP_SET_MODE, &mode0, 1);
        if (st != NM_EMIT_OK) return st;
    }

    if (disable_sample_counter) {
        st = writer.emit_reg32(A6XX_RB_SAMPLE_COUNTER_CNTL(.disable = true));
        if (st != NM_EMIT_OK) return st;
    }

    static const bool sPartialSkipNoBody = []() {
        const char *e = getenv("NATIVE_METAL_PARTIAL_SKIP_NO_BODY");
        return e && e[0] != '\0' && e[0] != '0';
    }();
    if (partial_cond_skip != nullptr && vsc != nullptr && vsc->used_pipes > 0u) {
        auto att_stores = [](uint32_t store_act) -> bool {
            return store_act == NM_STORE_ACTION_STORE ||
                   store_act == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE;
        };
        /* (1) Unconditionally clear ONLY CLEAR+STORE attachments (empty tiles get clear color). */
        bool emitted_uncond_clear = false;
        for (uint32_t i = 0u; i < rp.color_count; ++i) {
            const auto &ci = rp.colors[i];
            if (ci.pixel_format == NM_FMT_NONE) continue;
            if (ci.load_action == NM_LOAD_ACTION_CLEAR && att_stores(ci.store_action)) {
                uint32_t cvals[4]{};
                nm_a740_pack_resolve_clear_color(ci.pixel_format, ci.clear_value, cvals);
                st = emit_a650_blit_clear(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                          i, Aspect::Color, cvals, clr.x0, clr.y0, clr.x2, clr.y2);
                if (st != NM_EMIT_OK) return st;
                emitted_uncond_clear = true;
            }
        }
        if (rp.has_depth_stencil) {
            const auto &ds = rp.depth_stencil;
            const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
            const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
            if (has_sep && (!sep_stencil || s8_only)) return NM_EMIT_ERR_INVALID_ARGUMENT;
            if (!s8_only && ds.load_action == NM_LOAD_ACTION_CLEAR && att_stores(ds.store_action)) {
                uint32_t dvals[4]{};
                nm_a740_pack_resolve_clear_color(ds.pixel_format, ds.clear_value, dvals);
                st = emit_a650_blit_clear(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                          0x8u, Aspect::Depth, dvals, clr.x0, clr.y0, clr.x2, clr.y2);
                if (st != NM_EMIT_OK) return st;
                emitted_uncond_clear = true;
            }
            if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
                const auto &st_att = has_sep ? *sep_stencil : ds;
                uint32_t sl = 0u, ss = 0u;
                extract_stencil_actions(ds, sl, ss);
                if (sl == NM_LOAD_ACTION_CLEAR && att_stores(ss)) {
                    const uint32_t svals[4] = {rp.stencil_clear_value & 0xFFu, 0u, 0u, 0u};
                    st = emit_a650_blit_clear(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                              0x9u, Aspect::Stencil, svals, clr.x0, clr.y0, clr.x2, clr.y2);
                    if (st != NM_EMIT_OK) return st;
                    emitted_uncond_clear = true;
                }
            }
        }

        /* (2) Mesa A6XX CP_REG_TEST on VSC_CHANNEL_VISIBILITY(pipe) + CP_COND_REG_EXEC(PRED_TEST). */
        const uint32_t px = tx / vsc->pipe_w, py = ty / vsc->pipe_h;
        const uint32_t pipe = py * vsc->pipe_count_x + px;
        const uint32_t lx = tx % vsc->pipe_w, ly = ty % vsc->pipe_h;
        const uint32_t last_w = ((plan.tile_count_x - 1u) % vsc->pipe_w) + 1u;
        const uint32_t pw = (px + 1u == vsc->pipe_count_x) ? last_w : vsc->pipe_w;
        const uint32_t slot = ly * pw + lx;
        partial_cond_skip->pipe = pipe;
        partial_cond_skip->slot = slot;

        st = emit_gmem_a650_vsc_reg_test(writer, pipe, slot, /*skip_wfm=*/true);
        if (st != NM_EMIT_OK) return st;
        const uint32_t cond_hdr[2] = {CP_COND_REG_EXEC_0_MODE(PRED_TEST), 0u};
        st = writer.emit_pkt7(CP_COND_REG_EXEC, cond_hdr, 2);
        if (st != NM_EMIT_OK) return st;
        const uint32_t cond_dw_idx = writer.word_count() - 1u;
        const uint32_t cond_start_wc = writer.word_count();

        /* (3) Conditionally emit LOADs & transient (DONT_CARE) CLEARs on non-empty tiles only. */
        bool emitted_cond_ops = false;
        for (uint32_t i = 0u; i < rp.color_count; ++i) {
            const auto &ci = rp.colors[i];
            if (ci.pixel_format == NM_FMT_NONE) continue;
            if (ci.load_action == NM_LOAD_ACTION_LOAD) {
                st = emit_a650_blit_load_store(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                               rp.sample_count, i, Aspect::Color, BLIT_EVENT_LOAD,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
                emitted_cond_ops = true;
            } else if (ci.load_action == NM_LOAD_ACTION_CLEAR && !att_stores(ci.store_action)) {
                uint32_t cvals[4]{};
                nm_a740_pack_resolve_clear_color(ci.pixel_format, ci.clear_value, cvals);
                st = emit_a650_blit_clear(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                          i, Aspect::Color, cvals, clr.x0, clr.y0, clr.x2, clr.y2);
                if (st != NM_EMIT_OK) return st;
                emitted_cond_ops = true;
            }
        }
        if (rp.has_depth_stencil) {
            const auto &ds = rp.depth_stencil;
            const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
            const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
            if (!s8_only) {
                if (ds.load_action == NM_LOAD_ACTION_LOAD) {
                    st = emit_a650_blit_load_store(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                                   rp.sample_count, 0x8u, Aspect::Depth, BLIT_EVENT_LOAD,
                                                   mem.x0, mem.y0, mem.x2, mem.y2);
                    if (st != NM_EMIT_OK) return st;
                    emitted_cond_ops = true;
                } else if (ds.load_action == NM_LOAD_ACTION_CLEAR && !att_stores(ds.store_action)) {
                    uint32_t dvals[4]{};
                    nm_a740_pack_resolve_clear_color(ds.pixel_format, ds.clear_value, dvals);
                    st = emit_a650_blit_clear(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                              0x8u, Aspect::Depth, dvals, clr.x0, clr.y0, clr.x2, clr.y2);
                    if (st != NM_EMIT_OK) return st;
                    emitted_cond_ops = true;
                }
            }
            if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
                const auto &st_att = has_sep ? *sep_stencil : ds;
                uint32_t sl = 0u, ss = 0u;
                extract_stencil_actions(ds, sl, ss);
                if (sl == NM_LOAD_ACTION_LOAD) {
                    st = emit_a650_blit_load_store(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                                   rp.sample_count, 0x9u, Aspect::Stencil, BLIT_EVENT_LOAD,
                                                   mem.x0, mem.y0, mem.x2, mem.y2);
                    if (st != NM_EMIT_OK) return st;
                    emitted_cond_ops = true;
                } else if (sl == NM_LOAD_ACTION_CLEAR && !att_stores(ss)) {
                    const uint32_t svals[4] = {rp.stencil_clear_value & 0xFFu, 0u, 0u, 0u};
                    st = emit_a650_blit_clear(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                              0x9u, Aspect::Stencil, svals, clr.x0, clr.y0, clr.x2, clr.y2);
                    if (st != NM_EMIT_OK) return st;
                    emitted_cond_ops = true;
                }
            }
        }
        if (fb_fetch_tex_count > 0u && !skip_fb_tile_begin_sync) {
            if (emitted_uncond_clear || emitted_cond_ops) {
                st = emit_a6_event(writer, PC_CCU_RESOLVE_TS, true);
                if (st != NM_EMIT_OK) return st;
                st = writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
                if (st != NM_EMIT_OK) return st;
            }
            st = emit_a6_event(writer, CACHE_INVALIDATE, false);
            if (st != NM_EMIT_OK) return st;
            st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
            if (st != NM_EMIT_OK) return st;
            if (emit_fb_fetch_load) {
                st = writer.emit_fs_tex_indirect_load(fb_fetch_desc_off, fb_fetch_tex_count);
                if (st != NM_EMIT_OK) return st;
            }
        }
        if (disable_sample_counter) {
            st = writer.emit_reg32(A6XX_RB_SAMPLE_COUNTER_CNTL(.disable = false));
            if (st != NM_EMIT_OK) return st;
        }
        if (sPartialSkipNoBody) {
            writer.patch_word(cond_dw_idx, writer.word_count() - cond_start_wc);
            partial_cond_skip->cond_dwords_idx = UINT32_MAX;
            partial_cond_skip->cond_start_wc = 0u;
            if (dynamic_reset_mask != 0u) {
                st = emit_metal_default_dynamic_state(writer, rp.render_width, rp.render_height, dynamic_reset_mask);
                if (st != NM_EMIT_OK) return st;
            }
        } else {
            if (dynamic_reset_mask != 0u) {
                st = emit_metal_default_dynamic_state(writer, rp.render_width, rp.render_height, dynamic_reset_mask);
                if (st != NM_EMIT_OK) return st;
            }
            partial_cond_skip->cond_dwords_idx = cond_dw_idx;
            partial_cond_skip->cond_start_wc = cond_start_wc;
        }
        return NM_EMIT_OK;
    }

    auto needs_unaligned_preload = [&](const NmRenderPassAttachmentDesc &att,
                                       uint32_t load_act, uint32_t store_act) -> bool {
        if (att.va == 0ULL) return false;
        const bool stores = (store_act == NM_STORE_ACTION_STORE ||
                             store_act == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE);
        if (!stores || load_act == NM_LOAD_ACTION_LOAD) return false;
        return ((plan.resolve_w_aligned > rp.render_width) && (att.width > rp.render_width)) ||
               ((plan.resolve_h_aligned > rp.render_height) && (att.height > rp.render_height));
    };

    bool any_preload_clear_conflict = false;
    bool color_preload[8]{};
    bool depth_preload = false, stencil_preload = false, has_any_clear = false;
    for (uint32_t i = 0u; i < rp.color_count; ++i) {
        const auto &ci = rp.colors[i];
        if (ci.pixel_format == NM_FMT_NONE) continue;
        color_preload[i] = needs_unaligned_preload(ci, ci.load_action, ci.store_action) &&
                           !color_store_uses_cp_blit(ci, rp.sample_count, rp.render_width, rp.render_height);
        if (ci.load_action == NM_LOAD_ACTION_CLEAR) {
            has_any_clear = true;
            if (color_preload[i]) any_preload_clear_conflict = true;
        }
    }
    if (rp.has_depth_stencil) {
        const auto &ds = rp.depth_stencil;
        const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
        const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
        if (has_sep && (!sep_stencil || s8_only)) return NM_EMIT_ERR_INVALID_ARGUMENT;
        if (!s8_only) {
            depth_preload = needs_unaligned_preload(ds, ds.load_action, ds.store_action);
            if (ds.load_action == NM_LOAD_ACTION_CLEAR) {
                has_any_clear = true;
                if (depth_preload) any_preload_clear_conflict = true;
            }
        }
        if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
            const auto &st_att = has_sep ? *sep_stencil : ds;
            uint32_t sl = 0u, ss = 0u;
            extract_stencil_actions(ds, sl, ss);
            stencil_preload = needs_unaligned_preload(st_att, sl, ss);
            if (sl == NM_LOAD_ACTION_CLEAR) {
                has_any_clear = true;
                if (stencil_preload) any_preload_clear_conflict = true;
            }
        }
    }

    bool emitted_load = false;
    for (uint32_t i = 0u; i < rp.color_count; ++i) {
        const auto &ci = rp.colors[i];
        if (ci.pixel_format == NM_FMT_NONE) continue;
        if (ci.load_action == NM_LOAD_ACTION_LOAD || color_preload[i]) {
            st = emit_a650_blit_load_store(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                           rp.sample_count, i, Aspect::Color, BLIT_EVENT_LOAD,
                                           mem.x0, mem.y0, mem.x2, mem.y2);
            if (st != NM_EMIT_OK) return st;
            emitted_load = true;
        }
    }
    if (rp.has_depth_stencil) {
        const auto &ds = rp.depth_stencil;
        const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
        const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
        if (!s8_only && (ds.load_action == NM_LOAD_ACTION_LOAD || depth_preload)) {
            st = emit_a650_blit_load_store(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                           rp.sample_count, 0x8u, Aspect::Depth, BLIT_EVENT_LOAD,
                                           mem.x0, mem.y0, mem.x2, mem.y2);
            if (st != NM_EMIT_OK) return st;
            emitted_load = true;
        }
        if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
            const auto &st_att = has_sep ? *sep_stencil : ds;
            uint32_t sl = 0u, ss = 0u;
            extract_stencil_actions(ds, sl, ss);
            if (sl == NM_LOAD_ACTION_LOAD || stencil_preload) {
                st = emit_a650_blit_load_store(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                               rp.sample_count, 0x9u, Aspect::Stencil, BLIT_EVENT_LOAD,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
                emitted_load = true;
            }
        }
    }

    /* A6XX has NO CCU_END_RESOLVE_GROUP: serialize preload -> clear explicitly via RESOLVE_TS + WFI. */
    if (emitted_load && any_preload_clear_conflict && has_any_clear) {
        st = emit_a6_event(writer, PC_CCU_RESOLVE_TS, true);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
    }

    bool emitted_clear = false;
    for (uint32_t i = 0u; i < rp.color_count; ++i) {
        const auto &ci = rp.colors[i];
        if (ci.pixel_format == NM_FMT_NONE || ci.load_action != NM_LOAD_ACTION_CLEAR) continue;
        uint32_t cvals[4]{};
        nm_a740_pack_resolve_clear_color(ci.pixel_format, ci.clear_value, cvals);
        st = emit_a650_blit_clear(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                  i, Aspect::Color, cvals, clr.x0, clr.y0, clr.x2, clr.y2);
        if (st != NM_EMIT_OK) return st;
        emitted_clear = true;
    }
    if (rp.has_depth_stencil) {
        const auto &ds = rp.depth_stencil;
        const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
        const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
        if (!s8_only && ds.load_action == NM_LOAD_ACTION_CLEAR) {
            uint32_t dvals[4]{};
            nm_a740_pack_resolve_clear_color(ds.pixel_format, ds.clear_value, dvals);
            st = emit_a650_blit_clear(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                      0x8u, Aspect::Depth, dvals, clr.x0, clr.y0, clr.x2, clr.y2);
            if (st != NM_EMIT_OK) return st;
            emitted_clear = true;
        }
        if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
            const auto &st_att = has_sep ? *sep_stencil : ds;
            uint32_t sl = 0u, ss = 0u;
            extract_stencil_actions(ds, sl, ss);
            if (sl == NM_LOAD_ACTION_CLEAR) {
                const uint32_t svals[4] = {rp.stencil_clear_value & 0xFFu, 0u, 0u, 0u};
                st = emit_a650_blit_clear(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                          0x9u, Aspect::Stencil, svals, clr.x0, clr.y0, clr.x2, clr.y2);
                if (st != NM_EMIT_OK) return st;
                emitted_clear = true;
            }
        }
    }

    if (fb_fetch_tex_count > 0u && !skip_fb_tile_begin_sync) {
        if (emitted_load || emitted_clear) {
            st = emit_a6_event(writer, PC_CCU_RESOLVE_TS, true);
            if (st != NM_EMIT_OK) return st;
            st = writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
            if (st != NM_EMIT_OK) return st;
        }
        st = emit_a6_event(writer, CACHE_INVALIDATE, false);
        if (st != NM_EMIT_OK) return st;
        st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
        if (emit_fb_fetch_load) {
            st = writer.emit_fs_tex_indirect_load(fb_fetch_desc_off, fb_fetch_tex_count);
            if (st != NM_EMIT_OK) return st;
        }
    }

    if (disable_sample_counter) {
        st = writer.emit_reg32(A6XX_RB_SAMPLE_COUNTER_CNTL(.disable = false));
        if (st != NM_EMIT_OK) return st;
    }
    if (dynamic_reset_mask != 0u) {
        st = emit_metal_default_dynamic_state(writer, rp.render_width, rp.render_height, dynamic_reset_mask);
        if (st != NM_EMIT_OK) return st;
    }
    return NM_EMIT_OK;
}

NmEmitStatus emit_gmem_a650_tile_end_mrt(IbWriter &writer,
                                         const NmRenderPassBeginPayload &rp,
                                         const NmA740GmemTilePlan &plan,
                                         const NmRenderPassAttachmentDesc *resolve_colors,
                                         uint32_t resolve_mask,
                                         const NmA740GmemClipRect *clip,
                                         bool hw_vsc_active,
                                         bool disable_sample_counter,
                                         const NmRenderPassAttachmentDesc *sep_stencil,
                                         NmGmemTileCondSkip *partial_cond_skip) {
    if (clip != nullptr && resolve_mask != 0u) return NM_EMIT_ERR_INVALID_ARGUMENT;
    Rects rects{};
    if (!compute_rects(rp, plan, clip, rects)) return NM_EMIT_ERR_INVALID_ARGUMENT;
    const auto &mem = rects.mem;

    NmEmitStatus st = NM_EMIT_OK;
    if (partial_cond_skip != nullptr && partial_cond_skip->cond_dwords_idx != UINT32_MAX) {
        st = writer.emit_disable_all_draw_states();
        if (st != NM_EMIT_OK) return st;
        const uint32_t cur_wc = writer.word_count();
        if (cur_wc >= partial_cond_skip->cond_start_wc) {
            writer.patch_word(partial_cond_skip->cond_dwords_idx, cur_wc - partial_cond_skip->cond_start_wc);
        }
        partial_cond_skip->cond_dwords_idx = UINT32_MAX;
        if (hw_vsc_active) {
            const uint32_t m_eod = pack_marker(RM6_BIN_END_OF_DRAWS, true);
            st = writer.emit_pkt7(CP_SET_MARKER, &m_eod, 1);
            if (st != NM_EMIT_OK) return st;
            const uint32_t vis_on = 1u;
            st = writer.emit_pkt7(CP_SET_VISIBILITY_OVERRIDE, &vis_on, 1);
            if (st != NM_EMIT_OK) return st;
        }
    } else {
        if (hw_vsc_active) {
            const uint32_t m_eod = pack_marker(RM6_BIN_END_OF_DRAWS, true);
            st = writer.emit_pkt7(CP_SET_MARKER, &m_eod, 1);
            if (st != NM_EMIT_OK) return st;
            const uint32_t vis_on = 1u;
            st = writer.emit_pkt7(CP_SET_VISIBILITY_OVERRIDE, &vis_on, 1);
            if (st != NM_EMIT_OK) return st;
        }
        st = writer.emit_disable_all_draw_states();
        if (st != NM_EMIT_OK) return st;
    }
    if (disable_sample_counter) {
        st = writer.emit_reg32(A6XX_RB_SAMPLE_COUNTER_CNTL(.disable = true));
        if (st != NM_EMIT_OK) return st;
    }

    const uint32_t m_resolve = pack_marker(RM6_BIN_RESOLVE, true);
    st = writer.emit_pkt7(CP_SET_MARKER, &m_resolve, 1);
    if (st != NM_EMIT_OK) return st;

    if (partial_cond_skip != nullptr) {
        auto att_stores = [](uint32_t store_act) -> bool {
            return store_act == NM_STORE_ACTION_STORE ||
                   store_act == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE;
        };
        bool has_cond_store = false;
        for (uint32_t i = 0u; i < rp.color_count; ++i) {
            const auto &ci = rp.colors[i];
            if (ci.pixel_format == NM_FMT_NONE || !att_stores(ci.store_action)) continue;
            if (ci.load_action == NM_LOAD_ACTION_CLEAR) {
                st = emit_a650_blit_load_store(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                               rp.sample_count, i, Aspect::Color, BLIT_EVENT_STORE,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
            } else {
                has_cond_store = true;
            }
        }
        if (rp.has_depth_stencil) {
            const auto &ds = rp.depth_stencil;
            const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
            const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
            if (has_sep && (!sep_stencil || s8_only)) return NM_EMIT_ERR_INVALID_ARGUMENT;
            if (!s8_only && ds.store_action == NM_STORE_ACTION_STORE) {
                if (ds.load_action == NM_LOAD_ACTION_CLEAR) {
                    st = emit_a650_blit_load_store(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                                   rp.sample_count, 0x8u, Aspect::Depth, BLIT_EVENT_STORE,
                                                   mem.x0, mem.y0, mem.x2, mem.y2);
                    if (st != NM_EMIT_OK) return st;
                } else {
                    has_cond_store = true;
                }
            }
            if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
                const auto &st_att = has_sep ? *sep_stencil : ds;
                uint32_t sl = 0u, ss = 0u;
                extract_stencil_actions(ds, sl, ss);
                if (ss == NM_STORE_ACTION_STORE) {
                    if (sl == NM_LOAD_ACTION_CLEAR) {
                        st = emit_a650_blit_load_store(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                                       rp.sample_count, 0x9u, Aspect::Stencil, BLIT_EVENT_STORE,
                                                       mem.x0, mem.y0, mem.x2, mem.y2);
                        if (st != NM_EMIT_OK) return st;
                    } else {
                        has_cond_store = true;
                    }
                }
            }
        }
        if (has_cond_store) {
            st = emit_gmem_a650_vsc_reg_test(writer, partial_cond_skip->pipe, partial_cond_skip->slot, /*skip_wfm=*/false);
            if (st != NM_EMIT_OK) return st;
            const uint32_t cond_hdr[2] = {CP_COND_REG_EXEC_0_MODE(PRED_TEST), 0u};
            st = writer.emit_pkt7(CP_COND_REG_EXEC, cond_hdr, 2);
            if (st != NM_EMIT_OK) return st;
            const uint32_t cs_dw_idx = writer.word_count() - 1u;
            const uint32_t cs_start_wc = writer.word_count();
            for (uint32_t i = 0u; i < rp.color_count; ++i) {
                const auto &ci = rp.colors[i];
                if (ci.pixel_format == NM_FMT_NONE || !att_stores(ci.store_action) ||
                    ci.load_action == NM_LOAD_ACTION_CLEAR) continue;
                st = emit_a650_blit_load_store(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                               rp.sample_count, i, Aspect::Color, BLIT_EVENT_STORE,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
            }
            if (rp.has_depth_stencil) {
                const auto &ds = rp.depth_stencil;
                const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
                const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
                if (!s8_only && ds.store_action == NM_STORE_ACTION_STORE &&
                    ds.load_action != NM_LOAD_ACTION_CLEAR) {
                    st = emit_a650_blit_load_store(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                                   rp.sample_count, 0x8u, Aspect::Depth, BLIT_EVENT_STORE,
                                                   mem.x0, mem.y0, mem.x2, mem.y2);
                    if (st != NM_EMIT_OK) return st;
                }
                if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
                    const auto &st_att = has_sep ? *sep_stencil : ds;
                    uint32_t sl = 0u, ss = 0u;
                    extract_stencil_actions(ds, sl, ss);
                    if (ss == NM_STORE_ACTION_STORE && sl != NM_LOAD_ACTION_CLEAR) {
                        st = emit_a650_blit_load_store(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                                       rp.sample_count, 0x9u, Aspect::Stencil, BLIT_EVENT_STORE,
                                                       mem.x0, mem.y0, mem.x2, mem.y2);
                        if (st != NM_EMIT_OK) return st;
                    }
                }
            }
            writer.patch_word(cs_dw_idx, writer.word_count() - cs_start_wc);
        }
        /* A6XX has no CONCURRENT_RESOLVE_MODE_2: always WFI before RM6_BIN_RENDER_END (fd6_gmem.cc:1979). */
        st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
        if (st != NM_EMIT_OK) return st;
        const uint32_t m_end = pack_marker(RM6_BIN_RENDER_END, false);
        return writer.emit_pkt7(CP_SET_MARKER, &m_end, 1);
    }

    uint32_t cp_blit_store_mask = 0u;
    uint32_t cp_blit_resolve_mask = 0u;
    bool need_resolve_sep = false;

    for (uint32_t i = 0u; i < rp.color_count; ++i) {
        const auto &ci = rp.colors[i];
        if (ci.pixel_format == NM_FMT_NONE) continue;
        const bool do_store = (ci.store_action == NM_STORE_ACTION_STORE ||
                               ci.store_action == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE);
        const bool do_resolve = (ci.store_action == NM_STORE_ACTION_MULTISAMPLE_RESOLVE ||
                                 ci.store_action == NM_STORE_ACTION_STORE_AND_MULTISAMPLE_RESOLVE);
        if (do_store) {
            if (color_store_uses_cp_blit(ci, rp.sample_count, rp.render_width, rp.render_height)) {
                cp_blit_store_mask |= (1u << i);
            } else {
                st = emit_a650_blit_load_store(writer, ci, plan.color_gmem_offset[i], rp.sample_count,
                                               rp.sample_count, i, Aspect::Color, BLIT_EVENT_STORE,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
                need_resolve_sep = true;
            }
        }
        if (do_resolve) {
            if (!resolve_colors || (resolve_mask & (1u << i)) == 0u) return NM_EMIT_ERR_INVALID_ARGUMENT;
            const uint32_t base_cpp = pixel_format_cpp(ci.pixel_format);
            const bool spill = ((plan.resolve_w_aligned > rp.render_width) && (resolve_colors[i].width > rp.render_width)) ||
                               ((plan.resolve_h_aligned > rp.render_height) && (resolve_colors[i].height > rp.render_height));
            const bool fast_ok = !spill &&
                                 !resolve_needs_cp_blit(resolve_colors[i], rp.render_width, rp.render_height) &&
                                 att_safe_for_a650_gmem(resolve_colors[i], rp.render_width, rp.render_height,
                                                        base_cpp, 1u, true, true);
            if (!fast_ok) {
                cp_blit_resolve_mask |= (1u << i);
            } else if (!do_store) {
                st = emit_a650_blit_load_store(writer, resolve_colors[i], plan.color_gmem_offset[i],
                                               rp.sample_count, 1u, i, Aspect::Color, BLIT_EVENT_STORE,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
            } else {
                if (need_resolve_sep) {
                    st = emit_a6_event(writer, PC_CCU_RESOLVE_TS, true);
                    if (st != NM_EMIT_OK) return st;
                    st = writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
                    if (st != NM_EMIT_OK) return st;
                    st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
                    if (st != NM_EMIT_OK) return st;
                    need_resolve_sep = false;
                }
                st = emit_a650_blit_load_store(writer, resolve_colors[i], plan.color_gmem_offset[i],
                                               rp.sample_count, 1u, i, Aspect::Color, BLIT_EVENT_STORE,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
            }
        }
    }

    if (rp.has_depth_stencil) {
        const auto &ds = rp.depth_stencil;
        const bool s8_only = (ds.pixel_format == NM_FMT_STENCIL8);
        const bool has_sep = ((ds.flags & NM_ATT_FLAG_HAS_SEPARATE_STENCIL) != 0u);
        if (has_sep && (!sep_stencil || s8_only)) return NM_EMIT_ERR_INVALID_ARGUMENT;
        if (!s8_only && ds.store_action == NM_STORE_ACTION_STORE) {
            st = emit_a650_blit_load_store(writer, ds, plan.depth_gmem_offset, rp.sample_count,
                                           rp.sample_count, 0x8u, Aspect::Depth, BLIT_EVENT_STORE,
                                           mem.x0, mem.y0, mem.x2, mem.y2);
            if (st != NM_EMIT_OK) return st;
        }
        if (s8_only || ds.pixel_format == NM_FMT_DEPTH32_FLOAT_STENCIL8 || has_sep) {
            const auto &st_att = has_sep ? *sep_stencil : ds;
            uint32_t sl = 0u, ss = 0u;
            extract_stencil_actions(ds, sl, ss);
            if (ss == NM_STORE_ACTION_STORE) {
                st = emit_a650_blit_load_store(writer, st_att, plan.stencil_gmem_offset, rp.sample_count,
                                               rp.sample_count, 0x9u, Aspect::Stencil, BLIT_EVENT_STORE,
                                               mem.x0, mem.y0, mem.x2, mem.y2);
                if (st != NM_EMIT_OK) return st;
            }
        }
    }

    for (uint32_t i = 0u; i < rp.color_count && cp_blit_store_mask != 0u; ++i) {
        if ((cp_blit_store_mask & (1u << i)) == 0u) continue;
        st = emit_a650_store_cp_blit(writer, rp.colors[i], plan.color_gmem_offset[i], 1u,
                                     plan.color_cpp[i], plan.bin_w, rp.render_width, rp.render_height);
        if (st != NM_EMIT_OK) return st;
    }
    if (cp_blit_resolve_mask != 0u) {
        const uint32_t eff_s = rp.sample_count ? rp.sample_count : 1u;
        for (uint32_t i = 0u; i < rp.color_count; ++i) {
            if ((cp_blit_resolve_mask & (1u << i)) == 0u) continue;
            st = emit_a650_store_cp_blit(writer, resolve_colors[i], plan.color_gmem_offset[i], eff_s,
                                         plan.color_cpp[i], plan.bin_w, rp.render_width, rp.render_height);
            if (st != NM_EMIT_OK) return st;
        }
    }

    /* A6XX has no CONCURRENT_RESOLVE_MODE_2: always WFI before RM6_BIN_RENDER_END (fd6_gmem.cc:1979). */
    st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
    if (st != NM_EMIT_OK) return st;
    const uint32_t m_end = pack_marker(RM6_BIN_RENDER_END, false);
    return writer.emit_pkt7(CP_SET_MARKER, &m_end, 1);
}

NmEmitStatus emit_gmem_a650_pass_epilogue(IbWriter &writer) {
    /* Exact Mesa A6XX GMEM -> SYSMEM transition: drain CCU/blit/UCHE, invalidate CCU & UCHE,
     * WFI, restore RB_CCU_CNTL to SYSMEM (0x30000 FULL), reset bin/window regs & RM6_DIRECT_RENDER. */
    NmEmitStatus st = emit_a6_event(writer, PC_CCU_FLUSH_COLOR_TS, true);
    if (st != NM_EMIT_OK) return st;
    st = emit_a6_event(writer, PC_CCU_FLUSH_DEPTH_TS, true);
    if (st != NM_EMIT_OK) return st;
    st = emit_a6_event(writer, PC_CCU_RESOLVE_TS, true);
    if (st != NM_EMIT_OK) return st;
    st = emit_a6_event(writer, CACHE_FLUSH_TS, true);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_WAIT_MEM_WRITES, nullptr, 0);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
    if (st != NM_EMIT_OK) return st;
    st = emit_a6_event(writer, PC_CCU_INVALIDATE_COLOR, false);
    if (st != NM_EMIT_OK) return st;
    st = emit_a6_event(writer, PC_CCU_INVALIDATE_DEPTH, false);
    if (st != NM_EMIT_OK) return st;
    st = emit_a6_event(writer, CACHE_INVALIDATE, false);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_WAIT_FOR_IDLE, nullptr, 0);
    if (st != NM_EMIT_OK) return st;
    writer.clear_dirty_domains();

    const uint32_t zero = 0u;
    st = writer.emit_pkt7(CP_SKIP_IB2_ENABLE_GLOBAL, &zero, 1);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_pkt7(CP_SKIP_IB2_ENABLE_LOCAL, &zero, 1);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(VPC_SO_OVERRIDE(A6XX, .disable = false));
    if (st != NM_EMIT_OK) return st;

    /* Line above already ran CP_WAIT_FOR_IDLE after CCU/UCHE invalidate; skip dup WFI. */
    st = emit_a650_ccu_transition(writer, false, false, true);
    if (st != NM_EMIT_OK) return st;

    st = emit_a650_bin_size(writer, 0u, 0u, RENDERING_PASS, BUFFERS_IN_SYSMEM,
                            LRZ_FEEDBACK_EARLY_Z_OR_EARLY_Z_LATE_Z);
    if (st != NM_EMIT_OK) return st;
    st = writer.emit_reg32(SP_WINDOW_OFFSET(A6XX, .x = 0, .y = 0));
    if (st != NM_EMIT_OK) return st;
    const auto rb_wo = A6XX_RB_WINDOW_OFFSET(.x = 0, .y = 0);
    const auto rbr_wo = A6XX_RB_RESOLVE_WINDOW_OFFSET(.x = 0, .y = 0);
    const auto tpl_wo = A6XX_TPL1_WINDOW_OFFSET(.x = 0, .y = 0);
    const std::pair<uint32_t, uint32_t> wo[3] = {
        {rb_wo.reg, static_cast<uint32_t>(rb_wo.value)},
        {rbr_wo.reg, static_cast<uint32_t>(rbr_wo.value)},
        {tpl_wo.reg, static_cast<uint32_t>(tpl_wo.value)},
    };
    st = writer.emit_context_reg_bunch(wo, 3);
    if (st != NM_EMIT_OK) return st;

    const uint32_t vis_on = 1u;
    st = writer.emit_pkt7(CP_SET_VISIBILITY_OVERRIDE, &vis_on, 1);
    if (st != NM_EMIT_OK) return st;
    const uint32_t m_direct = pack_marker(RM6_DIRECT_RENDER, false);
    return writer.emit_pkt7(CP_SET_MARKER, &m_direct, 1);
}

} // namespace nm::pm4
