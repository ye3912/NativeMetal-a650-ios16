// SPDX-License-Identifier: BSD-2-Clause-Patent
// Comprehensive Adreno 650 (0x06050002) PM4 unit test suite (r500 / Peer Review Point 8).
// Covers:
//  1. 0x3000 GMEM block alignment & 96/192 tile width alignment/rounding
//  2. CCU clean-before-invalidate invariant (Points 1 & 2) on every transition, epilogue, and barrier
//  3. Mode-change CCU clean+invalidate even when dirty_domains == 0 (Point 2)
//  4. RB_RENDER_CNTL tracking (CP_REG_WRITE(TRACK_RENDER_CNTL)) + CP_COND_REG_EXEC(RENDER_MODE, GMEM|SYSMEM)
//     + binning FS_DISABLE=1 + zero RB_RENDER_CNTL writes inside binning IB2 (Point 3)
//  5. VSC_*_BASE registers emitted strictly AFTER CP_WAIT_FOR_IDLE in binning_begin (Point 4)
//  6. GRAS_LRZ_CNTL emitted via CP_REG_WRITE(TRACK_LRZ) with zero raw PKT4 writes (Point 5)
//  7. Zero A7XX-only packets or protected/A7XX-only registers in all A650 streams (Point 7 & 8)
//  8. A650 192 KiB CCU smart GMEM+HW-VSC routing (Point 6): 1K fillrate -> GMEM(+VSC),
//     150K Triangles (450K verts) -> SYSMEM, 1440x3168 UI -> SYSMEM, small UI -> SYSMEM, kill-switch.

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "pm4_a740/gmem_a650.hpp"
#include "pm4_a740/ib_writer.hpp"
#include "pm4_a740/ubwc_a740.h"
#include "native_metal/command_batch.h"

using namespace nm::pm4;

extern "C" void nm_pm4_a650_set_seqno_scratch(uint64_t seqno_dummy_va);

struct DecodedStats {
    int pkt4_rb_render_cntl = 0;
    int pkt4_gras_lrz_cntl = 0;
    int reg_write_render_cntl = 0;
    int reg_write_render_cntl_guarded = 0;
    int reg_write_render_cntl_bin_fs_dis = 0;
    int reg_write_lrz = 0;
    int a7xx_only_pkts = 0;
    int a7xx_only_regs = 0;
    int protected_bicubic_regs = 0;
    int ts_event_zero_addr = 0;
    int inv_c_without_clean = 0;
    int inv_d_without_clean = 0;
    int rb_ccu_cntl_writes = 0;
    int rb_ccu_cntl_without_sync = 0;
    int vsc_bin_start = 0;
    int vsc_bin_end = 0;
    int set_bin_data5_offset = 0;
    int rm6_bin_vis = 0;
    int rm6_bin_render = 0;
    int rm6_direct = 0;
    int vsc_base_before_wfi = 0;
    int vsc_base_after_wfi = 0;
    int ib2_calls = 0;
    int bin_ib2_rb_render_writes = 0;
};

static bool is_a6xx_ts_event(uint32_t ev) {
    switch (ev) {
        case CACHE_FLUSH_TS:
        case PC_CCU_FLUSH_COLOR_TS:
        case PC_CCU_FLUSH_DEPTH_TS:
        case PC_CCU_RESOLVE_TS:
        case RB_DONE_TS:
            return true;
        default:
            return false;
    }
}

static bool is_a7xx_only_reg(uint32_t r) {
    // Real A7XX-only regs from Mesa a6xx.xml.h:
    //   0x0d08 = REG_A7XX_VSC_UNKNOWN_0D08
    //   0x8812 = REG_A7XX_RB_BUFFER_CNTL
    //   0x88e5 = REG_A7XX_RB_CCU_CACHE_CNTL
    return (r == 0x0d08u || r == 0x8812u || r == 0x88e5u);
}

static bool is_protected_bicubic_reg(uint32_t r) {
    return (r >= 0xb608u && r <= 0xb60cu);
}

static void decode_stream(const uint32_t *w, size_t n, DecodedStats &st,
                          bool in_bin_ib2 = false, const uint32_t *all_words = nullptr,
                          size_t all_words_n = 0, uint64_t ib2_base_va = 0ULL) {
    bool clean_c_seen = false;
    bool clean_d_seen = false;
    bool inv_c_seen = false;
    bool inv_d_seen = false;
    bool wfi_seen_since_inv = false;
    bool in_binning_setup = false;
    bool seen_wfi_in_binning_setup = false;
    bool prev_was_cond_render_mode = false;
    bool next_ib2_is_binning = false;

    for (size_t i = 0; i < n;) {
        const uint32_t h = w[i];
        const uint32_t type = h >> 28;
        if (type == 4u) {
            const uint32_t reg = (h >> 8) & 0x3FFFFu;
            const uint32_t cnt = h & 0x7Fu;
            assert(i + 1u + cnt <= n);
            for (uint32_t k = 0; k < cnt; ++k) {
                const uint32_t r = reg + k;
                if (r == REG_A6XX_RB_RENDER_CNTL) {
                    st.pkt4_rb_render_cntl++;
                    if (in_bin_ib2) st.bin_ib2_rb_render_writes++;
                }
                if (r == REG_A6XX_GRAS_LRZ_CNTL) {
                    st.pkt4_gras_lrz_cntl++;
                }
                if (is_a7xx_only_reg(r)) { std::fprintf(stderr, "LEAK A7XX REG pkt4: 0x%04x\n", r); st.a7xx_only_regs++; }
                if (is_protected_bicubic_reg(r)) { std::fprintf(stderr, "LEAK BICUBIC REG pkt4: 0x%04x\n", r); st.protected_bicubic_regs++; }
                if (r == REG_A6XX_RB_CCU_CNTL) {
                    st.rb_ccu_cntl_writes++;
                    if (!(clean_c_seen && clean_d_seen && inv_c_seen && inv_d_seen && wfi_seen_since_inv)) {
                        st.rb_ccu_cntl_without_sync++;
                    }
                    clean_c_seen = clean_d_seen = inv_c_seen = inv_d_seen = wfi_seen_since_inv = false;
                }
                if (r == REG_A6XX_VSC_SIZE_BASE || r == REG_A6XX_VSC_SIZE_BASE + 1u ||
                    r == REG_A6XX_VSC_PIPE_DATA_PRIM_BASE || r == REG_A6XX_VSC_PIPE_DATA_PRIM_BASE + 1u ||
                    r == REG_A6XX_VSC_PIPE_DATA_DRAW_BASE || r == REG_A6XX_VSC_PIPE_DATA_DRAW_BASE + 1u) {
                    if (in_binning_setup && seen_wfi_in_binning_setup) {
                        st.vsc_base_after_wfi++;
                    } else {
                        st.vsc_base_before_wfi++;
                    }
                }
            }
            prev_was_cond_render_mode = false;
            i += 1u + cnt;
        } else if (type == 7u) {
            const uint32_t op = (h >> 16) & 0x7Fu;
            const uint32_t cnt = h & 0x7FFFu;
            assert(i + 1u + cnt <= n);
            const uint32_t *pl = (cnt > 0) ? (w + i + 1u) : nullptr;

            switch (op) {
                case CP_THREAD_CONTROL:
                case CP_BV_BR_COUNT_OPS:
                case CP_MODIFY_TIMESTAMP:
                case CP_CCHE_INVALIDATE:
                case CP_MEM_TO_SCRATCH_MEM:
                case CP_SET_PSEUDO_REG:
                    std::fprintf(stderr, "LEAK A7XX PKT7 op=0x%02x\n", op);
                    st.a7xx_only_pkts++;
                    break;
                case CP_CONTEXT_REG_BUNCH:
                    for (uint32_t k = 0; k + 1u < cnt; k += 2u) {
                        const uint32_t r = pl[k];
                        if (r == REG_A6XX_RB_RENDER_CNTL) {
                            st.pkt4_rb_render_cntl++;
                            if (in_bin_ib2) st.bin_ib2_rb_render_writes++;
                        }
                        if (r == REG_A6XX_GRAS_LRZ_CNTL) st.pkt4_gras_lrz_cntl++;
                        if (is_a7xx_only_reg(r)) { std::fprintf(stderr, "LEAK A7XX REG bunch: 0x%04x\n", r); st.a7xx_only_regs++; }
                        if (is_protected_bicubic_reg(r)) { std::fprintf(stderr, "LEAK BICUBIC REG bunch: 0x%04x\n", r); st.protected_bicubic_regs++; }
                    }
                    break;
                case CP_SET_MARKER:
                    if (cnt >= 1u) {
                        const uint32_t m = pl[0] & A6XX_CP_SET_MARKER_0_MODE__MASK;
                        if (m == A6XX_CP_SET_MARKER_0_MODE(RM6_BIN_VISIBILITY)) {
                            st.rm6_bin_vis++;
                            in_binning_setup = true;
                            seen_wfi_in_binning_setup = false;
                            next_ib2_is_binning = true;
                        } else if (m == A6XX_CP_SET_MARKER_0_MODE(RM6_BIN_RENDER_START)) {
                            st.rm6_bin_render++;
                            in_binning_setup = false;
                            next_ib2_is_binning = false;
                        } else if (m == A6XX_CP_SET_MARKER_0_MODE(RM6_DIRECT_RENDER)) {
                            st.rm6_direct++;
                            in_binning_setup = false;
                            next_ib2_is_binning = false;
                        }
                    }
                    break;
                case CP_WAIT_FOR_IDLE:
                    if (inv_c_seen || inv_d_seen) wfi_seen_since_inv = true;
                    if (in_binning_setup) seen_wfi_in_binning_setup = true;
                    break;
                case CP_EVENT_WRITE:
                    if (cnt >= 1u) {
                        const uint32_t ev = pl[0] & 0x3Fu;
                        if (is_a6xx_ts_event(ev)) {
                            if (cnt < 4u || (pl[1] == 0u && pl[2] == 0u)) {
                                st.ts_event_zero_addr++;
                            }
                        }
                        if (ev == PC_CCU_FLUSH_COLOR_TS) clean_c_seen = true;
                        if (ev == PC_CCU_FLUSH_DEPTH_TS) clean_d_seen = true;
                        if (ev == PC_CCU_INVALIDATE_COLOR) {
                            if (!clean_c_seen) st.inv_c_without_clean++;
                            inv_c_seen = true;
                            wfi_seen_since_inv = false;
                        }
                        if (ev == PC_CCU_INVALIDATE_DEPTH) {
                            if (!clean_d_seen) st.inv_d_without_clean++;
                            inv_d_seen = true;
                            wfi_seen_since_inv = false;
                        }
                        if (ev == VSC_BINNING_START) {
                            st.vsc_bin_start++;
                            in_binning_setup = false;
                        }
                        if (ev == VSC_BINNING_END) {
                            st.vsc_bin_end++;
                            next_ib2_is_binning = false;
                        }
                    }
                    break;
                case CP_SET_BIN_DATA5_OFFSET:
                    st.set_bin_data5_offset++;
                    break;
                case CP_COND_REG_EXEC:
                    if (cnt >= 2u &&
                        pl[0] == (CP_COND_REG_EXEC_0_MODE(RENDER_MODE) |
                                  CP_COND_REG_EXEC_0_GMEM |
                                  CP_COND_REG_EXEC_0_SYSMEM) &&
                        pl[1] == RENDER_MODE_CP_COND_REG_EXEC_1_DWORDS(4u)) {
                        prev_was_cond_render_mode = true;
                        i += 1u + cnt;
                        continue;
                    }
                    break;
                case CP_REG_WRITE:
                    if (cnt == 3u) {
                        const uint32_t tracker = pl[0] & 0xFu;
                        const uint32_t reg = pl[1];
                        const uint32_t val = pl[2];
                        if (reg == REG_A6XX_RB_RENDER_CNTL) {
                            assert(tracker == TRACK_RENDER_CNTL);
                            st.reg_write_render_cntl++;
                            if (prev_was_cond_render_mode) st.reg_write_render_cntl_guarded++;
                            if ((val & A6XX_RB_RENDER_CNTL_FS_DISABLE) != 0u) {
                                st.reg_write_render_cntl_bin_fs_dis++;
                            }
                            if (in_bin_ib2) st.bin_ib2_rb_render_writes++;
                        } else if (reg == REG_A6XX_GRAS_LRZ_CNTL) {
                            assert(tracker == TRACK_LRZ);
                            assert(val == 0u); // A650 LRZ remains disabled
                            st.reg_write_lrz++;
                        }
                    }
                    break;
                case CP_INDIRECT_BUFFER:
                    if (cnt == 3u && all_words != nullptr) {
                        st.ib2_calls++;
                        const uint64_t va = static_cast<uint64_t>(pl[0]) | (static_cast<uint64_t>(pl[1]) << 32);
                        const uint32_t dw = pl[2];
                        // Intra-BO IB2 words are stored in out.words after segment IB1;
                        // check via relative offset when va < all_words_n * 4 (or patched base).
                        if (va >= ib2_base_va && ((va - ib2_base_va) / 4u) + dw <= all_words_n) {
                            const size_t off = static_cast<size_t>((va - ib2_base_va) / 4u);
                            decode_stream(all_words + off, dw, st, next_ib2_is_binning);
                        }
                    }
                    break;
                default:
                    break;
            }
            prev_was_cond_render_mode = false;
            i += 1u + cnt;
        } else {
            std::fprintf(stderr, "FATAL: unknown PM4 packet header 0x%08x at word %zu\n", h, i);
            assert(false);
        }
    }
}

static void fill_test_att(NmRenderPassAttachmentDesc &att, uint32_t w, uint32_t h,
                          uint32_t fmt, uint32_t layout, uint64_t va) {
    att.va = va;
    att.width = w;
    att.height = h;
    att.pixel_format = fmt;
    att.layout = layout;
    if (layout == NM_LAYOUT_UBWC_4) {
        NmA740Ubwc4Layout u{};
        assert(nm_a740_compute_ubwc4_layout(w, h, fmt, 1u, 1u, 1u, &u) == NM_EMIT_OK);
        att.stride_bytes = u.pixel_pitch;
        att.size_bytes = u.total_bo_bytes;
    } else if (layout == NM_LAYOUT_TILED_6_3) {
        NmA740Tiled63Layout t{};
        assert(nm_a740_compute_tiled63_layout(w, h, fmt, 1u, 1u, &t) == NM_EMIT_OK);
        att.stride_bytes = t.pixel_pitch;
        att.size_bytes = t.total_bo_bytes;
    } else {
        att.stride_bytes = w * 4u;
        att.size_bytes = static_cast<uint64_t>(att.stride_bytes) * h;
    }
}

static void test_1_gmem_blocks_and_tile_alignment() {
    std::printf("[TEST 1] A650 0x3000 GMEM blocks & 96/192 tile alignment...\n");
    // 1a: 1024x1024 RGBA8 UBWC_4 (1K Texture Fillrate)
    {
        NmRenderPassBeginPayload rp{};
        rp.render_width = 1024; rp.render_height = 1024; rp.sample_count = 1; rp.color_count = 1;
        fill_test_att(rp.colors[0], 1024, 1024, NM_FMT_BGRA8_UNORM, NM_LAYOUT_UBWC_4, 0x50000000ULL);
        NmA740GmemTilePlan plan{};
        assert(nm_a650_plan_gmem_tiles(&rp, nullptr, 0u, nullptr, &plan) == NM_EMIT_OK);
        assert(plan.bin_w % 96u == 0u);
        assert(plan.bin_h % 16u == 0u);
        assert(plan.color_gmem_offset[0] % 0x3000u == 0u);
        assert(plan.total_tiles == 6u); // 2x3 = 6 tiles within 1.125 MiB GMEM
        assert(static_cast<uint64_t>(plan.bin_w) * plan.bin_h * 4u <= NM_A650_GMEM_USABLE_BYTES);
        std::printf("  1024x1024 RGBA8 -> bin=%ux%u tiles=%ux%u(%u) gmem_off=0x%x OK\n",
                    plan.bin_w, plan.bin_h, plan.tile_count_x, plan.tile_count_y,
                    plan.total_tiles, plan.color_gmem_offset[0]);
    }
    // 1b: 1024x1024 RGBA8 + D32F_S8 (multi-attachment 0x3000 block alignment!)
    {
        NmRenderPassBeginPayload rp{};
        rp.render_width = 1024; rp.render_height = 1024; rp.sample_count = 1; rp.color_count = 1;
        fill_test_att(rp.colors[0], 1024, 1024, NM_FMT_BGRA8_UNORM, NM_LAYOUT_UBWC_4, 0x50000000ULL);
        rp.has_depth_stencil = 1;
        fill_test_att(rp.depth_stencil, 1024, 1024, NM_FMT_DEPTH32_FLOAT_STENCIL8, NM_LAYOUT_TILED_6_3, 0x51000000ULL);
        NmA740GmemTilePlan plan{};
        assert(nm_a650_plan_gmem_tiles(&rp, nullptr, 0u, nullptr, &plan) == NM_EMIT_OK);
        assert(plan.bin_w % 192u == 0u); // S8 has cpp=1 -> tile_align_w doubles to 192!
        assert(plan.bin_h % 16u == 0u);
        assert(plan.color_gmem_offset[0] % 0x3000u == 0u);
        assert(plan.depth_gmem_offset % 0x3000u == 0u);
        assert(plan.stencil_gmem_offset % 0x3000u == 0u);
        assert(plan.stencil_gmem_offset < NM_A650_GMEM_USABLE_BYTES);
        std::printf("  1024x1024 RGBA8+D32S8 -> bin=%ux%u tiles=%u c=0x%x d=0x%x s=0x%x OK\n",
                    plan.bin_w, plan.bin_h, plan.total_tiles,
                    plan.color_gmem_offset[0], plan.depth_gmem_offset, plan.stencil_gmem_offset);
    }
    // 1c: 1bpp R8 texture -> tile_align_w = 192, max_w rounded down to multiple of 192 (960)
    {
        NmRenderPassBeginPayload rp{};
        rp.render_width = 1024; rp.render_height = 1024; rp.sample_count = 1; rp.color_count = 1;
        fill_test_att(rp.colors[0], 1024, 1024, NM_FMT_R8_UNORM, NM_LAYOUT_TILED_6_3, 0x50000000ULL);
        NmA740GmemTilePlan plan{};
        assert(nm_a650_plan_gmem_tiles(&rp, nullptr, 0u, nullptr, &plan) == NM_EMIT_OK);
        assert(plan.bin_w % 192u == 0u);
        assert(plan.bin_w <= 960u);
        assert(plan.bin_h % 16u == 0u);
        assert(plan.color_gmem_offset[0] % 0x3000u == 0u);
        std::printf("  1024x1024 R8 -> bin=%ux%u tiles=%u OK\n", plan.bin_w, plan.bin_h, plan.total_tiles);
    }
    // 1d: 1440x3168 OnePlus 8 Pro fullscreen
    {
        NmRenderPassBeginPayload rp{};
        rp.render_width = 1440; rp.render_height = 3168; rp.sample_count = 1; rp.color_count = 1;
        fill_test_att(rp.colors[0], 1440, 3168, NM_FMT_BGRA8_UNORM, NM_LAYOUT_UBWC_4, 0x50000000ULL);
        NmA740GmemTilePlan plan{};
        assert(nm_a650_plan_gmem_tiles(&rp, nullptr, 0u, nullptr, &plan) == NM_EMIT_OK);
        assert(plan.bin_w % 96u == 0u && plan.bin_h % 16u == 0u);
        assert(plan.total_tiles > 16u);
        std::printf("  1440x3168 BGRA8 -> bin=%ux%u tiles=%u (>16) OK\n",
                    plan.bin_w, plan.bin_h, plan.total_tiles);
    }
}

static void test_2_ccu_clean_before_inv_and_mode_switch() {
    std::printf("[TEST 2] A650 CCU clean-before-invalidate & mode-switch (Points 1 & 2)...\n");
    IbLimits lim{};
    lim.chip_id = NM_ADRENO650_CHIP_ID;
    lim.emit_ib1_preamble = false;
    lim.max_dwords_per_ib = 4096;

    // 2a: Direct mode switch GMEM (1) -> SYSMEM (0) with dirty_domains == 0 and force_clean_and_inv == false!
    {
        IbWriter w(lim);
        assert(w.ensure_budget(256, 0, 0, NM_IB_SEG_CONTAINS_RENDER_PASS) == NM_EMIT_OK);
        w.set_a650_ccu_mode(1);
        w.mark_ccu_cntl_emitted();
        w.clear_dirty_domains();
        assert(emit_a650_ccu_transition(w, false, false, false) == NM_EMIT_OK);
        SegmentedBatch out{};
        assert(w.finish(out) == NM_EMIT_OK);
        DecodedStats st{};
        decode_stream(out.words.data(), out.words.size(), st);
        assert(st.rb_ccu_cntl_writes == 1);
        assert(st.rb_ccu_cntl_without_sync == 0);
        assert(st.inv_c_without_clean == 0);
        assert(st.inv_d_without_clean == 0);
        assert(st.ts_event_zero_addr == 0);
        std::printf("  GMEM->SYSMEM (dirty=0, force=false): clean+inv+WFI before RB_CCU_CNTL OK\n");
    }
    // 2b: SYSMEM (0) -> GMEM (1) with dirty_domains == 0
    {
        IbWriter w(lim);
        assert(w.ensure_budget(256, 0, 0, NM_IB_SEG_CONTAINS_RENDER_PASS) == NM_EMIT_OK);
        w.set_a650_ccu_mode(0);
        w.mark_ccu_cntl_emitted();
        w.clear_dirty_domains();
        assert(emit_a650_ccu_transition(w, true, false, false) == NM_EMIT_OK);
        SegmentedBatch out{};
        assert(w.finish(out) == NM_EMIT_OK);
        DecodedStats st{};
        decode_stream(out.words.data(), out.words.size(), st);
        assert(st.rb_ccu_cntl_writes == 1);
        assert(st.rb_ccu_cntl_without_sync == 0);
        assert(st.inv_c_without_clean == 0);
        assert(st.inv_d_without_clean == 0);
        std::printf("  SYSMEM->GMEM (dirty=0, force=false): clean+inv+WFI before RB_CCU_CNTL OK\n");
    }
    // 2c: Same mode SYSMEM (0) -> SYSMEM (0) with force=false -> zero words emitted!
    {
        IbWriter w(lim);
        assert(w.ensure_budget(256, 0, 0, NM_IB_SEG_CONTAINS_RENDER_PASS) == NM_EMIT_OK);
        w.set_a650_ccu_mode(0);
        w.mark_ccu_cntl_emitted();
        const uint32_t before = w.word_count();
        assert(emit_a650_ccu_transition(w, false, false, false) == NM_EMIT_OK);
        assert(w.word_count() == before);
        std::printf("  SYSMEM->SYSMEM (same mode): 0 extra dwords OK\n");
    }
    // 2d: emit_gmem_a650_pass_epilogue with dirty == 0 must STILL emit clean before invalidate!
    {
        IbWriter w(lim);
        assert(w.ensure_budget(256, 0, 0, NM_IB_SEG_CONTAINS_RENDER_PASS) == NM_EMIT_OK);
        w.set_a650_ccu_mode(1);
        w.mark_ccu_cntl_emitted();
        w.clear_dirty_domains();
        assert(emit_gmem_a650_pass_epilogue(w) == NM_EMIT_OK);
        SegmentedBatch out{};
        assert(w.finish(out) == NM_EMIT_OK);
        DecodedStats st{};
        decode_stream(out.words.data(), out.words.size(), st);
        assert(st.rb_ccu_cntl_writes == 1);
        assert(st.rb_ccu_cntl_without_sync == 0);
        assert(st.inv_c_without_clean == 0);
        assert(st.inv_d_without_clean == 0);
        assert(st.a7xx_only_pkts == 0 && st.a7xx_only_regs == 0);
        std::printf("  emit_gmem_a650_pass_epilogue (dirty=0): clean-before-inv + RB_CCU_CNTL OK\n");
    }
}

struct RenderCaseResult {
    bool ran_gmem = false;
    bool ran_hw_vsc = false;
    DecodedStats st{};
};

static RenderCaseResult run_a650_render_case(uint32_t w, uint32_t h,
                                             uint32_t load_act, uint32_t store_act,
                                             bool with_depth, uint32_t draw_count,
                                             uint32_t verts_per_draw, uint32_t inst_per_draw,
                                             uint32_t layout = NM_LAYOUT_UBWC_4) {
    NmA740Ubwc4Layout c_ubwc{};
    NmA740Tiled63Layout c_tiled{};
    uint32_t c_stride = w * 4u;
    uint64_t c_bytes = static_cast<uint64_t>(c_stride) * h;
    if (layout == NM_LAYOUT_UBWC_4) {
        assert(nm_a740_compute_ubwc4_layout(w, h, NM_FMT_BGRA8_UNORM, 1u, 1u, 1u, &c_ubwc) == NM_EMIT_OK);
        c_stride = c_ubwc.pixel_pitch;
        c_bytes = c_ubwc.total_bo_bytes;
    } else if (layout == NM_LAYOUT_TILED_6_3) {
        assert(nm_a740_compute_tiled63_layout(w, h, NM_FMT_BGRA8_UNORM, 1u, 1u, &c_tiled) == NM_EMIT_OK);
        c_stride = c_tiled.pixel_pitch;
        c_bytes = c_tiled.total_bo_bytes;
    }

    NmA740Ubwc4Layout d_ubwc{};
    uint32_t d_stride = 0u;
    uint64_t d_bytes = 0ULL;
    if (with_depth) {
        assert(nm_a740_compute_ubwc4_layout(w, h, NM_FMT_DEPTH32_FLOAT, 1u, 1u, 1u, &d_ubwc) == NM_EMIT_OK);
        d_stride = d_ubwc.pixel_pitch;
        d_bytes = d_ubwc.total_bo_bytes;
    }

    constexpr uint64_t kColorVa = 0x50000000ULL;
    constexpr uint64_t kDepthVa = 0x54000000ULL;
    constexpr uint64_t kVsVa    = 0x60000000ULL;
    constexpr uint64_t kFsVa    = 0x60010000ULL;
    constexpr uint64_t kVscVa   = 0x70000000ULL;

    NmRenderPassBeginPayload rp{};
    rp.render_width = w; rp.render_height = h;
    rp.sample_count = 1u; rp.color_count = 1u;
    rp.render_mode = NM_RENDER_MODE_GMEM; // planner proposes GMEM; emitter decides GMEM vs SYSMEM
    rp.colors[0].va = kColorVa;
    rp.colors[0].size_bytes = c_bytes;
    rp.colors[0].width = w; rp.colors[0].height = h;
    rp.colors[0].stride_bytes = c_stride;
    rp.colors[0].pixel_format = NM_FMT_BGRA8_UNORM;
    rp.colors[0].layout = layout;
    rp.colors[0].load_action = load_act;
    rp.colors[0].store_action = store_act;
    if (with_depth) {
        rp.has_depth_stencil = 1u;
        rp.depth_stencil.va = kDepthVa;
        rp.depth_stencil.size_bytes = d_bytes;
        rp.depth_stencil.width = w; rp.depth_stencil.height = h;
        rp.depth_stencil.stride_bytes = d_stride;
        rp.depth_stencil.pixel_format = NM_FMT_DEPTH32_FLOAT;
        rp.depth_stencil.layout = NM_LAYOUT_UBWC_4;
        rp.depth_stencil.load_action = NM_LOAD_ACTION_CLEAR;
        rp.depth_stencil.store_action = NM_STORE_ACTION_DONT_CARE;
    }

    NmRenderPipelinePayload pipe{};
    pipe.vs_va = kVsVa; pipe.vs_instrlen = 4; pipe.vs_full_regs = 4; pipe.vs_out_count = 1;
    pipe.vs_out_reg[0] = 0x00000000u; pipe.vs_vpc_dst[0] = 0x00000000u;
    pipe.fs_va = kFsVa; pipe.fs_instrlen = 4; pipe.fs_full_regs = 4;
    pipe.mrt0_format = NM_FMT_BGRA8_UNORM; pipe.color_write_mask = 0xFu;
    pipe.vpc_stride = 4; pipe.pos_loc = 0; pipe.psize_loc = 255;
    pipe.vfd_vertex_regid = 0xFC; pipe.vfd_instance_regid = 0xFC;

    std::vector<uint8_t> payloads;
    auto append_pl = [&](const void *p, size_t sz) -> uint32_t {
        while (payloads.size() & 7u) payloads.push_back(0u);
        uint32_t off = static_cast<uint32_t>(payloads.size());
        const uint8_t *b = static_cast<const uint8_t *>(p);
        payloads.insert(payloads.end(), b, b + sz);
        return off;
    };

    std::vector<NmCommandRecord> cmds;
    {
        NmCommandRecord c{};
        c.opcode = NM_CMD_BEGIN_PASS;
        c.inline_args[0] = 1u;
        c.payload_offset = append_pl(&rp, sizeof(rp));
        c.payload_bytes = sizeof(rp);
        cmds.push_back(c);
    }
    {
        NmCommandRecord c{};
        c.opcode = NM_CMD_BIND_RENDER_PIPELINE;
        c.payload_offset = append_pl(&pipe, sizeof(pipe));
        c.payload_bytes = sizeof(pipe);
        cmds.push_back(c);
    }
    for (uint32_t d = 0; d < draw_count; ++d) {
        NmCommandRecord c{};
        c.opcode = NM_CMD_DRAW_PRIMITIVES;
        c.inline_args[0] = NM_PRIM_TRIANGLE_LIST;
        c.inline_args[1] = (static_cast<uint64_t>(verts_per_draw) << 32) | 0u;
        c.inline_args[2] = static_cast<uint64_t>(inst_per_draw);
        cmds.push_back(c);
    }
    {
        NmCommandRecord c{};
        c.opcode = NM_CMD_END_PASS;
        c.inline_args[0] = 1u;
        cmds.push_back(c);
    }

    NmCommandBatchHeader hdr{};
    hdr.magic = NM_COMMAND_BATCH_MAGIC;
    hdr.abi_major = NM_COMMAND_BATCH_ABI_MAJOR;
    hdr.abi_minor = NM_COMMAND_BATCH_ABI_MINOR;
    hdr.backend_kind = NM_BACKEND_XNU_ADRENO;
    hdr.header_bytes = sizeof(hdr);
    hdr.address_space_generation = 1;
    hdr.batch_id = 1;
    hdr.command_count = static_cast<uint32_t>(cmds.size());
    hdr.commands_offset = sizeof(hdr);
    hdr.commands_bytes = static_cast<uint32_t>(cmds.size() * sizeof(NmCommandRecord));
    hdr.resources_offset = hdr.commands_offset + hdr.commands_bytes;
    hdr.relocs_offset = hdr.resources_offset;
    hdr.fences_offset = hdr.relocs_offset;
    hdr.payload_offset = hdr.fences_offset;
    hdr.payload_bytes = static_cast<uint32_t>(payloads.size());
    hdr.total_bytes = hdr.payload_offset + hdr.payload_bytes;

    std::vector<uint8_t> buf(hdr.total_bytes, 0u);
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    std::memcpy(buf.data() + hdr.commands_offset, cmds.data(), hdr.commands_bytes);
    if (!payloads.empty()) {
        std::memcpy(buf.data() + hdr.payload_offset, payloads.data(), payloads.size());
    }
    hdr.checksum = nm_command_batch_compute_checksum(buf.data(), buf.size());
    std::memcpy(buf.data(), &hdr, sizeof(hdr));

    IbLimits lim{};
    lim.chip_id = NM_ADRENO650_CHIP_ID;
    lim.emit_ib1_preamble = true;
    lim.enable_gmem_ib2 = true;
    lim.skip_reloc_tables = true;
    lim.max_dwords_per_ib = 65536u;
    lim.vsc_bo_va = kVscVa;
    lim.vsc_bo_bytes = 8u * 1024u * 1024u;

    SegmentedBatch out{};
    const NmEmitStatus es = emit_command_batch(buf.data(), buf.size(), 1u, lim, out);
    assert(es == NM_EMIT_OK);
    assert(out.segments.size() == 1u);

    RenderCaseResult res{};
    const auto &seg = out.segments[0];
    // Decode IB1 segment words; intra-BO IB2s sit at word offset seg.word_offset + seg.ib2_word_offset (unpatched VA == byte offset in IB2 block)
    // Walk IB1 first:
    decode_stream(out.words.data() + seg.word_offset, seg.word_count, res.st);
    // Decode every IB2 call recorded in out.ib2_patches against out.ib2_words,
    // distinguishing binning IB2 (between RM6_BIN_VISIBILITY and RM6_BIN_RENDER_START)
    // from tile render IB2s!
    if (!out.ib2_patches.empty()) {
        bool is_bin = false;
        const uint32_t *ib1 = out.words.data() + seg.word_offset;
        for (size_t i = 0; i < seg.word_count;) {
            uint32_t h0 = ib1[i], ty = h0 >> 28;
            if (ty == 4u) { i += 1u + (h0 & 0x7Fu); }
            else if (ty == 7u) {
                uint32_t op = (h0 >> 16) & 0x7Fu, cnt = h0 & 0x7FFFu;
                if (op == CP_SET_MARKER && cnt >= 1u) {
                    uint32_t m = ib1[i+1] & A6XX_CP_SET_MARKER_0_MODE__MASK;
                    if (m == A6XX_CP_SET_MARKER_0_MODE(RM6_BIN_VISIBILITY)) is_bin = true;
                    else if (m == A6XX_CP_SET_MARKER_0_MODE(RM6_BIN_RENDER_START)) is_bin = false;
                } else if (op == CP_INDIRECT_BUFFER && cnt == 3u) {
                    bool matched = false;
                    for (const auto &p : out.ib2_patches) {
                        if (p.segment_index == 0u &&
                            (p.ib1_word_offset == i || p.ib1_word_offset == i + 1u)) {
                            assert(p.ib2_word_offset + p.ib2_word_count <= out.ib2_words.size());
                            res.st.ib2_calls++;
                            decode_stream(out.ib2_words.data() + p.ib2_word_offset,
                                          p.ib2_word_count, res.st, is_bin);
                            matched = true;
                            break;
                        }
                    }
                    assert(matched);
                }
                i += 1u + cnt;
            } else break;
        }
    }

    res.ran_gmem = (res.st.rm6_bin_render > 0);
    res.ran_hw_vsc = (res.st.vsc_bin_start > 0);
    return res;
}

static void test_3_4_5_6_7_end_to_end() {
    std::printf("[TEST 3-7] A650 HW-VSC, RB_RENDER_CNTL, VSC base after WFI, TRACK_LRZ, smart GMEM...\n");

    // Case A: 1K Texture Fillrate (1024x1024 RGBA8 UBWC_4, 16 draws x 6 verts, Clear+Store) -> GMEM + HW-VSC!
    {
        auto r = run_a650_render_case(1024, 1024, NM_LOAD_ACTION_CLEAR, NM_STORE_ACTION_STORE,
                                      false, 16, 6, 1, NM_LAYOUT_UBWC_4);
        assert(r.ran_gmem);
        assert(r.ran_hw_vsc);
        assert(r.st.rm6_bin_vis == 1);
        assert(r.st.vsc_bin_start == 1 && r.st.vsc_bin_end == 1);
        assert(r.st.rm6_bin_render == 6);           // 6 tiles (576x480)
        assert(r.st.set_bin_data5_offset == 6);     // 6 tiles with VSC
        assert(r.st.ib2_calls == 7);                // 1 binning IB2 + 6 tile render IB2s decoded!
        assert(r.st.pkt4_rb_render_cntl == 0);      // ZERO raw PKT4 RB_RENDER_CNTL!
        assert(r.st.reg_write_render_cntl >= 14);   // preamble + bin + 6 tiles + 6 tile-IB2 PSO binds!
        assert(r.st.reg_write_render_cntl_bin_fs_dis >= 1); // binning FS_DISABLE=1!
        assert(r.st.reg_write_render_cntl_guarded >= 12);   // 6 tile_begin + 6 PSO binds guarded by CP_COND_REG_EXEC!
        assert(r.st.bin_ib2_rb_render_writes == 0); // ZERO RB_RENDER_CNTL writes inside binning IB2!
        assert(r.st.vsc_base_before_wfi == 0);      // Point 4: ZERO VSC base regs before WFI!
        assert(r.st.vsc_base_after_wfi == 6);       // 3 base regs x 2 dwords strictly AFTER WFI!
        assert(r.st.pkt4_gras_lrz_cntl == 0);       // Point 5: ZERO raw PKT4 GRAS_LRZ_CNTL!
        assert(r.st.reg_write_lrz >= 1);            // TRACK_LRZ used!
        assert(r.st.inv_c_without_clean == 0 && r.st.inv_d_without_clean == 0);
        assert(r.st.rb_ccu_cntl_without_sync == 0);
        assert(r.st.a7xx_only_pkts == 0 && r.st.a7xx_only_regs == 0 && r.st.protected_bicubic_regs == 0);
        assert(r.st.ts_event_zero_addr == 0);
        std::printf("  Case A (1K Fillrate 16x6v Clear+Store): GMEM+HW-VSC 6 tiles, 0 raw RB_RENDER/LRZ, "
                    "bin_fs_dis=%d guarded=%d vsc_after_wfi=%d OK\n",
                    r.st.reg_write_render_cntl_bin_fs_dis, r.st.reg_write_render_cntl_guarded,
                    r.st.vsc_base_after_wfi);
    }

    // Case B: 1K Texture Fillrate instanced (1024x1024 RGBA8 UBWC_4, 1 draw x 6 verts x 64 inst = 384 verts, Load+Store) -> GMEM!
    {
        auto r = run_a650_render_case(1024, 1024, NM_LOAD_ACTION_LOAD, NM_STORE_ACTION_STORE,
                                      false, 1, 6, 64, NM_LAYOUT_UBWC_4);
        assert(r.ran_gmem);
        assert(r.st.rm6_bin_render == 6);
        assert(r.st.pkt4_rb_render_cntl == 0 && r.st.pkt4_gras_lrz_cntl == 0);
        assert(r.st.inv_c_without_clean == 0 && r.st.inv_d_without_clean == 0);
        assert(r.st.a7xx_only_pkts == 0 && r.st.a7xx_only_regs == 0);
        std::printf("  Case B (1K Fillrate 1x6x64inst Load+Store): GMEM 6 tiles OK\n");
    }

    // Case C: 150K Triangles (1024x1024 RGBA8+D32F, 1 draw x 450,000 verts) -> SYSMEM (1x VS!)
    {
        auto r = run_a650_render_case(1024, 1024, NM_LOAD_ACTION_CLEAR, NM_STORE_ACTION_STORE,
                                      true, 1, 450000, 1, NM_LAYOUT_UBWC_4);
        assert(!r.ran_gmem);
        assert(r.st.rm6_direct >= 1);
        assert(r.st.pkt4_rb_render_cntl == 0 && r.st.pkt4_gras_lrz_cntl == 0);
        assert(r.st.reg_write_render_cntl >= 2 && r.st.reg_write_lrz >= 1);
        assert(r.st.a7xx_only_pkts == 0 && r.st.a7xx_only_regs == 0);
        std::printf("  Case C (150K Triangles 450K verts): SYSMEM (1x VS preserved) OK\n");
    }

    // Case D: 1440x3168 WindowServer fullscreen (18 tiles > 16, 2 draws) -> SYSMEM (zero UI ping-pong!)
    {
        auto r = run_a650_render_case(1440, 3168, NM_LOAD_ACTION_CLEAR, NM_STORE_ACTION_STORE,
                                      false, 2, 6, 1, NM_LAYOUT_UBWC_4);
        assert(!r.ran_gmem);
        assert(r.st.rm6_direct >= 1);
        assert(r.st.pkt4_rb_render_cntl == 0 && r.st.pkt4_gras_lrz_cntl == 0);
        std::printf("  Case D (1440x3168 WindowServer 18 tiles): SYSMEM OK\n");
    }

    // Case E: 256x256 small UI icon (1 draw, 6 verts) -> SYSMEM!
    {
        auto r = run_a650_render_case(256, 256, NM_LOAD_ACTION_CLEAR, NM_STORE_ACTION_STORE,
                                      false, 1, 6, 1, NM_LAYOUT_UBWC_4);
        assert(!r.ran_gmem);
        assert(r.st.rm6_direct >= 1);
        std::printf("  Case E (256x256 small UI): SYSMEM OK\n");
    }

    // Case F: Multi-pass SYSMEM -> GMEM+HW-VSC -> SYSMEM -> GMEM+HW-VSC in a single batch!
    {
        std::vector<uint8_t> payloads;
        auto append_pl = [&](const void *p, size_t sz) -> uint32_t {
            while (payloads.size() & 7u) payloads.push_back(0u);
            uint32_t off = static_cast<uint32_t>(payloads.size());
            const uint8_t *b = static_cast<const uint8_t *>(p);
            payloads.insert(payloads.end(), b, b + sz);
            return off;
        };
        NmRenderPipelinePayload pipe{};
        pipe.vs_va = 0x60000000ULL; pipe.vs_instrlen = 4; pipe.vs_full_regs = 4; pipe.vs_out_count = 1;
        pipe.fs_va = 0x60010000ULL; pipe.fs_instrlen = 4; pipe.fs_full_regs = 4;
        pipe.mrt0_format = NM_FMT_BGRA8_UNORM; pipe.color_write_mask = 0xFu;
        pipe.vpc_stride = 4; pipe.pos_loc = 0; pipe.psize_loc = 255;
        pipe.vfd_vertex_regid = 0xFC; pipe.vfd_instance_regid = 0xFC;

        std::vector<NmCommandRecord> cmds;
        auto add_pass = [&](uint32_t pid, uint32_t w, uint32_t h, uint32_t draws, uint64_t cva) {
            NmRenderPassBeginPayload rp{};
            rp.render_width = w; rp.render_height = h;
            rp.sample_count = 1u; rp.color_count = 1u;
            rp.render_mode = NM_RENDER_MODE_GMEM;
            fill_test_att(rp.colors[0], w, h, NM_FMT_BGRA8_UNORM, NM_LAYOUT_UBWC_4, cva);
            rp.colors[0].load_action = NM_LOAD_ACTION_CLEAR;
            rp.colors[0].store_action = NM_STORE_ACTION_STORE;
            NmCommandRecord c0{};
            c0.opcode = NM_CMD_BEGIN_PASS; c0.inline_args[0] = pid;
            c0.payload_offset = append_pl(&rp, sizeof(rp)); c0.payload_bytes = sizeof(rp);
            cmds.push_back(c0);
            NmCommandRecord c1{};
            c1.opcode = NM_CMD_BIND_RENDER_PIPELINE;
            c1.payload_offset = append_pl(&pipe, sizeof(pipe)); c1.payload_bytes = sizeof(pipe);
            cmds.push_back(c1);
            for (uint32_t d = 0; d < draws; ++d) {
                NmCommandRecord cd{};
                cd.opcode = NM_CMD_DRAW_PRIMITIVES;
                cd.inline_args[0] = NM_PRIM_TRIANGLE_LIST;
                cd.inline_args[1] = (6ULL << 32) | 0u;
                cd.inline_args[2] = 1ULL;
                cmds.push_back(cd);
            }
            NmCommandRecord ce{};
            ce.opcode = NM_CMD_END_PASS; ce.inline_args[0] = pid;
            cmds.push_back(ce);
        };
        add_pass(1, 256, 256, 1, 0x50000000ULL);   // SYSMEM
        add_pass(2, 1024, 1024, 8, 0x51000000ULL); // GMEM + HW-VSC (6 tiles)
        add_pass(3, 1440, 3168, 2, 0x52000000ULL); // SYSMEM
        add_pass(4, 1024, 1024, 8, 0x53000000ULL); // GMEM + HW-VSC (6 tiles)

        NmCommandBatchHeader hdr{};
        hdr.magic = NM_COMMAND_BATCH_MAGIC;
        hdr.abi_major = NM_COMMAND_BATCH_ABI_MAJOR;
        hdr.abi_minor = NM_COMMAND_BATCH_ABI_MINOR;
        hdr.backend_kind = NM_BACKEND_XNU_ADRENO;
        hdr.header_bytes = sizeof(hdr);
        hdr.address_space_generation = 1;
        hdr.batch_id = 2;
        hdr.command_count = static_cast<uint32_t>(cmds.size());
        hdr.commands_offset = sizeof(hdr);
        hdr.commands_bytes = static_cast<uint32_t>(cmds.size() * sizeof(NmCommandRecord));
        hdr.resources_offset = hdr.commands_offset + hdr.commands_bytes;
        hdr.relocs_offset = hdr.resources_offset;
        hdr.fences_offset = hdr.relocs_offset;
        hdr.payload_offset = hdr.fences_offset;
        hdr.payload_bytes = static_cast<uint32_t>(payloads.size());
        hdr.total_bytes = hdr.payload_offset + hdr.payload_bytes;
        std::vector<uint8_t> buf(hdr.total_bytes, 0u);
        std::memcpy(buf.data(), &hdr, sizeof(hdr));
        std::memcpy(buf.data() + hdr.commands_offset, cmds.data(), hdr.commands_bytes);
        std::memcpy(buf.data() + hdr.payload_offset, payloads.data(), payloads.size());
        hdr.checksum = nm_command_batch_compute_checksum(buf.data(), buf.size());
        std::memcpy(buf.data(), &hdr, sizeof(hdr));

        IbLimits lim{};
        lim.chip_id = NM_ADRENO650_CHIP_ID;
        lim.emit_ib1_preamble = true;
        lim.enable_gmem_ib2 = true;
        lim.skip_reloc_tables = true;
        lim.max_dwords_per_ib = 65536u;
        lim.vsc_bo_va = 0x70000000ULL;
        lim.vsc_bo_bytes = 8u * 1024u * 1024u;
        SegmentedBatch out{};
        assert(emit_command_batch(buf.data(), buf.size(), 1u, lim, out) == NM_EMIT_OK);
        DecodedStats st{};
        for (size_t si = 0; si < out.segments.size(); ++si) {
            const auto &seg = out.segments[si];
            decode_stream(out.words.data() + seg.word_offset, seg.word_count, st);
            bool is_bin = false;
            const uint32_t *ib1 = out.words.data() + seg.word_offset;
            for (size_t i = 0; i < seg.word_count;) {
                uint32_t h0 = ib1[i], ty = h0 >> 28;
                if (ty == 4u) { i += 1u + (h0 & 0x7Fu); }
                else if (ty == 7u) {
                    uint32_t op = (h0 >> 16) & 0x7Fu, cnt = h0 & 0x7FFFu;
                    if (op == CP_SET_MARKER && cnt >= 1u) {
                        uint32_t m = ib1[i+1] & A6XX_CP_SET_MARKER_0_MODE__MASK;
                        if (m == A6XX_CP_SET_MARKER_0_MODE(RM6_BIN_VISIBILITY)) is_bin = true;
                        else if (m == A6XX_CP_SET_MARKER_0_MODE(RM6_BIN_RENDER_START)) is_bin = false;
                    } else if (op == CP_INDIRECT_BUFFER && cnt == 3u) {
                        for (const auto &p : out.ib2_patches) {
                            if (p.segment_index == si &&
                                (p.ib1_word_offset == i || p.ib1_word_offset == i + 1u)) {
                                st.ib2_calls++;
                                decode_stream(out.ib2_words.data() + p.ib2_word_offset,
                                              p.ib2_word_count, st, is_bin);
                                break;
                            }
                        }
                    }
                    i += 1u + cnt;
                } else break;
            }
        }
        assert(st.rm6_direct >= 2 && st.rm6_bin_vis == 2 && st.rm6_bin_render == 12);
        assert(st.vsc_bin_start == 2 && st.vsc_bin_end == 2);
        assert(st.pkt4_rb_render_cntl == 0 && st.pkt4_gras_lrz_cntl == 0);
        assert(st.bin_ib2_rb_render_writes == 0);
        assert(st.vsc_base_before_wfi == 0 && st.vsc_base_after_wfi == 12);
        assert(st.inv_c_without_clean == 0 && st.inv_d_without_clean == 0);
        assert(st.rb_ccu_cntl_without_sync == 0);
        assert(st.a7xx_only_pkts == 0 && st.a7xx_only_regs == 0 && st.protected_bicubic_regs == 0);
        assert(st.ts_event_zero_addr == 0);
        std::printf("  Case F (Multi-pass SYSMEM->GMEM->SYSMEM->GMEM): 2 direct + 2 VSC(12 tiles), "
                    "ccu_writes=%d, 0 sync violations OK\n", st.rb_ccu_cntl_writes);
    }
}

int main() {
    // Match iOS production runtime (TARGET_OS_IOS unconditionally enables prefer_sysmem_1x).
    setenv("NATIVE_METAL_PREFER_SYSMEM_1X", "1", 0);
    nm_pm4_a650_set_seqno_scratch(0x12340000ULL);
    const char *kill = std::getenv("NM_A650_SMART_GMEM");
    if (kill && kill[0] == '0' && kill[1] == '\0') {
        std::printf("[TEST KILL-SWITCH] NM_A650_SMART_GMEM=0...\n");
        auto r = run_a650_render_case(1024, 1024, NM_LOAD_ACTION_CLEAR, NM_STORE_ACTION_STORE,
                                      false, 16, 6, 1, NM_LAYOUT_UBWC_4);
        assert(!r.ran_gmem);
        std::printf("  NM_A650_SMART_GMEM=0 -> SYSMEM fallback OK\n");
        return 0;
    }
    const char *no_vsc = std::getenv("NATIVE_METAL_DISABLE_HW_VSC");
    if (no_vsc && no_vsc[0] == '1' && no_vsc[1] == '\0') {
        std::printf("[TEST KILL-SWITCH] NATIVE_METAL_DISABLE_HW_VSC=1...\n");
        auto r = run_a650_render_case(1024, 1024, NM_LOAD_ACTION_CLEAR, NM_STORE_ACTION_STORE,
                                      false, 16, 6, 1, NM_LAYOUT_UBWC_4);
        assert(r.ran_gmem && !r.ran_hw_vsc);
        assert(r.st.rm6_bin_render == 6 && r.st.vsc_bin_start == 0);
        assert(r.st.pkt4_rb_render_cntl == 0 && r.st.pkt4_gras_lrz_cntl == 0);
        assert(r.st.inv_c_without_clean == 0 && r.st.inv_d_without_clean == 0);
        assert(r.st.rb_ccu_cntl_without_sync == 0);
        assert(r.st.a7xx_only_pkts == 0 && r.st.a7xx_only_regs == 0);
        std::printf("  NATIVE_METAL_DISABLE_HW_VSC=1 -> GMEM 6 tiles without HW-VSC OK\n");
        return 0;
    }
    test_1_gmem_blocks_and_tile_alignment();
    test_2_ccu_clean_before_inv_and_mode_switch();
    test_3_4_5_6_7_end_to_end();
    // [TEST 8] A650 NM_DIRTY_BLIT_CACHE must bypass Fast Path B and emit CCU_RESOLVE_CLEAN.
    {
        std::printf("[TEST 8] A650 NM_DIRTY_BLIT_CACHE bypasses Fast Path B...\n");
        IbLimits lim{};
        lim.chip_id = NM_ADRENO650_CHIP_ID;
        lim.emit_ib1_preamble = false;
        lim.max_dwords_per_ib = 4096;
        IbWriter w(lim);
        assert(w.ensure_budget(256, 0, 0, NM_IB_SEG_CONTAINS_RENDER_PASS) == NM_EMIT_OK);
        w.clear_dirty_domains();
        w.mark_dirty(IbWriter::NM_DIRTY_BLIT_CACHE);
        assert(w.emit_a740_barrier_ex(true, true, true,
                                      NM_STAGE_COLOR_OUTPUT, NM_STAGE_COLOR_OUTPUT, 0u) == NM_EMIT_OK);
        SegmentedBatch out{};
        assert(w.finish(out) == NM_EMIT_OK);
        bool saw_resolve_clean = false;
        for (size_t i = 0; i < out.words.size();) {
            uint32_t h0 = out.words[i], ty = h0 >> 28;
            if (ty == 4u) {
                i += 1u + (h0 & 0x7Fu);
            } else if (ty == 7u) {
                uint32_t op = (h0 >> 16) & 0x7Fu, cnt = h0 & 0x7FFFu;
                if ((op == CP_EVENT_WRITE || op == CP_EVENT_WRITE7) && cnt >= 1u &&
                    (out.words[i + 1] & 0xFFu) == CCU_RESOLVE_CLEAN) {
                    saw_resolve_clean = true;
                }
                i += 1u + cnt;
            } else {
                break;
            }
        }
        assert(saw_resolve_clean && "A650 must emit CCU_RESOLVE_CLEAN when NM_DIRTY_BLIT_CACHE is set");
        assert((w.dirty_domains() & IbWriter::NM_DIRTY_BLIT_CACHE) == 0u);
        std::printf("  NM_DIRTY_BLIT_CACHE COLOR->COLOR emitted CCU_RESOLVE_CLEAN & cleared dirty bit OK\n");
    }
    // [TEST 9] A650 translated CP_EVENT_WRITE7 preserves logical event tracking (r546).
    {
        std::printf("[TEST 9] A650 CP_EVENT_WRITE7 translation preserves event tracking...\n");
        IbLimits lim{};
        lim.chip_id = NM_ADRENO650_CHIP_ID;
        lim.emit_ib1_preamble = false;
        lim.max_dwords_per_ib = 4096;
        IbWriter w(lim);
        assert(w.ensure_budget(256, 0, 0, NM_IB_SEG_CONTAINS_RENDER_PASS) == NM_EMIT_OK);

        // 9a: Non-resolve event (CCU_CLEAN_COLOR) outside barrier must NOT dirty all 4 domains.
        w.clear_dirty_domains();
        const uint32_t ev_clean_color = CCU_CLEAN_COLOR;
        assert(w.emit_pkt7(CP_EVENT_WRITE7, &ev_clean_color, 1u) == NM_EMIT_OK);
        assert(w.dirty_domains() == 0u &&
               "A650 CCU_CLEAN_COLOR must not fall through to default dirty-all tracking");

        // 9b: CCU_RESOLVE outside barrier must dirty NM_DIRTY_BLIT_CACHE and NOT UCHE/IMAGE.
        w.clear_dirty_domains();
        const uint32_t ev_resolve = CCU_RESOLVE;
        assert(w.emit_pkt7(CP_EVENT_WRITE7, &ev_resolve, 1u) == NM_EMIT_OK);
        const uint32_t d_res = w.dirty_domains();
        assert((d_res & IbWriter::NM_DIRTY_BLIT_CACHE) != 0u &&
               "A650 CCU_RESOLVE must set NM_DIRTY_BLIT_CACHE");
        assert((d_res & (IbWriter::NM_DIRTY_UCHE_WRITE | IbWriter::NM_DIRTY_IMAGE_WRITE)) == 0u &&
               "A650 CCU_RESOLVE must not fall through to default UCHE/IMAGE dirty");

        // 9c: LRZ_FLUSH_INVALIDATE must NOT dirty all domains.
        w.clear_dirty_domains();
        const uint32_t ev_lrz = LRZ_FLUSH_INVALIDATE;
        assert(w.emit_pkt7(CP_EVENT_WRITE7, &ev_lrz, 1u) == NM_EMIT_OK);
        assert(w.dirty_domains() == 0u &&
               "A650 LRZ_FLUSH_INVALIDATE must not fall through to default dirty-all tracking");

        // 9d: SUBPASS_FENCE (0x35, !write_en) translates to CP_WAIT_FOR_IDLE and sets last_pkt_was_wfi.
        const uint32_t ev_subpass = 0x35u;
        assert(w.emit_pkt7(CP_EVENT_WRITE7, &ev_subpass, 1u) == NM_EMIT_OK);
        assert(w.last_pkt_was_wfi());

        SegmentedBatch out{};
        assert(w.finish(out) == NM_EMIT_OK);
        static_assert(CP_EVENT_WRITE == CP_EVENT_WRITE7,
                      "A6XX CP_EVENT_WRITE and A7XX CP_EVENT_WRITE7 must share opcode 70 (0x46)");
        uint32_t saw_ev = 0u, saw_wfi = 0u;
        bool saw_flush_color_ts = false;
        for (size_t i = 0; i < out.words.size();) {
            uint32_t h0 = out.words[i], ty = h0 >> 28;
            if (ty == 4u) {
                i += 1u + (h0 & 0x7Fu);
            } else if (ty == 7u) {
                uint32_t op = (h0 >> 16) & 0x7Fu, cnt = h0 & 0x7FFFu;
                if (op == CP_EVENT_WRITE) {
                    if (saw_ev == 0u && cnt == 4u && (out.words[i + 1u] & 0x3Fu) == 0x1Du) {
                        saw_flush_color_ts = true; // CCU_CLEAN_COLOR (0x21) -> PC_CCU_FLUSH_COLOR_TS (0x1D)
                    }
                    ++saw_ev;
                }
                if (op == CP_WAIT_FOR_IDLE) ++saw_wfi;
                i += 1u + cnt;
            } else {
                break;
            }
        }
        assert(saw_ev == 3u && saw_wfi == 1u && saw_flush_color_ts);
        std::printf("  CP_EVENT_WRITE7->CP_EVENT_WRITE tracking (clean/resolve/lrz/wfi) OK\n");
    }
    {
        std::printf("[TEST 10] A650 static init completeness, CP_PROTECT check, and VPC_SO_OVERRIDE...\n");
        IbLimits lim{};
        lim.chip_id = NM_ADRENO650_CHIP_ID;
        lim.emit_ib1_preamble = true;
        lim.max_dwords_per_ib = 4096;
        IbWriter w(lim);
        assert(w.ensure_budget(512, 0, 0, NM_IB_SEG_CONTAINS_RENDER_PASS) == NM_EMIT_OK);
        assert(w.ensure_a740_3d_static_init() == NM_EMIT_OK);
        SegmentedBatch out{};
        assert(w.finish(out) == NM_EMIT_OK);

        // Exact Linux v6.6 a650_protect (39 entries): (start, inclusive_end).
        struct ProtRange { uint32_t start; uint32_t end; };
        static const ProtRange kA650Protect[] = {
            {0x00000u, 0x00000u + 0x04ffu}, {0x00501u, 0x00501u + 0x0005u},
            {0x0050bu, 0x0050bu + 0x02f4u}, {0x0050eu, 0x0050eu + 0x0000u},
            {0x00510u, 0x00510u + 0x0000u}, {0x00534u, 0x00534u + 0x0000u},
            {0x00800u, 0x00800u + 0x0082u}, {0x008a0u, 0x008a0u + 0x0008u},
            {0x008abu, 0x008abu + 0x0024u}, {0x008deu, 0x008deu + 0x00aeu},
            {0x00900u, 0x00900u + 0x004du}, {0x0098du, 0x0098du + 0x0272u},
            {0x00e00u, 0x00e00u + 0x0001u}, {0x00e03u, 0x00e03u + 0x000cu},
            {0x03c00u, 0x03c00u + 0x00c3u}, {0x03cc4u, 0x03cc4u + 0x1fffu},
            {0x08630u, 0x08630u + 0x01cfu}, {0x08e00u, 0x08e00u + 0x0000u},
            {0x08e08u, 0x08e08u + 0x0000u}, {0x08e50u, 0x08e50u + 0x001fu},
            {0x08e80u, 0x08e80u + 0x027fu}, {0x09624u, 0x09624u + 0x01dbu},
            {0x09e60u, 0x09e60u + 0x0011u}, {0x09e78u, 0x09e78u + 0x0187u},
            {0x0a630u, 0x0a630u + 0x01cfu}, {0x0ae02u, 0x0ae02u + 0x0000u},
            {0x0ae50u, 0x0ae50u + 0x032fu}, {0x0b604u, 0x0b604u + 0x0000u},
            {0x0b608u, 0x0b608u + 0x0007u}, {0x0be02u, 0x0be02u + 0x0001u},
            {0x0be20u, 0x0be20u + 0x17dfu}, {0x0f000u, 0x0f000u + 0x0bffu},
            {0x0fc00u, 0x0fc00u + 0x1fffu}, {0x18400u, 0x18400u + 0x1fffu},
            {0x1a800u, 0x1a800u + 0x1fffu}, {0x1f400u, 0x1f400u + 0x0443u},
            {0x1f844u, 0x1f844u + 0x007bu}, {0x1f887u, 0x1f887u + 0x001bu},
            {0x1f8c0u, 0x1f8c0u + 0x0000u},
        };
        struct ExpectReg { uint32_t reg; uint32_t val; bool seen; };
        ExpectReg expect[] = {
            {0xae04u, 0x00u, false}, {0xae0fu, 0x3fu, false},
            {0x881bu, 0x00u, false}, {0x881cu, 0x00u, false},
            {0x881du, 0x00u, false}, {0x881eu, 0x00u, false},
            {0x88f0u, 0x00u, false}, {0x80afu, 0x00u, false},
            {0x9210u, 0x00u, false}, {0x9211u, 0x00u, false},
            {0x9602u, 0x00u, false}, {0x9e72u, 0x00u, false},
            {0xb986u, 0xfcu, false}, {0x9306u, 0x01u, false},
        };
        auto check_reg = [&](uint32_t r, uint32_t v) {
            for (const auto &pr : kA650Protect) {
                if (r >= pr.start && r <= pr.end) {
                    std::fprintf(stderr, "FAIL: static init wrote CP_PROTECT reg 0x%x\n", r);
                    assert(false);
                }
            }
            for (auto &ex : expect) {
                if (ex.reg == r) {
                    assert(v == ex.val);
                    ex.seen = true;
                }
            }
        };
        for (size_t i = 0; i < out.words.size();) {
            uint32_t h0 = out.words[i], ty = h0 >> 28;
            if (ty == 4u) {
                uint32_t cnt = h0 & 0x7Fu;
                uint32_t base = (h0 >> 8) & 0x3FFFFu;
                for (uint32_t k = 0; k < cnt; ++k) check_reg(base + k, out.words[i + 1u + k]);
                i += 1u + cnt;
            } else if (ty == 7u) {
                uint32_t op = (h0 >> 16) & 0x7Fu, cnt = h0 & 0x7FFFu;
                if (op == CP_CONTEXT_REG_BUNCH) {
                    for (uint32_t k = 0; k + 1u < cnt; k += 2u) {
                        check_reg(out.words[i + 1u + k] & 0x3FFFFu, out.words[i + 2u + k]);
                    }
                }
                i += 1u + cnt;
            } else {
                break;
            }
        }
        for (const auto &ex : expect) {
            if (!ex.seen) {
                std::fprintf(stderr, "FAIL: missing static init reg 0x%x\n", ex.reg);
                assert(false);
            }
        }
        std::printf("  All 13 Mesa A6XX static init regs present & CP_PROTECT-clean OK\n");
    }
    std::printf("ALL A650 r500 UNIT TESTS PASSED!\n");
    return 0;
}
