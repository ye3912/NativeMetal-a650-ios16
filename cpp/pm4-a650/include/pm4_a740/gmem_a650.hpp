/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Dedicated Adreno 650v2 (0x06050002, A6XX Gen3) GMEM Binning, Load/Store, and Resolve Path.
 * Derived directly from pinned Mesa 85fda3b36405:
 *   - freedreno_devices.py (A650: num_ccu=3, tile_align=96x16, tile_max=1024x1024, gmem_ccu=QUARTER)
 *   - freedreno_gpu_event.h (A6XX raw CP_EVENT_WRITE events, seqno rules)
 *   - tu_pass.cc (GMEM block allocation, 1bpp 192px pitch alignment, gmem_align=0x3000)
 *   - tu_cmd_buffer.cc (RB_CCU_CNTL transitions, PKT4 VSC base regs, CP_REG_TEST VSC reg read,
 *                       SP/RB/TPL1 window offsets, RM6_BIN_* markers, A6XX FB-fetch barrier)
 *   - tu_clear_blit.cc (BLIT_EVENT_{CLEAR,LOAD,STORE}, store_cp_blit with gmem_base=0x0)
 *   - fd6_gmem.cc (A6XX tile loop, conditional load/store, resolve serialization)
 */
#ifndef NATIVE_METAL_GMEM_A650_HPP
#define NATIVE_METAL_GMEM_A650_HPP

#include <stdint.h>

#include "pm4_a740/gmem_a740.h"
#include "pm4_a740/ib_writer.hpp"

#ifdef __cplusplus
extern "C" {
#endif

/* On Adreno 650 (ADRENO_6XX_GEN3 / SM8250), UCHE_GMEM_RANGE_MIN_LO is left at hardware default 0
 * (KGSL_PROP_UCHE_GMEM_VADDR / MSM_PARAM_GMEM_BASE == 0). Unlike A740 (0x01000000), all TILE6_2
 * TPL1/A2D GMEM addresses are plain GMEM offsets starting at VA 0x0. */
#define NM_A650_GMEM_BASE_VA            UINT64_C(0x0000000000000000)

/* Returns 1 if 1x color attachment store uses A2D store_cp_blit on A650 (exact-rect unpadded
 * linear or edge-spill store with gmem_base=0x0), 0 if BLIT_EVENT_STORE fast path is safe. */
int nm_a650_gmem_color_store_uses_cp_blit(const NmRenderPassAttachmentDesc *att,
                                          uint32_t sample_count,
                                          uint32_t render_w,
                                          uint32_t render_h);

/* Returns 1 if A650 BLIT_EVENT_STORE hardware averages MSAA samples directly for pixel_format. */
int nm_a650_gmem_blit_can_resolve(uint16_t pixel_format);

/* Mesa tu_pass.cc:738-846 A650 GMEM tile planner (0x120000 total, 0x114000 usable with QUARTER
 * color CCU carveout, tile_align_w=96 or 192 for 1bpp, tile_align_h=16, tile_max=1024x1024). */
NmEmitStatus nm_a650_plan_gmem_tiles(const NmRenderPassBeginPayload *rp,
                                     const NmRenderPassAttachmentDesc *resolve_colors,
                                     uint32_t resolve_mask,
                                     const NmRenderPassAttachmentDesc *sep_stencil,
                                     NmA740GmemTilePlan *out_plan);

#ifdef __cplusplus
} // extern "C"

namespace nm::pm4 {

/* Exact Mesa A6XX CCU transition flush+invalidate+WFI before reprogramming RB_CCU_CNTL (0x8e07). */
NmEmitStatus emit_a650_ccu_transition(IbWriter &writer, bool to_gmem, bool force_clean_and_inv,
                                      bool already_idle = false);

/* Native A6XX GMEM render pass preamble (tu_cmd_buffer.cc:676-737, 3506-3528). */
NmEmitStatus emit_gmem_a650_pass_preamble(
    IbWriter &writer,
    const NmRenderPassBeginPayload &rp,
    const NmA740GmemTilePlan &plan,
    bool raster_order_feedback = false,
    bool skip_ccu_setup = false,
    const NmRenderPassAttachmentDesc *sep_stencil = nullptr,
    bool skip_clean_and_inv = false);

/* Native A6XX VSC pipe planner (32 pipes max, tile_count grids). */
bool plan_gmem_a650_vsc_pipes(const NmA740GmemTilePlan &plan,
                              NmA740VscPlan &out_vsc,
                              uint32_t vsc_bo_bytes);

/* Native A6XX VSC binning pass using direct PKT4 VSC_*_BASE writes (NO CP_SET_PSEUDO_REG). */
NmEmitStatus emit_gmem_a650_binning_begin(IbWriter &writer,
                                          const NmRenderPassBeginPayload &rp,
                                          const NmA740GmemTilePlan &plan,
                                          const NmA740VscPlan &vsc,
                                          uint64_t vsc_bo_va);

NmEmitStatus emit_gmem_a650_binning_end(IbWriter &writer,
                                        uint64_t vsc_bo_va,
                                        bool flush_lrz,
                                        const NmA740VscPlan *vsc);

/* Native A6XX CP_REG_TEST reading REG_A6XX_VSC_CHANNEL_VISIBILITY(pipe) directly (NO scratch). */
NmEmitStatus emit_gmem_a650_vsc_reg_test(IbWriter &writer, uint32_t pipe, uint32_t slot, bool skip_wfm);

/* Native A6XX tile begin (RM6_BIN_RENDER_START, PKT4 SP_WINDOW_OFFSET, A6XX BLIT_EVENT_LOAD/CLEAR,
 * explicit PC_CCU_RESOLVE_TS serialization between preload+clear and before FB-fetch TPL1 reads). */
NmEmitStatus emit_gmem_a650_tile_begin(
    IbWriter &writer,
    const NmRenderPassBeginPayload &rp,
    const NmA740GmemTilePlan &plan,
    uint32_t tx,
    uint32_t ty,
    uint32_t dynamic_reset_mask,
    uint32_t fb_fetch_desc_off,
    uint32_t fb_fetch_tex_count,
    bool emit_fb_fetch_load = true,
    const NmA740GmemClipRect *clip = nullptr,
    const NmA740VscPlan *vsc = nullptr,
    bool disable_sample_counter = false,
    const NmRenderPassAttachmentDesc *sep_stencil = nullptr,
    bool skip_fb_tile_begin_sync = false,
    bool emit_a2d_scissor = true,
    NmGmemTileCondSkip *partial_cond_skip = nullptr);

/* Native A6XX tile end + resolve/store (BLIT_EVENT_STORE or store_cp_blit with gmem_base=0x0). */
NmEmitStatus emit_gmem_a650_tile_end_mrt(
    IbWriter &writer,
    const NmRenderPassBeginPayload &rp,
    const NmA740GmemTilePlan &plan,
    const NmRenderPassAttachmentDesc *resolve_colors,
    uint32_t resolve_mask,
    const NmA740GmemClipRect *clip = nullptr,
    bool hw_vsc_active = false,
    bool disable_sample_counter = false,
    const NmRenderPassAttachmentDesc *sep_stencil = nullptr,
    NmGmemTileCondSkip *partial_cond_skip = nullptr);

/* Native A6XX GMEM pass epilogue: clean+inv CCU & UCHE, restore RB_CCU_CNTL to SYSMEM (0x30000),
 * reset bin/window regs, restore VISIBILITY_OVERRIDE=1 and RM6_DIRECT_RENDER. */
NmEmitStatus emit_gmem_a650_pass_epilogue(IbWriter &writer);

} // namespace nm::pm4
#endif /* __cplusplus */

#endif /* NATIVE_METAL_GMEM_A650_HPP */
