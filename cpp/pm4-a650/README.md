# `cpp/pm4-a650`: Adreno 650v2 PM4 Emitter

Adreno 650v2 (`0x06050002`, Gen 6 / `a6xx_gen3`) PM4 emitter tree for the `a650-ios16` branch. Directly `#include`s the pinned upstream Mesa generated headers (`85fda3b36405bcaea8bffc64aa4f2651dc90770d`) stored in `third_party/mesa-registers/` (kept bit-exact with `cpp/pm4-a740/third_party/mesa-registers/` and verified by `tools/verify_mesa_pin.py`).

Key components:
- `src/gmem_a650.cpp` / `include/pm4_a740/gmem_a650.h`: A650 0x3000-block GMEM layout, 96/192 tile alignment, smart GMEM selection, and HW-VSC visibility stream emission.
- `src/ib_writer.cpp`, `src/emitter.cpp`, `src/sysmem_3d.cpp`, `src/gmem_a740.cpp`, `src/ubwc_a740.cpp`, `src/descriptors_a740.cpp`: A650-guarded PM4/CCU/UBWC/descriptor paths consuming immutable `NmCommandBatch` blobs (Contract 2 & Contract 3).
- `tests/pm4_a650_test.cpp`: A650 unit tests covering GMEM block/tile alignment, CCU clean-before-invalidate & mode switching, HW-VSC / `RB_RENDER_CNTL` / `LRZ` / multi-pass rules, and kill-switch fallbacks (compiled with `-Werror` + ASan/UBSan by `tools/run_cpp_tests.py`).
