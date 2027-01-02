# NativeMetal

Mainline native **Metal -> Adreno 740/750** GPU driver for UniXNU on macOS 27 and iOS/iPadOS 27, with zero `metal2vulkan`, Vulkan/Turnip, or build-time `libLLVM` dependency (runtime optional `dlopen` of system `libLLVM.dylib` on the GLIR path only).

- **Branch (`a650-ios16`)**: Adds **Adreno 650v2** (`0x06050002`, Gen 6 / `cpp/pm4-a650`) support targeting **iOS 16** (`build-ios16-a650.yml`).
- **Pipeline**: `objc/NativeAdrenoMetalV2` -> `cpp/air-to-nir` (direct AIR 2.9 -> NIR -> IR3 + atomic v3 disk cache) -> `rust/metal-plan` -> `cpp/pm4-a740` (or `cpp/pm4-a650` on A650) -> `rust/backend-xnu-adreno` -> `UniXNU/Adreno740`.
- **Capabilities**: Hybrid 16 KiB/4 KiB CPU + 4 KiB GPU IOVA (2 MiB / 64 KiB aligned), Method 21 `SubmitManifestFlex`, UBWC 4.0 direct/companion DPU scanout, 120 Hz async WindowServer/backboardd pacing, and `tools/rust_arm64e_pac.cpp` for arm64e builds.
- 大部分源码来自于上游unixnu nativemetalv2 以及mesa 27， gmem 部分来自于本人
- 再次感谢上游的贡献者们以及turnip社区的贡献

Build and interface details: [documentation](https://unixnu.com/drivers/native-metal). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).
