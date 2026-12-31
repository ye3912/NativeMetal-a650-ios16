#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build NativeAdrenoMetal.bundle (arm64-apple-ios16.0, non-PAC) for Adreno 650v2 (0x06050002).

Links:
  - Rust `native-metal-v2-ffi` release staticlib (`aarch64-apple-ios`, no host-mock)
  - C++ `cpp/pm4-a650` (6 sources, A650v2 0x06050002 / Gen 6)
  - C++ `cpp/air-to-nir` (7 sources, -a650r1 cache revision isolation)
  - Static Mesa 85fda3b36405 compiler objects (NIR + IR3 + ir3encode + common + util + isaspec + blake3)
  - C `objc/NativeAdrenoMetalV2/RustPacBoundary.c` (non-PAC pass-through)
  - ObjC++ `objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm` (`arm64-apple-ios16.0`)
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

MESA_PIN_COMMIT = "85fda3b36405bcaea8bffc64aa4f2651dc90770d"

PM4_SOURCES = (
    "src/ib_writer.cpp",
    "src/emitter.cpp",
    "src/sysmem_3d.cpp",
    "src/gmem_a740.cpp",
    "src/gmem_a650.cpp",
    "src/ubwc_a740.cpp",
    "src/descriptors_a740.cpp",
)

AIR_SOURCES = (
    "mtlb_parser.cpp",
    "bitcode_reader.cpp",
    "air_metadata.cpp",
    "air_to_nir.cpp",
    "ir3_pipeline.cpp",
    "air_to_nir_cabi.cpp",
    "air_cache.cpp",
)

MESA_TARGETS = (
    "src/freedreno/ir3/libfreedreno_ir3.a",
    "src/freedreno/isa/libir3encode.a",
    "src/freedreno/common/libfreedreno_common.a",
    "src/compiler/nir/libnir.a",
    "src/compiler/isaspec/libisaspec.a",
    "src/compiler/libcompiler.a",
    "src/util/libmesa_util.a",
    "src/c11/impl/libmesa_util_c11.a",
    "src/util/libmesa_util_simd.a",
    "src/util/blake3/libblake3.a",
)


def run(cmd: list[str], **kwargs) -> None:
    print("+", " ".join(str(x) for x in cmd), flush=True)
    subprocess.run([str(x) for x in cmd], check=True, **kwargs)


def out_str(cmd: list[str]) -> str:
    return subprocess.check_output([str(x) for x in cmd], text=True).strip()


def build_mesa_ios16(mesa_src: Path, mesa_build: Path, sdk: str) -> None:
    head = out_str(["git", "-C", str(mesa_src), "rev-parse", "HEAD"])
    if head != MESA_PIN_COMMIT:
        raise SystemExit(f"Mesa HEAD mismatch: {head} != {MESA_PIN_COMMIT}")

    if all((mesa_build / t).is_file() for t in MESA_TARGETS):
        print("Reusing existing Mesa iOS 16 build:", mesa_build, flush=True)
        return

    ir3_patch = Path(__file__).resolve().parent.parent / "patches" / "mesa-85fda-ir3-a650.patch"
    if ir3_patch.is_file():
        rev = subprocess.run(["git", "-C", str(mesa_src), "apply", "--reverse", "--check", str(ir3_patch)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if rev.returncode != 0:
            run(["git", "-C", str(mesa_src), "apply", "--check", str(ir3_patch)])
            run(["git", "-C", str(mesa_src), "apply", str(ir3_patch)])
            print("Applied Mesa ir3 A650 patch:", ir3_patch.name, flush=True)
        else:
            print("Mesa ir3 A650 patch already applied:", ir3_patch.name, flush=True)

    # Force full libnir.a even when no gallium/vulkan driver is enabled on Darwin
    # (otherwise meson sets with_gfx_compute=false and compiles only nir_stub.c).
    nir_meson = mesa_src / "src/compiler/nir/meson.build"
    nir_txt = nir_meson.read_text(encoding="utf-8")
    if "with_nir_headers_only = false # ios16-a650" not in nir_txt:
        assert "files_libnir = []" in nir_txt, "files_libnir = [] anchor missing"
        nir_meson.write_text(
            nir_txt.replace(
                "files_libnir = []",
                "with_nir_headers_only = false # ios16-a650\nfiles_libnir = []",
                1,
            ),
            encoding="utf-8",
        )
        print("Patched Mesa src/compiler/nir/meson.build: with_nir_headers_only = false", flush=True)

    find_tool = lambda t: out_str(["xcrun", "--sdk", "iphoneos", "--find", t])
    flags = [
        "-target", "arm64-apple-ios16.0",
        "-miphoneos-version-min=16.0",
        "-march=armv8.2-a+crc+crypto+fp16",
        "-isysroot", sdk,
        "-fstack-protector-strong",
    ]
    mesa_build.mkdir(parents=True, exist_ok=True)
    cross = mesa_build / "ios16-arm64.cross"
    cross.write_text(
        "[binaries]\n"
        f"c = {find_tool('clang')!r}\n"
        f"cpp = {find_tool('clang++')!r}\n"
        f"objc = {find_tool('clang')!r}\n"
        f"ar = {find_tool('ar')!r}\n"
        f"strip = {find_tool('strip')!r}\n"
        "pkg-config = '/usr/bin/false'\n"
        "[host_machine]\n"
        "system = 'darwin'\n"
        "cpu_family = 'aarch64'\n"
        "cpu = 'arm64'\n"
        "endian = 'little'\n"
        "[properties]\n"
        "needs_exe_wrapper = true\n"
        "[built-in options]\n"
        + "".join(
            f"{k} = {flags!r}\n"
            for k in ("c_args", "cpp_args", "objc_args", "c_link_args", "cpp_link_args", "objc_link_args")
        ),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env.update(
        CC=find_tool("clang"),
        CXX=find_tool("clang++"),
        CFLAGS="",
        CXXFLAGS="",
        CPPFLAGS="",
        LDFLAGS="",
        IPHONEOS_DEPLOYMENT_TARGET="16.0",
    )

    if not (mesa_build / "build.ninja").is_file():
        run(
            [
                "meson", "setup", str(mesa_build), str(mesa_src),
                "--wrap-mode=nodownload",
                "--cross-file", str(cross),
                "-Ddefault_library=static",
                "-Dgallium-drivers=",
                "-Dvulkan-drivers=",
                "-Dplatforms=",
                "-Dglx=disabled",
                "-Degl=disabled",
                "-Dgbm=disabled",
                "-Dopengl=true",
                "-Dgles1=disabled",
                "-Dgles2=enabled",
                "-Dllvm=disabled",
                "-Dshared-glapi=disabled",
                "-Dxmlconfig=disabled",
                "-Dshader-cache=disabled",
                "-Dtools=freedreno",
                "-Dbuild-tests=false",
                "-Dvideo-codecs=",
                "-Dvulkan-layers=",
                "-Dlibunwind=disabled",
                "-Dlmsensors=disabled",
                "-Dvalgrind=disabled",
                "-Dexpat=disabled",
                "-Dzstd=disabled",
                "-Dbuildtype=release",
                "-Db_ndebug=true",
            ],
            env=env,
        )

    run(["ninja", "-C", str(mesa_build), *MESA_TARGETS], env=env)
    for t in MESA_TARGETS:
        if not (mesa_build / t).is_file():
            raise SystemExit(f"Missing built Mesa target: {mesa_build / t}")


def collect_mesa_objects(mesa_build: Path) -> list[Path]:
    """Collect real .o files from Meson *.a.p directories (avoids thin-archive & dup ir3-isa.c.o)."""
    objs: list[Path] = []
    seen: set[Path] = set()
    for target in MESA_TARGETS:
        pdir = mesa_build / (target + ".p")
        if pdir.is_dir():
            for o in sorted(pdir.rglob("*.o")):
                if o not in seen:
                    seen.add(o)
                    objs.append(o)
        else:
            # Fallback if Meson emitted a plain static archive instead of .a.p
            objs.append(mesa_build / target)
    if not objs:
        raise SystemExit("No Mesa objects collected!")
    print(f"Collected {len(objs)} Mesa objects/archives", flush=True)
    return objs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mesa-src", type=Path, required=True)
    ap.add_argument("--mesa-build", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cargo-target-dir", type=Path, default=None)
    args = ap.parse_args()

    if sys.platform != "darwin":
        raise SystemExit("build_ios16_a650_bundle.py must run on macOS with Xcode iPhoneOS SDK")

    repo_root = Path(__file__).resolve().parents[1]
    out_dir = args.out.resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    obj_dir = out_dir / "obj"
    bundle = out_dir / "NativeAdrenoMetal.bundle"
    obj_dir.mkdir(parents=True, exist_ok=True)
    bundle.mkdir(parents=True, exist_ok=True)

    sdk = out_str(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"])
    clang = out_str(["xcrun", "--sdk", "iphoneos", "--find", "clang"])
    clangxx = out_str(["xcrun", "--sdk", "iphoneos", "--find", "clang++"])
    print(f"Using iPhoneOS SDK: {sdk}", flush=True)
    print(f"clang: {clang}", flush=True)

    # Check IOKit.framework path (public vs private in Xcode iPhoneOS SDK)
    iokit_extra: list[str] = []
    if (Path(sdk) / "System/Library/Frameworks/IOKit.framework").exists():
        print("IOKit.framework found in public SDK Frameworks", flush=True)
    elif (Path(sdk) / "System/Library/PrivateFrameworks/IOKit.framework").exists():
        print("IOKit.framework found in PrivateFrameworks", flush=True)
        iokit_extra = ["-F", f"{sdk}/System/Library/PrivateFrameworks"]
    else:
        raise SystemExit(f"IOKit.framework not found in {sdk}")

    # 1. Cross-build pinned Mesa 85fda static compiler libs
    mesa_src = args.mesa_src.resolve()
    mesa_build = args.mesa_build.resolve()
    build_mesa_ios16(mesa_src, mesa_build, sdk)
    mesa_objs = collect_mesa_objects(mesa_build)

    # 2. Build Rust native-metal-v2-ffi release staticlib for aarch64-apple-ios (no host-mock, no PAC)
    cargo_env = os.environ.copy()
    cargo_target = (args.cargo_target_dir or (out_dir / "cargo-target")).resolve()
    cargo_env["CARGO_TARGET_DIR"] = str(cargo_target)
    cargo_env["IPHONEOS_DEPLOYMENT_TARGET"] = "16.0"
    cargo_env["CC_aarch64_apple_ios"] = clang
    cargo_env["CXX_aarch64_apple_ios"] = clangxx
    existing_rf = cargo_env.get("RUSTFLAGS", "")
    cargo_env["RUSTFLAGS"] = (existing_rf + " -C target-feature=+v8.2a,+lse,+crc").strip()
    run(
        [
            cargo_env.get("CARGO", "cargo"),
            "build",
            "--release",
            "--target", "aarch64-apple-ios",
            "--manifest-path", str(repo_root / "Cargo.toml"),
            "-p", "native-metal-v2-ffi",
        ],
        env=cargo_env,
    )
    ffi_lib = cargo_target / "aarch64-apple-ios/release/libnative_metal_v2_ffi.a"
    if not ffi_lib.is_file():
        raise SystemExit(f"Missing Rust staticlib: {ffi_lib}")
    print(f"Rust staticlib: {ffi_lib} ({ffi_lib.stat().st_size} bytes)", flush=True)

    # 3. Compile pm4-a650, air-to-nir, RustPacBoundary.c, and NativeAdrenoMetalV2.mm
    pm4_dir = repo_root / "cpp/pm4-a650"
    air_dir = repo_root / "cpp/air-to-nir"
    objc_dir = repo_root / "objc/NativeAdrenoMetalV2"
    schema_inc = repo_root / "schema/include"

    common_flags = [
        "-target", "arm64-apple-ios16.0",
        "-miphoneos-version-min=16.0",
        "-march=armv8.2-a+crc+crypto+fp16",
        "-isysroot", sdk,
        "-O3", "-g",
        "-fstack-protector-strong",
        "-DNDEBUG",
    ]
    lto_flags = ["-flto=thin"]
    pm4_cxx = [
        clangxx, *common_flags, *lto_flags, "-std=c++20",
        "-Wall", "-Wextra",
        "-Wno-missing-field-initializers", "-Wno-unused-variable",
        "-Wno-unused-but-set-variable", "-Wno-unused-parameter",
        f"-I{schema_inc}",
        f"-I{pm4_dir / 'include'}",
        f"-I{pm4_dir / 'third_party/mesa-registers/generated'}",
    ]
    air_cxx = [
        clangxx, *common_flags, *lto_flags, "-std=c++20",
        "-Wall", "-Wextra", "-Wno-unused-parameter",
        "-DNM_AIR_HAS_MESA=1",
        "-DUTIL_ARCH_LITTLE_ENDIAN=1", "-DUTIL_ARCH_BIG_ENDIAN=0",
        "-DHAVE_PTHREAD=1", "-DHAVE_TIMESPEC_GET=1", "-DHAVE_STRUCT_TIMESPEC=1",
        "-DHAVE_FUNC_ATTRIBUTE_PACKED=1",
        f"-I{air_dir / 'include'}",
        f"-I{air_dir / 'src'}",
        f"-isystem{mesa_src / 'include'}",
        f"-isystem{mesa_src / 'src'}",
        f"-isystem{mesa_src / 'src/compiler'}",
        f"-isystem{mesa_src / 'src/compiler/nir'}",
        f"-isystem{mesa_src / 'src/freedreno'}",
        f"-isystem{mesa_src / 'src/freedreno/common'}",
        f"-isystem{mesa_src / 'src/freedreno/ir3'}",
        f"-isystem{mesa_build / 'src'}",
        f"-isystem{mesa_build / 'src/compiler'}",
        f"-isystem{mesa_build / 'src/compiler/nir'}",
        f"-isystem{mesa_build / 'src/freedreno/ir3'}",
        f"-isystem{mesa_build / 'src/freedreno/isa'}",
    ]

    jobs: list[tuple[list[str], Path]] = []
    for rel in PM4_SOURCES:
        obj = obj_dir / f"pm4_{Path(rel).stem}.o"
        jobs.append(([*pm4_cxx, "-c", str(pm4_dir / rel), "-o", str(obj)], obj))
    for rel in AIR_SOURCES:
        obj = obj_dir / f"air_{Path(rel).stem}.o"
        jobs.append(([*air_cxx, "-c", str(air_dir / "src" / rel), "-o", str(obj)], obj))

    pac_obj = obj_dir / "RustPacBoundary.o"
    jobs.append((
        [clang, *common_flags, "-std=c11", "-c", str(objc_dir / "RustPacBoundary.c"), "-o", str(pac_obj)],
        pac_obj,
    ))

    # Build source hash for diagnostics
    h = hashlib.sha256()
    for p in sorted(objc_dir.rglob("*")):
        if p.is_file() and p.suffix in (".h", ".hpp", ".c", ".mm"):
            h.update(str(p.relative_to(objc_dir)).encode())
            h.update(p.read_bytes())
    build_id = h.hexdigest()

    mm_obj = obj_dir / "NativeAdrenoMetalV2.o"
    jobs.append((
        [
            clangxx, *common_flags, *lto_flags, "-std=c++20", "-fobjc-arc",
            "-Wno-deprecated-declarations",
            "-Wno-missing-field-initializers",
            f'-DNATIVE_METAL_BUILD_ID="{build_id}"',
            f"-I{schema_inc}",
            f"-I{pm4_dir / 'include'}",
            f"-I{pm4_dir / 'third_party/mesa-registers/generated'}",
            f"-I{air_dir / 'include'}",
            f"-I{objc_dir}",
            "-x", "objective-c++",
            "-c", str(objc_dir / "NativeAdrenoMetalV2.mm"),
            "-o", str(mm_obj),
        ],
        mm_obj,
    ))

    max_workers = max(2, os.cpu_count() or 4)
    print(f"Compiling {len(jobs)} C/C++/ObjC++ translation units with {max_workers} workers...", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(run, cmd) for cmd, _ in jobs]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()

    # Merge Mesa objects via libtool -static to keep linker command line short and deterministic
    mesa_merged = obj_dir / "libmesa_a650_merged.a"
    mesa_filelist = obj_dir / "mesa_objs.txt"
    mesa_filelist.write_text("\n".join(str(p) for p in mesa_objs) + "\n", encoding="utf-8")
    run(["libtool", "-static", "-filelist", str(mesa_filelist), "-o", str(mesa_merged)])

    # 4. Link NativeAdrenoMetal.bundle/NativeAdrenoMetal
    exe = bundle / "NativeAdrenoMetal"
    all_objs = [str(obj) for _, obj in jobs]
    run(
        [
            clangxx, *common_flags, *lto_flags, "-bundle",
            *all_objs,
            str(mesa_merged),
            str(ffi_lib),
            "-Wl,-dead_strip",
            "-Wl,-undefined,error",
            "-lobjc", "-lz", "-lpthread", "-lm",
            "-framework", "Foundation",
            "-framework", "Metal",
            "-framework", "IOSurface",
            "-framework", "QuartzCore",
            *iokit_extra,
            "-framework", "IOKit",
            "-o", str(exe),
        ]
    )

    # 5. Strip local symbols, keep dSYM outside bundle
    run(["strip", "-x", str(exe)])
    dsym = out_dir / "NativeAdrenoMetal.dSYM"
    if (bundle / "NativeAdrenoMetal.dSYM").exists():
        shutil.move(str(bundle / "NativeAdrenoMetal.dSYM"), str(dsym))

    # 6. Write Info.plist & metadata
    (bundle / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "org.blu-sharky.NativeAdrenoMetal",
                "CFBundleExecutable": "NativeAdrenoMetal",
                "CFBundleName": "NativeAdrenoMetal",
                "CFBundlePackageType": "BNDL",
                "CFBundleVersion": "1",
                "CFBundleShortVersionString": "1",
                "NSPrincipalClass": "NativeAdrenoMetalDevice",
                "MinimumOSVersion": "16.0",
            },
            fmt=plistlib.FMT_XML,
        )
    )
    (bundle / "gpu-build.json").write_text(
        json.dumps(
            {
                "target": "ios16-arm64",
                "chip_id": "0x06050002",
                "mesa_commit": MESA_PIN_COMMIT,
                "native_metal_head": out_str(["git", "-C", str(repo_root), "rev-parse", "HEAD"]),
                "objc_source_sha256": build_id,
                "pac": False,
                "bundle_name": "NativeAdrenoMetal.bundle",
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )

    # 7. Sign with 4 KiB pages (iOS 16 4K page kernel contract) and verify strictly
    run(
        [
            "codesign", "--force", "--sign", "-",
            "--pagesize", "4096",
            "--identifier", "org.blu-sharky.NativeAdrenoMetal",
            str(bundle),
        ]
    )
    run(["codesign", "--verify", "--strict", str(bundle)])
    detail = subprocess.run(
        ["codesign", "--display", "--verbose=4", str(bundle)],
        capture_output=True, text=True, check=True,
    ).stderr
    (out_dir / "codesign.txt").write_text(detail, encoding="utf-8")
    cdhash_m = re.search(r"^CDHash=([a-f0-9]{40})$", detail, re.M)
    if not cdhash_m:
        raise SystemExit(f"CDHash missing from codesign output:\n{detail}")
    if not re.search(r"^Page size=4096$", detail, re.M):
        raise SystemExit(f"Signature page size must be 4096:\n{detail}")
    cdhash = cdhash_m.group(1)

    header = exe.read_bytes()[:16]
    magic = int.from_bytes(header[0:4], "little")
    cputype = int.from_bytes(header[4:8], "little")
    subtype = int.from_bytes(header[8:12], "little") & 0xFFFFFF
    if (magic, cputype, subtype) != (0xFEEDFACF, 0x100000C, 0):
        raise SystemExit(f"Expected plain ARM64 Mach-O, got magic={magic:#x} cputype={cputype:#x} subtype={subtype}")

    otool_txt = out_str(["otool", "-L", str(exe)])
    (out_dir / "otool.txt").write_text(otool_txt + "\n", encoding="utf-8")
    print("=== otool -L ===\n" + otool_txt, flush=True)

    uuid_txt = out_str(["xcrun", "dwarfdump", "--uuid", str(exe)])
    (out_dir / "trust.json").write_text(
        json.dumps(
            {
                "bundle": "NativeAdrenoMetal.bundle",
                "executable": "NativeAdrenoMetal",
                "cdhash": cdhash,
                "executable_bytes": exe.stat().st_size,
                "executable_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
                "uuid": uuid_txt,
                "page_size": 4096,
                "macho": "arm64 (non-PAC)",
                "chip_id": "0x06050002",
                "minimum_os": "16.0",
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    print(f"PASS: Built NativeAdrenoMetal.bundle (arm64-apple-ios16.0, A650v2) CDHash={cdhash} size={exe.stat().st_size}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
