#!/usr/bin/env python3
"""Cross-compile pure-arm64 unixnu-nacd (zero-VM NAC + APNs daemon) for iOS 27.

Builds/reuses:
  - Unicorn Engine v2.1.1 iOS strict-W^X static archive (shared with build-sapd.py)
  - WindySha/iOSStore pinned NAC/AEA/APFS/dyld-cache static subset (MIT)
and links nacd/redwood_nacd.mm (GPL-3.0-or-later, GIT-LINCC/nx789j-hakios-ios26 port).
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NACD_DIR = Path(__file__).resolve().parents[1]

IOSSTORE_REPO = 'https://github.com/WindySha/iOSStore.git'
IOSSTORE_SHA = '9883225cbacb7af257477d009eaa2ef1dda2abba'

IOSSTORE_SOURCES = [
    'assets/apfs.cpp', 'assets/decmpfs.cpp', 'assets/dyld_cache.cpp', 'assets/dyld_export.cpp',
    'assets/lzbitmap.cpp', 'assets/lzfse.cpp', 'assets/sap_aea.cpp', 'assets/sap_archive.cpp',
    'assets/sap_remote.cpp', 'assets/sap_system_os.cpp',
    'core/bytes.cpp', 'core/compress.cpp', 'core/crypto.cpp', 'core/crypto_aes.cpp',
    'core/crypto_p256.cpp', 'core/crypto_rsa.cpp', 'core/der.cpp', 'core/error.cpp', 'core/fmt.cpp',
    'core/fs.cpp', 'core/http.cpp', 'core/io.cpp', 'core/json.cpp', 'core/log.cpp',
    'core/operation.cpp', 'core/strings.cpp', 'core/timeutil.cpp', 'core/url.cpp', 'core/zip.cpp',
    'emu/unicorn_engine.cpp',
    'sap/arm64_compat.cpp', 'sap/machfixups.cpp', 'sap/machimage.cpp', 'sap/sap_images.cpp',
    'sap/sap_machine.cpp', 'sap/sap_prelinked.cpp', 'sap/sap_shims.cpp', 'sap/sap_util.cpp',
]

TARGET = 'arm64-apple-ios16.3'


def load_build_sapd_module():
    path = ROOT / 'sapd' / 'scripts' / 'build-sapd.py'
    spec = importlib.util.spec_from_file_location('unixnu_build_sapd', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cdhash_of(binary: Path) -> str:
    detail = subprocess.run(
        ['codesign', '--display', '--verbose=4', str(binary)],
        check=True, capture_output=True, text=True,
    ).stderr
    match = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not match:
        raise SystemExit(f'signed binary has no CDHash: {binary}')
    return match.group(1)


def ensure_iosstore(cache_dir: Path) -> Path:
    repo = cache_dir / 'iOSStore-src'
    stamp = cache_dir / 'iOSStore.sha'
    cpp = repo / 'app/src/main/cpp'
    if repo.is_dir() and cpp.is_dir() and stamp.is_file() and stamp.read_text().strip() == IOSSTORE_SHA:
        return cpp
    if repo.exists():
        shutil.rmtree(repo)
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(['git', 'init', '-q', str(repo)], check=True)
        subprocess.run(['git', '-C', str(repo), 'remote', 'add', 'origin', IOSSTORE_REPO], check=True)
        subprocess.run(['git', '-C', str(repo), 'fetch', '--depth', '1', 'origin', IOSSTORE_SHA],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['git', '-C', str(repo), 'checkout', '--force', 'FETCH_HEAD'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        shutil.rmtree(repo, ignore_errors=True)
        subprocess.run(['git', 'clone', IOSSTORE_REPO, str(repo)], check=True)
        subprocess.run(['git', '-C', str(repo), 'checkout', '--force', IOSSTORE_SHA], check=True)
    head = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
    if head != IOSSTORE_SHA:
        raise SystemExit(f'iOSStore commit mismatch: got {head}, expected {IOSSTORE_SHA}')
    stamp.write_text(IOSSTORE_SHA + '\n', encoding='utf-8')
    return cpp


def ensure_ipa_nac_lib(cache_dir: Path, sdk: str, unicorn_inc: Path) -> Path:
    lib_path = cache_dir / 'libipa_nac_ios.a'
    stamp = cache_dir / 'libipa_nac_ios.stamp'
    want = hashlib.sha256(
        (IOSSTORE_SHA + '\n' + TARGET + '\n' + '\n'.join(IOSSTORE_SOURCES)).encode('utf-8')
    ).hexdigest() + '\n'
    if lib_path.is_file() and stamp.is_file() and stamp.read_text(encoding='utf-8') == want:
        return lib_path
    cpp = ensure_iosstore(cache_dir)
    with tempfile.TemporaryDirectory(prefix='unixnu-nacd-iosstore-', dir=cache_dir) as td:
        obj_dir = Path(td)
        objs = []
        for rel in IOSSTORE_SOURCES:
            src = cpp / rel
            if not src.is_file():
                raise SystemExit(f'Missing iOSStore source: {src}')
            objs.append((src, obj_dir / (rel.replace('/', '_') + '.o')))

        def compile_one(pair):
            src, obj = pair
            subprocess.run([
                'xcrun', 'clang++',
                '-target', TARGET,
                '-isysroot', sdk,
                '-std=c++20', '-O2', '-g0',
                f'-I{cpp}',
                '-isystem', str(unicorn_inc),
                '-c', str(src),
                '-o', str(obj),
            ], check=True)

        workers = min(len(objs), os.cpu_count() or 4)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(compile_one, objs))

        tmp_lib = Path(td) / 'libipa_nac_ios.a'
        subprocess.run(['xcrun', 'libtool', '-static', '-o', str(tmp_lib), *[str(o) for _, o in objs]], check=True)
        lipo = subprocess.check_output(['xcrun', 'lipo', '-info', str(tmp_lib)], text=True).strip()
        if 'arm64e' in lipo or 'arm64' not in lipo:
            raise SystemExit(f'Expected pure arm64 iOSStore archive, got: {lipo}')
        shutil.move(str(tmp_lib), str(lib_path))
        stamp.write_text(want, encoding='utf-8')
    return lib_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache-dir', type=Path, default=ROOT / '.cache/nacd',
                        help='Cache directory for iOSStore source/library')
    parser.add_argument('--unicorn-cache-dir', type=Path, default=ROOT / '.cache/unicorn-ios',
                        help='Cache directory for Unicorn v2.1.1 static archive/headers')
    parser.add_argument('--output', type=Path, required=True,
                        help='Output path for arm64 unixnu-nacd executable')
    parser.add_argument('--pagesize', type=int, default=16384, choices=(4096, 16384),
                        help='Code-signature page size in bytes (default: 16384)')
    parser.add_argument('--sign', action='store_true',
                        help='Ad-hoc codesign output with nacd/entitlements.plist')
    args = parser.parse_args()

    src = NACD_DIR / 'redwood_nacd.mm'
    for p in (src, NACD_DIR / 'rw_apns_crypto.h'):
        if not p.is_file():
            raise SystemExit(f'Missing {p}')

    cache_dir = args.cache_dir.expanduser().resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()

    build_sapd = load_build_sapd_module()
    unicorn_lib, unicorn_inc = build_sapd.ensure_unicorn_archive(
        args.unicorn_cache_dir.expanduser().resolve(), sdk)
    ipa_lib = ensure_ipa_nac_lib(cache_dir, sdk, unicorn_inc)

    out = args.output.expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    # Must be standard arm64 (non-PAC) so Unicorn JIT calls do not emit PAC BLRAAZ.
    subprocess.run([
        'xcrun', 'clang++',
        '-target', TARGET,
        '-isysroot', sdk,
        '-std=c++20', '-O2', '-g0', '-fobjc-arc',
        '-Wall', '-Wextra', '-Werror', '-Wno-deprecated-declarations',
        f'-I{NACD_DIR}',
        '-I', str(ensure_iosstore(cache_dir)),
        '-isystem', str(unicorn_inc),
        str(src),
        str(ipa_lib),
        str(unicorn_lib),
        '-framework', 'Foundation',
        '-framework', 'IOKit',
        '-framework', 'Security',
        '-lz', '-lpthread',
        '-o', str(out),
    ], check=True)
    out.chmod(0o755)

    lipo = subprocess.check_output(['xcrun', 'lipo', '-info', str(out)], text=True).strip()
    if 'arm64e' in lipo or 'arm64' not in lipo:
        raise SystemExit(f'Expected pure arm64 unixnu-nacd executable, got: {lipo}')
    linked = subprocess.check_output(['xcrun', 'otool', '-L', str(out)], text=True)
    if 'PrivateFrameworks' in linked:
        raise SystemExit(f'unixnu-nacd unexpectedly links PrivateFrameworks:\n{linked}')
    data = out.read_bytes()
    for needle in (b'nac-sign', b'apns_identity.p12', b'deviceActivation?device=MacOS',
                   b'--mint-apns', b'--apns-status', b'qualify/session'):
        if needle not in data:
            raise SystemExit(f'unixnu-nacd missing expected marker: {needle!r}')

    if args.sign:
        subprocess.run([
            'codesign', '--force', '--sign', '-', '--pagesize', str(args.pagesize),
            '--identifier', 'org.unixnu.nacd',
            '--entitlements', str(NACD_DIR / 'entitlements.plist'),
            str(out),
        ], check=True)
        subprocess.run(['codesign', '--verify', '--strict', str(out)], check=True)
        print(f'Built & signed {out} ({out.stat().st_size} bytes, {lipo}, CDHash={cdhash_of(out)})')
    else:
        print(f'Built {out} ({out.stat().st_size} bytes, {lipo})')


if __name__ == '__main__':
    main()
