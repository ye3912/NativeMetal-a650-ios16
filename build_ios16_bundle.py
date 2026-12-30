#!/usr/bin/env python3
"""Build, test, 4K-sign, and verify iOS 16.7.16 (20H392) AppleAuthStore + AppSync + launchd.plist bundle."""
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AUTH = ROOT / 'AppleAuthStore'
APPSYNC = ROOT / 'appsync'
OUT = ROOT / 'out'
TARGET = 'arm64-apple-ios16.3'
PAGESIZE = 4096


def run(*cmd, cwd=None, env=None):
    print('+', ' '.join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, cwd=cwd, env=env)


def cdhash_of(path: Path, detached: Path | None = None) -> str:
    opts = ['--detached', str(detached)] if detached else []
    detail = subprocess.run(
        ['codesign', '--display', '--verbose=4', *opts, str(path)],
        check=True, capture_output=True, text=True,
    ).stderr
    m = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not m:
        raise SystemExit(f'Missing CDHash for {path}:\n{detail}')
    if f'Page size={PAGESIZE}' not in detail:
        raise SystemExit(f'Wrong codesign pagesize for {path} (want {PAGESIZE}):\n{detail}')
    if 'Hash type=sha256' not in detail:
        raise SystemExit(f'Expected sha256 Hash type for {path}:\n{detail}')
    return m.group(1)


def verify_macho_ios16_arm64(path: Path) -> dict:
    lipo = subprocess.check_output(['xcrun', 'lipo', '-info', str(path)], text=True).strip()
    if 'arm64e' in lipo or 'arm64' not in lipo:
        raise SystemExit(f'Expected pure arm64 (non-PAC) for {path}, got: {lipo}')
    otool_l = subprocess.check_output(['xcrun', 'otool', '-L', str(path)], text=True)
    if 'PrivateFrameworks' in otool_l:
        raise SystemExit(f'Unexpected PrivateFrameworks link in {path}:\n{otool_l}')
    otool_v = subprocess.check_output(['xcrun', 'otool', '-l', str(path)], text=True)
    m = re.search(r'cmd LC_BUILD_VERSION.*?minos\s+([0-9.]+)', otool_v, re.S)
    if not m or m.group(1) != '16.3':
        raise SystemExit(f'Expected minos 16.3 for {path}, got: {m.group(1) if m else "MISSING"}')
    raw = path.read_bytes()
    z = zlib.compress(raw, 9)
    return {
        'bytes': len(raw),
        'zlib9_bytes': len(z),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'lipo': lipo,
        'minos': m.group(1),
        'cdhash': cdhash_of(path),
        'otool_L': [l.strip() for l in otool_l.splitlines()[1:] if l.strip()],
    }


def run_host_tests() -> None:
    print('=== Running AppleAuthStore host ASan+UBSan unit tests ===', flush=True)
    tdir = ROOT / 'build_tests'
    if tdir.exists():
        shutil.rmtree(tdir)
    tdir.mkdir(parents=True)

    c_tests = [
        ('test_anisetted_http', [AUTH / 'tests/test_anisetted_http.c']),
        ('test_absinthe_nac', [AUTH / 'tests/test_absinthe_nac.c', AUTH / 'sapd/absinthe_nac.c']),
        ('test_fairplay_pager', [AUTH / 'tests/test_fairplay_pager.c']),
        ('test_fpdec_crypto', ['-Wno-unused-function', '-DUNIXNU_FPDEC_LIBRARY_ONLY',
                               AUTH / 'tests/test_fpdec_crypto.c', AUTH / 'anisetted/fpdec.c']),
        ('test_compat_policy', [AUTH / 'tests/test_compat_policy.c']),
    ]
    for name, extra in c_tests:
        bin_p = tdir / name
        run('clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
            *extra, '-o', bin_p)
        run(bin_p)

    t6 = tdir / 'test_fp_dead_xpc'
    run('clang', '-fobjc-arc', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
        '-framework', 'Foundation', AUTH / 'tests/test_fp_dead_xpc.m', '-o', t6)
    run(t6)

    t6b = tdir / 'test_sap_zip_elf'
    run('clang++', '-std=c++20', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
        AUTH / 'tests/test_sap_zip_elf.cpp', '-o', t6b)
    run(t6b)

    ossl_prefix = None
    for cand in ('/opt/homebrew/opt/openssl@3', '/usr/local/opt/openssl@3'):
        if Path(cand).is_dir():
            ossl_prefix = Path(cand)
            break
    if ossl_prefix:
        t7 = tdir / 'test_apns_zero_vm_host'
        run('clang++', '-std=c++20', '-Wall', '-Wextra', '-fsanitize=address,undefined',
            f'-I{ossl_prefix / "include"}', f'-L{ossl_prefix / "lib"}',
            AUTH / 'tests/test_apns_zero_vm_host.cpp', '-lcrypto', '-lssl', '-o', t7)
        run(t7)
    else:
        print('NOTE: skipping test_apns_zero_vm_host (no Homebrew openssl@3)')


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    for sub in ('lib', 'sbin', 'xpc'):
        (OUT / sub).mkdir(parents=True)

    cache = ROOT / '.cache'
    cache.mkdir(exist_ok=True)
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()

    # 1. Build libunixnu_apple_auth_store.dylib
    compat_stage = ROOT / 'build_compat'
    run(sys.executable, AUTH / 'scripts/build-compat.py',
        '--output', compat_stage,
        '--target', TARGET,
        '--pagesize', str(PAGESIZE))
    shutil.copy2(compat_stage / 'lib/libunixnu_apple_auth_store.dylib',
                 OUT / 'lib/libunixnu_apple_auth_store.dylib')

    # Verify iOS 16 markers inside libunixnu_apple_auth_store.dylib
    compat_bytes = (OUT / 'lib/libunixnu_apple_auth_store.dylib').read_bytes()
    for needle in (
        b'initWithMescalType:error:',
        b'dataTaskWithRequest:signpostID:completionHandler:',
        b'_shouldEnableReversePushForTask:',
        b'_additionalAbsintheHeadersForData:completion:',
        b'initWithHTTPResponse:data:bodyIsPlist:',
        b'_unsafe_anisetteDataForDSID:withError:',
        b'_unsafe_anisetteDataWithRoutingInfoForDSID:withError:',
        b'APSCourier',
        b'/v1/diag',
        b'gsa.icloud.com.cn',
        b'PassbookUIService',
        b'isBaaEnabledForKey:',
        b'AIASResp',
        b'AIASMeta',
        b'auto /reprovision',
    ):
        if needle not in compat_bytes:
            raise SystemExit(f'libunixnu_apple_auth_store.dylib missing iOS 16 marker: {needle!r}')

    # 2. Build unixnu-anisetted
    ani_out = OUT / 'sbin/unixnu-anisetted'
    run(sys.executable, AUTH / 'scripts/build-anisetted.py',
        '--cache-dir', cache / 'anisetted',
        '--output', ani_out,
        '--target', TARGET,
        '--pagesize', str(PAGESIZE),
        '--sign')
    ani_bytes = ani_out.read_bytes()
    for needle in (b'/v1/diag', b'/private/var/tmp/unixnu-anisetted.log', b'runtime iOS client info', b'jetsam set256'):
        if needle not in ani_bytes:
            raise SystemExit(f'unixnu-anisetted missing marker: {needle!r}')

    # 3. Build unixnu-nacd (pure arm64, Unicorn aarch64-only + embedded FairPlay SAP v1 :8099 + Jetsam raise)
    nacd_out = OUT / 'sbin/unixnu-nacd'
    run(sys.executable, AUTH / 'nacd/scripts/build-nacd.py',
        '--cache-dir', cache / 'nacd',
        '--unicorn-cache-dir', cache / 'unicorn-ios',
        '--output', nacd_out,
        '--pagesize', str(PAGESIZE),
        '--sign')
    nacd_bytes = nacd_out.read_bytes()
    for needle in (b'applemusic.apk', b'fpinit.itunes.apple.com', b'JETSAM raise=', b'listening on http://127.0.0.1:%u (libs_cached='):
        if needle not in nacd_bytes:
            raise SystemExit(f'unixnu-nacd missing r505 marker: {needle!r}')

    # 4. Build UniXNUAppSync.dylib (arm64-apple-ios16.3, 4096 B pagesize)
    appsync_dylib = OUT / 'lib/UniXNUAppSync.dylib'
    run('xcrun', 'clang',
        '-target', TARGET, '-isysroot', sdk,
        '-fobjc-arc', '-O2', '-g0',
        '-Wall', '-Wextra', '-Werror',
        '-framework', 'Foundation',
        '-dynamiclib',
        '-Wl,-not_for_dyld_shared_cache',
        '-install_name', '/usr/lib/UniXNUAppSync.dylib',
        APPSYNC / 'AppSync.m', APPSYNC / 'Signing.m',
        '-o', appsync_dylib)
    appsync_dylib.chmod(0o755)
    run('codesign', '--force', '--sign', '-',
        '--pagesize', str(PAGESIZE), '--digest-algorithm', 'sha256',
        '--identifier', 'org.unixnu.appsync', appsync_dylib)
    run('codesign', '--verify', '--strict', appsync_dylib)

    # 5. Build libunixnu-ldid.dylib (arm64-apple-ios16.3, 4096 B pagesize)
    ldid_dylib = OUT / 'lib/libunixnu-ldid.dylib'
    run(sys.executable, APPSYNC / 'signer.py', '--output', ldid_dylib)
    run('codesign', '--force', '--sign', '-',
        '--pagesize', str(PAGESIZE), '--digest-algorithm', 'sha256',
        '--identifier', 'org.unixnu.ldid', ldid_dylib)
    run('codesign', '--verify', '--strict', ldid_dylib)

    # 6. Merge pristine 20H392 launchd.plist with org.unixnu.anisetted + org.unixnu.nacd
    base_lp = ROOT / 'xpc_base/launchd.plist'
    orig_pl = plistlib.loads(base_lp.read_bytes())
    merged_pl = plistlib.loads(base_lp.read_bytes())
    jobs = merged_pl['LaunchDaemons']
    added = []
    for ppath in (
        AUTH / 'anisetted/org.unixnu.anisetted.plist',
        AUTH / 'nacd/org.unixnu.nacd.plist',
    ):
        job = plistlib.loads(ppath.read_bytes())
        assert job['Label'].startswith('org.unixnu.')
        assert job['ProgramArguments'][0].startswith('/usr/sbin/')
        key = '/System/Library/LaunchDaemons/' + ppath.name
        assert key not in jobs, f'Collision in launchd.plist: {key}'
        jobs[key] = job
        added.append(key)
    out_lp = OUT / 'xpc/launchd.plist'
    out_sig = OUT / 'xpc/launchd.plist.sig'
    out_lp.write_bytes(plistlib.dumps(merged_pl, fmt=plistlib.FMT_XML, sort_keys=False))
    run('plutil', '-convert', 'binary1', out_lp)
    assert plistlib.loads(out_lp.read_bytes()) == merged_pl
    run('codesign', '--force', '--sign', '-',
        '--pagesize', str(PAGESIZE), '--digest-algorithm', 'sha256',
        '--identifier', 'org.unixnu.in2020.launchd-cache',
        '--detached', out_sig, out_lp)
    run('codesign', '--verify', '--strict', '--detached', out_sig, out_lp)
    lp_cdhash = cdhash_of(out_lp, detached=out_sig)

    # 7. Run host unit tests
    run_host_tests()

    # 8. Verify every Mach-O artifact and emit trust.json
    files_meta = {}
    total_raw = 0
    total_z9 = 0
    for rel in (
        'lib/libunixnu_apple_auth_store.dylib',
        'lib/UniXNUAppSync.dylib',
        'lib/libunixnu-ldid.dylib',
        'sbin/unixnu-anisetted',
        'sbin/unixnu-nacd',
    ):
        p = OUT / rel
        info = verify_macho_ios16_arm64(p)
        files_meta[rel] = info
        total_raw += info['bytes']
        total_z9 += info['zlib9_bytes']

    for rel, p in (('xpc/launchd.plist', out_lp), ('xpc/launchd.plist.sig', out_sig)):
        raw = p.read_bytes()
        z = zlib.compress(raw, 9)
        entry = {
            'bytes': len(raw),
            'zlib9_bytes': len(z),
            'sha256': hashlib.sha256(raw).hexdigest(),
        }
        if rel == 'xpc/launchd.plist':
            entry['cdhash'] = lp_cdhash
            entry['constraint_category'] = 2
            entry['original_jobs'] = len(orig_pl['LaunchDaemons'])
            entry['added_jobs'] = added
        files_meta[rel] = entry
        total_raw += len(raw)
        total_z9 += len(z)

    trust = {
        'target': TARGET,
        'ios_build': '20H392',
        'page_size': PAGESIZE,
        'pac': False,
        'upstream_rev': '67bdebd3348e11787a483d44e52a1ae02b3c2dfe',
        'total_raw_bytes': total_raw,
        'total_zlib9_bytes': total_z9,
        'files': files_meta,
    }
    (OUT / 'trust.json').write_text(json.dumps(trust, indent=2) + '\n', encoding='utf-8')
    print('=== BUILD SUMMARY ===')
    print(json.dumps(trust, indent=2))


if __name__ == '__main__':
    main()
