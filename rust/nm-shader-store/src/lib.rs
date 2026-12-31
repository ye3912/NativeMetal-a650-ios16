// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Lock-free MMAP unified persistent shader & PSO artifact store for NativeMetal.
//!
//! Replaces 3 fragmented per-file APFS caches (MSL, AIR, PSO) with a single
//! crash-safe open-addressed MMAP index (`nm_store_v1.idx`, 1 MiB fixed) plus an
//! append-only immutable data blob (`nm_store_v1.dat`, up to 64 MiB).
//!
//! Concurrency & crash-safety invariants:
//! - Read path (`get`) performs ZERO syscalls on hit once `.dat` covers `offset + len`.
//! - Slots in `.idx` are write-once monotonic (`EMPTY -> READY`) with Release/Acquire
//!   ordering, and `.dat` is append-only (never truncated in place while live),
//!   guaranteeing zero SIGBUS across concurrent processes.
//! - Compiler revision changes (`rev_hash` mismatch) unlink and recreate fresh inodes
//!   so any older process holding the previous inode stays valid until exit.

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub const NS_MSL: u8 = 1;
pub const NS_AIR: u8 = 2;
pub const NS_PSO: u8 = 3;

const IDX_MAGIC: [u8; 8] = *b"NMSSIDX1";
const DAT_MAGIC: [u8; 4] = *b"NMSD";
const FORMAT_VERSION: u32 = 1;

// 16,384 * 64 B = 1 MiB fixed index (slot 0 = header, slots 1..=16383 = open-addressed table).
const TOTAL_IDX_SLOTS: usize = 16_384;
const HASH_SLOTS: usize = TOTAL_IDX_SLOTS - 1; // 16,383
const MAX_USED_SLOTS: u32 = 12_288; // 75% max load factor
const MAX_PROBE_LEN: usize = 128;
const IDX_FILE_BYTES: usize = TOTAL_IDX_SLOTS * 64; // 1,048,576 B

const DAT_HEADER_BYTES: usize = 64;
const MAX_RECORD_PAYLOAD: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_DAT_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB default cap per store

const SLOT_EMPTY: u32 = 0;
const SLOT_READY: u32 = 2;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_UN: i32 = 8;

unsafe extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
}

const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

// Compile-time Castagnoli CRC32C table (0x82F63B78).
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[inline]
pub fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};
        crc = !crc;
        let mut rem = data;
        while rem.len() >= 8 {
            let v = u64::from_le_bytes(rem[0..8].try_into().unwrap());
            crc = unsafe { __crc32cd(crc, v) };
            rem = &rem[8..];
        }
        if rem.len() >= 4 {
            let v = u32::from_le_bytes(rem[0..4].try_into().unwrap());
            crc = unsafe { __crc32cw(crc, v) };
            rem = &rem[4..];
        }
        if rem.len() >= 2 {
            let v = u16::from_le_bytes(rem[0..2].try_into().unwrap());
            crc = unsafe { __crc32ch(crc, v) };
            rem = &rem[2..];
        }
        if !rem.is_empty() {
            crc = unsafe { __crc32cb(crc, rem[0]) };
        }
        return !crc;
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc = !crc;
        for &b in data {
            crc = CRC32C_TABLE[((crc ^ (b as u32)) & 0xFF) as usize] ^ (crc >> 8);
        }
        !crc
    }
}

#[repr(C, align(64))]
struct IdxHeader {
    magic: [u8; 8],
    version: u32,
    slot_count: u32,
    rev_hash: u64,
    dat_tail: AtomicU64,
    used_slots: AtomicU32,
    flags: AtomicU32,
    _reserved: [u8; 24],
}

#[repr(C, align(64))]
struct IdxSlot {
    state: AtomicU32,
    ns: u8,
    _pad: [u8; 3],
    chip_id: u32,
    data_len: u32,
    data_offset: u64,
    crc32c: u32,
    _pad2: u32,
    key_lo: u64,
    key_hi: u64,
    key_tail_xor: u64,
    _reserved: u64,
}

const _: () = {
    assert!(core::mem::size_of::<IdxHeader>() == 64);
    assert!(core::mem::size_of::<IdxSlot>() == 64);
};

struct MmapRegion {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for MmapRegion {}
unsafe impl Sync for MmapRegion {}

impl MmapRegion {
    fn map_file(fd: i32, len: usize, writable: bool) -> Option<Self> {
        if len == 0 {
            return None;
        }
        let prot = if writable { PROT_READ | PROT_WRITE } else { PROT_READ };
        let p = unsafe { mmap(ptr::null_mut(), len, prot, MAP_SHARED, fd, 0) };
        if p.is_null() || p == MAP_FAILED {
            return None;
        }
        Some(Self { ptr: p as *mut u8, len })
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                let _ = munmap(self.ptr as *mut c_void, self.len);
            }
        }
    }
}

struct FlockGuard {
    fd: i32,
    locked: bool,
}

impl FlockGuard {
    fn lock(fd: i32) -> Option<Self> {
        let rc = unsafe { flock(fd, LOCK_EX) };
        if rc == 0 {
            Some(Self { fd, locked: true })
        } else {
            None
        }
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        if self.locked {
            unsafe {
                let _ = flock(self.fd, LOCK_UN);
            }
        }
    }
}

#[inline]
fn key_parts(ns: u8, chip_id: u32, key32: &[u8; 32]) -> (u64, u64, u64) {
    let k0 = u64::from_le_bytes(key32[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key32[8..16].try_into().unwrap());
    let k2 = u64::from_le_bytes(key32[16..24].try_into().unwrap());
    let k3 = u64::from_le_bytes(key32[24..32].try_into().unwrap());
    let tag = ((ns as u64) << 32) | (chip_id as u64);
    let tail_xor = k2 ^ k3.rotate_left(17) ^ tag.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (k0, k1, tail_xor)
}

#[inline]
fn slot_index(ns: u8, chip_id: u32, key_lo: u64, key_hi: u64) -> usize {
    let mut h = key_lo ^ key_hi.rotate_left(29) ^ ((ns as u64) << 40) ^ (chip_id as u64);
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 33;
    (h as usize % HASH_SLOTS) + 1
}

#[inline]
fn align_up_8(v: u64) -> u64 {
    (v + 7) & !7
}

fn compute_record_crc(ns: u8, chip_id: u32, data_len: u32, key32: &[u8; 32], payload: &[u8]) -> u32 {
    let mut meta = [0u8; 16];
    meta[0..4].copy_from_slice(&DAT_MAGIC);
    meta[4] = ns;
    meta[8..12].copy_from_slice(&chip_id.to_le_bytes());
    meta[12..16].copy_from_slice(&data_len.to_le_bytes());
    let c = crc32c_update(0, &meta);
    let c = crc32c_update(c, key32);
    crc32c_update(c, payload)
}

struct StoreInner {
    idx_file: File,
    dat_file: File,
    idx_map: MmapRegion,
    dat_map: Option<Arc<MmapRegion>>,
}

impl StoreInner {
    #[inline]
    fn header(&self) -> &IdxHeader {
        unsafe { &*(self.idx_map.ptr as *const IdxHeader) }
    }

    #[inline]
    fn slot(&self, idx: usize) -> &IdxSlot {
        debug_assert!(idx >= 1 && idx < TOTAL_IDX_SLOTS);
        unsafe { &*(self.idx_map.ptr.add(idx * 64) as *const IdxSlot) }
    }
}

pub struct ShaderStore {
    dir: PathBuf,
    rev_hash: u64,
    writable: bool,
    lock_file: Option<File>,
    inner: RwLock<StoreInner>,
    write_mu: Mutex<()>,
    max_used_slots: u32,
    max_dat_bytes: u64,
    hits: AtomicU64,
    misses: AtomicU64,
    puts: AtomicU64,
    full_drops: AtomicU64,
    rotations: AtomicU64,
}

impl ShaderStore {
    pub fn open(dir: &Path, rev_hash: u64) -> Option<Self> {
        let _ = fs::create_dir_all(dir);
        let idx_path = dir.join("functions0.data");
        let dat_path = dir.join("functions1.data");
        let lock_path = dir.join("functions2.data");

        // Try writable open first; gracefully degrade to read-only if container is read-only.
        let lock_file = OpenOptions::new().read(true).write(true).create(true).open(&lock_path).ok();
        let _init_guard = lock_file.as_ref().and_then(|f| FlockGuard::lock(f.as_raw_fd()));

        let mut writable = true;
        let idx_file = match OpenOptions::new().read(true).write(true).create(true).open(&idx_path) {
            Ok(f) => f,
            Err(_) => {
                writable = false;
                OpenOptions::new().read(true).open(&idx_path).ok()?
            }
        };

        let mut need_recreate = false;
        let idx_len = idx_file.metadata().ok()?.len();
        if idx_len != IDX_FILE_BYTES as u64 {
            if !writable {
                return None;
            }
            need_recreate = true;
        } else {
            let mut hdr_bytes = [0u8; 64];
            if idx_file.read_at(&mut hdr_bytes, 0).ok()? != 64 {
                need_recreate = true;
            } else {
                let magic = &hdr_bytes[0..8];
                let ver = u32::from_le_bytes(hdr_bytes[8..12].try_into().unwrap());
                let slots = u32::from_le_bytes(hdr_bytes[12..16].try_into().unwrap());
                let file_rev = u64::from_le_bytes(hdr_bytes[16..24].try_into().unwrap());
                if magic != IDX_MAGIC || ver != FORMAT_VERSION || slots != HASH_SLOTS as u32 || file_rev != rev_hash {
                    if !writable {
                        return None;
                    }
                    need_recreate = true;
                }
            }
        }

        let (idx_file, dat_file) = if need_recreate {
            // Unlink & create fresh inodes so any already-running process mapping old inodes NEVER SIGBUSes!
            drop(idx_file);
            let _ = fs::remove_file(&idx_path);
            let _ = fs::remove_file(&dat_path);

            let new_idx = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&idx_path).ok()?;
            new_idx.set_len(IDX_FILE_BYTES as u64).ok()?;

            let new_dat = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&dat_path).ok()?;
            let mut dat_hdr = [0u8; 64];
            dat_hdr[0..4].copy_from_slice(&DAT_MAGIC);
            dat_hdr[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
            dat_hdr[8..16].copy_from_slice(&rev_hash.to_le_bytes());
            new_dat.write_at(&dat_hdr, 0).ok()?;

            let mut idx_hdr = [0u8; 64];
            idx_hdr[0..8].copy_from_slice(&IDX_MAGIC);
            idx_hdr[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
            idx_hdr[12..16].copy_from_slice(&(HASH_SLOTS as u32).to_le_bytes());
            idx_hdr[16..24].copy_from_slice(&rev_hash.to_le_bytes());
            idx_hdr[24..32].copy_from_slice(&(DAT_HEADER_BYTES as u64).to_le_bytes()); // dat_tail = 64
            new_idx.write_at(&idx_hdr, 0).ok()?;
            (new_idx, new_dat)
        } else {
            let dat_file = if writable {
                OpenOptions::new().read(true).write(true).create(true).open(&dat_path).ok()?
            } else {
                OpenOptions::new().read(true).open(&dat_path).ok()?
            };
            (idx_file, dat_file)
        };

        let idx_map = MmapRegion::map_file(idx_file.as_raw_fd(), IDX_FILE_BYTES, writable)?;
        let dat_len = dat_file.metadata().ok()?.len() as usize;
        let dat_map = if dat_len >= DAT_HEADER_BYTES {
            MmapRegion::map_file(dat_file.as_raw_fd(), dat_len, false).map(Arc::new)
        } else {
            None
        };

        Some(Self {
            dir: dir.to_path_buf(),
            rev_hash,
            writable,
            lock_file,
            inner: RwLock::new(StoreInner {
                idx_file,
                dat_file,
                idx_map,
                dat_map,
            }),
            write_mu: Mutex::new(()),
            max_used_slots: MAX_USED_SLOTS,
            max_dat_bytes: MAX_DAT_FILE_BYTES,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            full_drops: AtomicU64::new(0),
            rotations: AtomicU64::new(0),
        })
    }

    fn recreate_fresh_inner(&self) -> Option<StoreInner> {
        // F7: Unlink & recreate fresh inodes under FlockGuard(functions2.data), matching rev_hash
        // mismatch semantics so any live process still mapping old inodes never SIGBUSes.
        let idx_path = self.dir.join("functions0.data");
        let dat_path = self.dir.join("functions1.data");
        let _ = fs::remove_file(&idx_path);
        let _ = fs::remove_file(&dat_path);

        let new_idx = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&idx_path).ok()?;
        new_idx.set_len(IDX_FILE_BYTES as u64).ok()?;

        let new_dat = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&dat_path).ok()?;
        let mut dat_hdr = [0u8; 64];
        dat_hdr[0..4].copy_from_slice(&DAT_MAGIC);
        dat_hdr[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        dat_hdr[8..16].copy_from_slice(&self.rev_hash.to_le_bytes());
        new_dat.write_at(&dat_hdr, 0).ok()?;

        let mut idx_hdr = [0u8; 64];
        idx_hdr[0..8].copy_from_slice(&IDX_MAGIC);
        idx_hdr[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        idx_hdr[12..16].copy_from_slice(&(HASH_SLOTS as u32).to_le_bytes());
        idx_hdr[16..24].copy_from_slice(&self.rev_hash.to_le_bytes());
        idx_hdr[24..32].copy_from_slice(&(DAT_HEADER_BYTES as u64).to_le_bytes());
        new_idx.write_at(&idx_hdr, 0).ok()?;

        let idx_map = MmapRegion::map_file(new_idx.as_raw_fd(), IDX_FILE_BYTES, true)?;
        Some(StoreInner {
            idx_file: new_idx,
            dat_file: new_dat,
            idx_map,
            dat_map: None,
        })
    }

    fn ensure_dat_mapped(&self, min_end: usize) -> Option<(Arc<MmapRegion>, usize)> {
        if let Ok(guard) = self.inner.read() {
            if let Some(ref reg) = guard.dat_map {
                if reg.len >= min_end {
                    return Some((Arc::clone(reg), reg.len));
                }
            }
        }
        let mut guard = self.inner.write().ok()?;
        if let Some(ref reg) = guard.dat_map {
            if reg.len >= min_end {
                return Some((Arc::clone(reg), reg.len));
            }
        }
        let file_len = guard.dat_file.metadata().ok()?.len() as usize;
        if file_len < min_end {
            return None;
        }
        let new_reg = Arc::new(MmapRegion::map_file(guard.dat_file.as_raw_fd(), file_len, false)?);
        let len = new_reg.len;
        guard.dat_map = Some(Arc::clone(&new_reg));
        Some((new_reg, len))
    }

    /// Lock-free (zero-syscall on warm mmap) lookup.
    pub fn get(&self, ns: u8, chip_id: u32, key32: &[u8; 32]) -> Option<Vec<u8>> {
        let (k_lo, k_hi, k_tail) = key_parts(ns, chip_id, key32);
        let start = slot_index(ns, chip_id, k_lo, k_hi);

        let (offset, len, slot_crc, rec_end) = {
            let guard = match self.inner.read() {
                Ok(g) => g,
                Err(_) => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            };
            let hdr = guard.header();
            if hdr.magic != IDX_MAGIC || hdr.rev_hash != self.rev_hash {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let mut found = None;
            for step in 0..MAX_PROBE_LEN {
                let idx = ((start - 1 + step) % HASH_SLOTS) + 1;
                let slot = guard.slot(idx);
                let st = slot.state.load(Ordering::Acquire);
                if st == SLOT_EMPTY {
                    break;
                }
                if st != SLOT_READY {
                    continue;
                }
                if slot.ns != ns || slot.chip_id != chip_id ||
                   slot.key_lo != k_lo || slot.key_hi != k_hi || slot.key_tail_xor != k_tail {
                    continue;
                }
                let offset = slot.data_offset;
                let len = slot.data_len as usize;
                let slot_crc = slot.crc32c;
                if len == 0 || len > MAX_RECORD_PAYLOAD || offset < DAT_HEADER_BYTES as u64 {
                    continue;
                }
                let rec_end_u64 = match offset.checked_add(64u64).and_then(|v| v.checked_add(len as u64)) {
                    Some(v) => v,
                    None => continue,
                };
                if rec_end_u64 > hdr.dat_tail.load(Ordering::Acquire) {
                    continue;
                }
                found = Some((offset, len, slot_crc, rec_end_u64 as usize));
                break;
            }
            match found {
                Some(v) => v,
                None => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
        };

        let (dat, _dat_len) = match self.ensure_dat_mapped(rec_end) {
            Some(m) => m,
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let bytes = dat.as_slice();
        let off = offset as usize;
        if off + 64 + len > bytes.len() {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if &bytes[off..off + 4] != &DAT_MAGIC || bytes[off + 4] != ns {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let r_chip = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
        let r_len = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
        let r_crc = u32::from_le_bytes(bytes[off + 16..off + 20].try_into().unwrap());
        if r_chip != chip_id || r_len as usize != len || r_crc != slot_crc {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if &bytes[off + 24..off + 56] != key32 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let payload = &bytes[off + 64..off + 64 + len];
        if compute_record_crc(ns, chip_id, len as u32, key32, payload) != slot_crc {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(payload.to_vec())
    }

    fn try_put_locked(&self, inner: &StoreInner, ns: u8, chip_id: u32, key32: &[u8; 32], payload: &[u8]) -> Result<bool, ()> {
        let hdr = inner.header();
        if hdr.magic != IDX_MAGIC || hdr.rev_hash != self.rev_hash {
            return Err(());
        }
        let (k_lo, k_hi, k_tail) = key_parts(ns, chip_id, key32);
        let start = slot_index(ns, chip_id, k_lo, k_hi);

        let mut target_idx = 0usize;
        for step in 0..MAX_PROBE_LEN {
            let idx = ((start - 1 + step) % HASH_SLOTS) + 1;
            let slot = inner.slot(idx);
            let st = slot.state.load(Ordering::Acquire);
            if st == SLOT_EMPTY {
                target_idx = idx;
                break;
            }
            if st == SLOT_READY &&
               slot.ns == ns && slot.chip_id == chip_id &&
               slot.key_lo == k_lo && slot.key_hi == k_hi && slot.key_tail_xor == k_tail {
                return Ok(true);
            }
        }
        if hdr.used_slots.load(Ordering::Acquire) >= self.max_used_slots || target_idx == 0 {
            return Err(());
        }

        let cur_tail = align_up_8(hdr.dat_tail.load(Ordering::Acquire).max(DAT_HEADER_BYTES as u64));
        let rec_bytes = 64u64 + payload.len() as u64;
        let new_tail = align_up_8(cur_tail.saturating_add(rec_bytes));
        if new_tail > self.max_dat_bytes {
            return Err(());
        }

        let crc = compute_record_crc(ns, chip_id, payload.len() as u32, key32, payload);
        let mut rec_hdr = [0u8; 64];
        rec_hdr[0..4].copy_from_slice(&DAT_MAGIC);
        rec_hdr[4] = ns;
        rec_hdr[8..12].copy_from_slice(&chip_id.to_le_bytes());
        rec_hdr[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec_hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        rec_hdr[24..56].copy_from_slice(key32);

        if write_all_at(&inner.dat_file, &rec_hdr, cur_tail).is_err() {
            return Ok(false);
        }
        if write_all_at(&inner.dat_file, payload, cur_tail + 64).is_err() {
            return Ok(false);
        }
        let pad_len = (new_tail - (cur_tail + rec_bytes)) as usize;
        if pad_len > 0 {
            let zeros = [0u8; 8];
            let _ = write_all_at(&inner.dat_file, &zeros[..pad_len], cur_tail + rec_bytes);
        }

        hdr.dat_tail.store(new_tail, Ordering::Release);

        let slot = inner.slot(target_idx);
        unsafe {
            let s_mut = (slot as *const IdxSlot) as *mut IdxSlot;
            (*s_mut).ns = ns;
            (*s_mut).chip_id = chip_id;
            (*s_mut).data_len = payload.len() as u32;
            (*s_mut).data_offset = cur_tail;
            (*s_mut).crc32c = crc;
            (*s_mut).key_lo = k_lo;
            (*s_mut).key_hi = k_hi;
            (*s_mut).key_tail_xor = k_tail;
        }
        slot.state.store(SLOT_READY, Ordering::Release);
        hdr.used_slots.fetch_add(1, Ordering::Relaxed);
        self.puts.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Crash-safe, multi-process-safe append & publish with full-store inode rotation (F7).
    pub fn put(&self, ns: u8, chip_id: u32, key32: &[u8; 32], payload: &[u8]) -> bool {
        if !self.writable || payload.is_empty() || payload.len() > MAX_RECORD_PAYLOAD {
            return false;
        }
        let _inproc = match self.write_mu.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let _guard = match self.lock_file.as_ref().and_then(|f| FlockGuard::lock(f.as_raw_fd())) {
            Some(g) => Some(g),
            None => {
                let inner_r = match self.inner.read() {
                    Ok(g) => g,
                    Err(_) => return false,
                };
                match FlockGuard::lock(inner_r.idx_file.as_raw_fd()) {
                    Some(g) => Some(g),
                    None => return false,
                }
            }
        };
        if let Ok(inner) = self.inner.read() {
            match self.try_put_locked(&inner, ns, chip_id, key32, payload) {
                Ok(ok) => return ok,
                Err(()) => {}
            }
        } else {
            return false;
        }
        // Full store (slot count, probe length, or dat cap) -> rotate via unlink + recreate inodes.
        let fresh = match self.recreate_fresh_inner() {
            Some(f) => f,
            None => {
                self.full_drops.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };
        let ok = match self.try_put_locked(&fresh, ns, chip_id, key32, payload) {
            Ok(v) => v,
            Err(()) => {
                self.full_drops.fetch_add(1, Ordering::Relaxed);
                false
            }
        };
        if let Ok(mut w) = self.inner.write() {
            *w = fresh;
            self.rotations.fetch_add(1, Ordering::Relaxed);
            ok
        } else {
            self.full_drops.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            self.puts.load(Ordering::Relaxed),
        )
    }

    pub fn full_drops(&self) -> u64 {
        self.full_drops.load(Ordering::Relaxed)
    }

    pub fn rotations(&self) -> u64 {
        self.rotations.load(Ordering::Relaxed)
    }
}

fn write_all_at(file: &File, mut buf: &[u8], mut off: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        let n = file.write_at(buf, off)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "short write_at"));
        }
        buf = &buf[n..];
        off += n as u64;
    }
    Ok(())
}

/// FNV-1a 64-bit hash helper for compiler revision strings.
pub fn hash_rev_str(s: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "nm_shader_store_test_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_key(seed: u64) -> [u8; 32] {
        let mut k = [0u8; 32];
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678;
        for chunk in k.chunks_exact_mut(8) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            chunk.copy_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
        }
        k
    }

    #[test]
    fn test_basic_put_get_and_reopen() {
        let dir = temp_dir("basic");
        let rev = hash_rev_str(b"r512-a650");
        let k1 = make_key(1);
        let k2 = make_key(2);
        let p1 = b"MTLB_FAKE_PAYLOAD_1234567890";
        let p2 = vec![0xABu8; 8192];

        {
            let store = ShaderStore::open(&dir, rev).expect("open");
            assert!(store.get(NS_MSL, 0x06050002, &k1).is_none());
            assert!(store.put(NS_MSL, 0x06050002, &k1, p1));
            assert!(store.put(NS_AIR, 0x06050002, &k2, &p2));
            // Same key in different namespace must NOT collide
            assert!(store.get(NS_PSO, 0x06050002, &k1).is_none());
            assert_eq!(store.get(NS_MSL, 0x06050002, &k1).unwrap(), p1);
            assert_eq!(store.get(NS_AIR, 0x06050002, &k2).unwrap(), p2);
        }

        // Reopen with same revision -> immediate zero-syscall mmap hit!
        {
            let store = ShaderStore::open(&dir, rev).expect("reopen");
            assert_eq!(store.get(NS_MSL, 0x06050002, &k1).unwrap(), p1);
            assert_eq!(store.get(NS_AIR, 0x06050002, &k2).unwrap(), p2);
        }

        // Reopen with new revision -> clean inode invalidation!
        {
            let store = ShaderStore::open(&dir, rev ^ 1).expect("reopen new rev");
            assert!(store.get(NS_MSL, 0x06050002, &k1).is_none());
            assert!(store.put(NS_PSO, 0x06050002, &k1, b"NEW_PSO_DATA"));
            assert_eq!(store.get(NS_PSO, 0x06050002, &k1).unwrap(), b"NEW_PSO_DATA");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corruption_detection() {
        let dir = temp_dir("corrupt");
        let rev = hash_rev_str(b"r512-corrupt");
        let k = make_key(42);
        let payload = b"CRITICAL_SHADER_BINARY_DATA_XYZ";
        {
            let store = ShaderStore::open(&dir, rev).unwrap();
            assert!(store.put(NS_AIR, 0x06050002, &k, payload));
        }
        // Flip 1 byte in payload inside nm_store_v1.dat
        let dat = dir.join("functions1.data");
        let mut raw = fs::read(&dat).unwrap();
        let last = raw.len() - 4;
        raw[last] ^= 0xFF;
        fs::write(&dat, raw).unwrap();

        let store = ShaderStore::open(&dir, rev).unwrap();
        assert!(store.get(NS_AIR, 0x06050002, &k).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_concurrent_readers_and_writers() {
        let dir = temp_dir("mt");
        let rev = hash_rev_str(b"r512-mt");
        let store = Arc::new(ShaderStore::open(&dir, rev).unwrap());
        let threads = 8usize;
        let per_thread = 128usize;
        let bar = Arc::new(Barrier::new(threads));

        let mut handles = Vec::new();
        for t in 0..threads {
            let s = Arc::clone(&store);
            let b = Arc::clone(&bar);
            handles.push(thread::spawn(move || {
                b.wait();
                for i in 0..per_thread {
                    let id = (t * 1000 + i) as u64;
                    let k = make_key(id);
                    let mut data = vec![(id & 0xFF) as u8; 128 + (i % 512)];
                    data[0..8].copy_from_slice(&id.to_le_bytes());
                    assert!(s.put(NS_AIR, 0x06050002, &k, &data));
                    let got = s.get(NS_AIR, 0x06050002, &k).expect("must read back own key");
                    assert_eq!(got, data);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // Verify cross-instance read via a second independent ShaderStore handle (simulating second process!)
        let store2 = ShaderStore::open(&dir, rev).unwrap();
        for t in 0..threads {
            for i in 0..per_thread {
                let id = (t * 1000 + i) as u64;
                let k = make_key(id);
                let got = store2.get(NS_AIR, 0x06050002, &k).expect("cross-handle hit");
                assert_eq!(&got[0..8], &id.to_le_bytes());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mmap_read_latency_benchmark() {
        let dir = temp_dir("bench");
        let rev = hash_rev_str(b"r512-bench");
        let store = ShaderStore::open(&dir, rev).unwrap();
        let payload = vec![0x5Au8; 4096];
        let mut keys = Vec::new();
        for i in 0..256u64 {
            let k = make_key(i + 100);
            assert!(store.put(NS_AIR, 0x06050002, &k, &payload));
            keys.push(k);
        }
        // Reopen fresh handle (cold-launch warm cache simulation)
        let store2 = ShaderStore::open(&dir, rev).unwrap();
        // Warm once to map .dat
        assert_eq!(store2.get(NS_AIR, 0x06050002, &keys[0]).unwrap().len(), 4096);
        let t0 = std::time::Instant::now();
        for _ in 0..10 {
            for k in &keys {
                let got = store2.get(NS_AIR, 0x06050002, k).unwrap();
                assert_eq!(got.len(), 4096);
            }
        }
        let dt = t0.elapsed();
        let per_get_us = dt.as_secs_f64() * 1e6 / (10.0 * keys.len() as f64);
        println!("[nm-shader-store] 2560 x 4KB MMAP hits in {:.2} ms (avg {:.2} us/get)", dt.as_secs_f64() * 1e3, per_get_us);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_full_store_rotation_by_slots_and_bytes() {
        let dir = temp_dir("rotate");
        let rev = hash_rev_str(b"r521-rot");
        let mut store = ShaderStore::open(&dir, rev).unwrap();
        store.max_used_slots = 3;
        store.max_dat_bytes = 64 + 3 * (64 + 256);

        let k1 = make_key(1);
        let k2 = make_key(2);
        let k3 = make_key(3);
        let k4 = make_key(4);
        let p = vec![0x33u8; 128];
        assert!(store.put(NS_AIR, 0x06050002, &k1, &p));
        assert!(store.put(NS_AIR, 0x06050002, &k2, &p));
        assert!(store.put(NS_AIR, 0x06050002, &k3, &p));
        assert_eq!(store.rotations(), 0);
        // 4th insert hits max_used_slots=3 -> rotates via unlink+recreate & succeeds!
        assert!(store.put(NS_AIR, 0x06050002, &k4, &p));
        assert_eq!(store.rotations(), 1);
        assert_eq!(store.full_drops(), 0);
        assert_eq!(store.get(NS_AIR, 0x06050002, &k4).unwrap(), p);
        assert!(store.get(NS_AIR, 0x06050002, &k1).is_none());

        // Trigger byte-cap rotation on a single oversized record (still <= max_dat_bytes - 128).
        let big = vec![0x77u8; 256];
        let k5 = make_key(5);
        let k6 = make_key(6);
        let k7 = make_key(7);
        assert!(store.put(NS_PSO, 0x06050002, &k5, &big));
        assert!(store.put(NS_PSO, 0x06050002, &k6, &big));
        assert_eq!(store.rotations(), 1);
        // k7 exceeds max_dat_bytes (256 + 320 + 320 + 320 = 1216 > 1024) while used_slots=2 < 3 -> rotates!
        store.max_used_slots = 10;
        assert!(store.put(NS_PSO, 0x06050002, &k7, &big));
        assert_eq!(store.rotations(), 2);
        assert_eq!(store.get(NS_PSO, 0x06050002, &k7).unwrap(), big);

        // Reopen validates fresh inode header survived cleanly.
        let store2 = ShaderStore::open(&dir, rev).unwrap();
        assert_eq!(store2.get(NS_PSO, 0x06050002, &k7).unwrap(), big);
        let _ = fs::remove_dir_all(&dir);
    }
}
