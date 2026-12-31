// SPDX-License-Identifier: GPL-3.0-or-later
// Embedded on-device FairPlay SAP v1 (mode 200) engine + HTTP Range APK extractor
// for unixnu-nacd on iOS 16 (20H392, pure arm64 non-PAC, Unicorn v2.1.1 strict W^X).
//
// Zero Apple proprietary binaries are shipped in the repo or boot image:
//   libCoreFP.so + libstoreservicescore.so (staged as libstoreapi.so) are extracted
//   on demand via HTTP Range requests (~7.1 MiB once) from Apple's official Android
//   Apple Music APK, CRC32 + ELF64-AArch64 + SAP-symbol verified, and cached under
//   /private/var/db/unixnu-auth/fp-engines/.
//
// Serves loopback HTTP on 127.0.0.1:8099:
//   GET  /health
//   GET  /absinthe-healthz, /healthz
//   POST /sign, /mescal-sign, /mescal          -> FairPlay SAP v1 (200) signature
//   POST /absinthe-sign, /absinthe             -> forwarded to NAC signer callback

#ifndef RW_SAP_ENGINE_H
#define RW_SAP_ENGINE_H

#include <cstdint>
#include <cstddef>
#include <cstring>

// ============================================================================
// Pure C/C++ ZIP + ELF64-AArch64 parsers (host unit-testable with ASan+UBSan)
// ============================================================================

struct rw_sap_zip_entry_t {
  uint16_t method;
  uint32_t crc32;
  uint32_t comp_size;
  uint32_t uncomp_size;
  uint32_t lh_offset;
};

static inline uint16_t rw_sap_rd16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static inline uint32_t rw_sap_rd32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t rw_sap_rd64(const uint8_t* p) {
  return static_cast<uint64_t>(rw_sap_rd32(p)) |
         (static_cast<uint64_t>(rw_sap_rd32(p + 4)) << 32);
}

static inline bool rw_sap_zip_find_eocd(const uint8_t* tail, size_t len,
                                        uint32_t* cd_off_out, uint32_t* cd_size_out) {
  if (!tail || len < 22u || !cd_off_out || !cd_size_out) return false;
  for (size_t pos = len - 22u;; --pos) {
    if (tail[pos] == 0x50u && tail[pos + 1] == 0x4bu &&
        tail[pos + 2] == 0x05u && tail[pos + 3] == 0x06u) {
      uint16_t comment_len = rw_sap_rd16(tail + pos + 20u);
      if (pos + 22u + comment_len == len) {
        uint32_t cd_sz = rw_sap_rd32(tail + pos + 12u);
        uint32_t cd_off = rw_sap_rd32(tail + pos + 16u);
        if (cd_sz == 0u || cd_sz == 0xffffffffu || cd_off == 0xffffffffu) return false;
        *cd_size_out = cd_sz;
        *cd_off_out = cd_off;
        return true;
      }
    }
    if (pos == 0u) break;
  }
  return false;
}

static inline bool rw_sap_zip_find_entry(const uint8_t* cd, size_t cd_len,
                                         const char* target_path,
                                         rw_sap_zip_entry_t* out) {
  if (!cd || cd_len < 46u || !target_path || !out) return false;
  size_t tlen = strlen(target_path);
  size_t pos = 0u;
  while (pos + 46u <= cd_len) {
    if (cd[pos] != 0x50u || cd[pos + 1] != 0x4bu ||
        cd[pos + 2] != 0x01u || cd[pos + 3] != 0x02u) {
      break;
    }
    uint16_t method = rw_sap_rd16(cd + pos + 10u);
    uint32_t crc = rw_sap_rd32(cd + pos + 16u);
    uint32_t comp_sz = rw_sap_rd32(cd + pos + 20u);
    uint32_t uncomp_sz = rw_sap_rd32(cd + pos + 24u);
    uint16_t name_len = rw_sap_rd16(cd + pos + 28u);
    uint16_t extra_len = rw_sap_rd16(cd + pos + 30u);
    uint16_t comment_len = rw_sap_rd16(cd + pos + 32u);
    uint32_t lh_off = rw_sap_rd32(cd + pos + 42u);
    size_t next = pos + 46u + static_cast<size_t>(name_len) +
                  static_cast<size_t>(extra_len) + static_cast<size_t>(comment_len);
    if (next > cd_len) return false;
    if (static_cast<size_t>(name_len) == tlen &&
        memcmp(cd + pos + 46u, target_path, tlen) == 0) {
      if ((method != 0u && method != 8u) || comp_sz == 0u || uncomp_sz == 0u) return false;
      out->method = method;
      out->crc32 = crc;
      out->comp_size = comp_sz;
      out->uncomp_size = uncomp_sz;
      out->lh_offset = lh_off;
      return true;
    }
    pos = next;
  }
  return false;
}

static inline bool rw_sap_zip_parse_lh_data_offset(const uint8_t* lh, size_t lh_len,
                                                   uint64_t lh_off, uint64_t* data_off_out) {
  if (!lh || lh_len < 30u || !data_off_out) return false;
  if (lh[0] != 0x50u || lh[1] != 0x4bu || lh[2] != 0x03u || lh[3] != 0x04u) return false;
  uint16_t nlen = rw_sap_rd16(lh + 26u);
  uint16_t elen = rw_sap_rd16(lh + 28u);
  *data_off_out = lh_off + 30ULL + static_cast<uint64_t>(nlen) + static_cast<uint64_t>(elen);
  return true;
}

static inline bool rw_sap_verify_aarch64_elf(const uint8_t* data, size_t len, bool require_sap_syms) {
  if (!data || len < 64u) return false;
  if (data[0] != 0x7fu || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return false;
  if (data[4] != 2u || data[5] != 1u) return false; // ELF64 little-endian
  if (rw_sap_rd16(data + 18u) != 183u) return false; // EM_AARCH64
  if (!require_sap_syms) return true;

  uint64_t e_shoff = rw_sap_rd64(data + 40u);
  uint16_t e_shentsize = rw_sap_rd16(data + 58u);
  uint16_t e_shnum = rw_sap_rd16(data + 60u);
  if (e_shoff == 0u || e_shnum == 0u || e_shentsize < 64u) return false;
  uint64_t sh_total = static_cast<uint64_t>(e_shnum) * static_cast<uint64_t>(e_shentsize);
  if (e_shoff > len || sh_total > len - e_shoff) return false;

  static const char* const kRequired[5] = {
      "N8jdR29h", "cp2g1b9ro", "Mib5yocT", "Fc3vhtJDvr", "IPaI1oem5iL"};
  uint32_t found_mask = 0u;

  for (uint16_t i = 0u; i < e_shnum; ++i) {
    const uint8_t* sh = data + e_shoff + static_cast<size_t>(i) * e_shentsize;
    uint32_t sh_type = rw_sap_rd32(sh + 4u);
    if (sh_type != 11u) continue; // SHT_DYNSYM
    uint64_t sh_off = rw_sap_rd64(sh + 24u);
    uint64_t sh_sz = rw_sap_rd64(sh + 32u);
    uint32_t sh_link = rw_sap_rd32(sh + 40u);
    uint64_t sh_entsz = rw_sap_rd64(sh + 56u);
    if (sh_entsz < 24u) sh_entsz = 24u;
    if (sh_link >= e_shnum || sh_off > len || sh_sz > len - sh_off) return false;

    const uint8_t* str_sh = data + e_shoff + static_cast<size_t>(sh_link) * e_shentsize;
    uint64_t str_off = rw_sap_rd64(str_sh + 24u);
    uint64_t str_sz = rw_sap_rd64(str_sh + 32u);
    if (str_off > len || str_sz > len - str_off) return false;
    const char* dynstr = reinterpret_cast<const char*>(data + str_off);

    uint64_t count = sh_sz / sh_entsz;
    for (uint64_t j = 0u; j < count; ++j) {
      const uint8_t* sym = data + sh_off + static_cast<size_t>(j * sh_entsz);
      uint32_t st_name = rw_sap_rd32(sym + 0u);
      uint16_t st_shndx = rw_sap_rd16(sym + 6u);
      uint64_t st_value = rw_sap_rd64(sym + 8u);
      if (st_name == 0u || st_shndx == 0u || st_shndx >= e_shnum || st_value == 0u) continue;
      if (st_name >= str_sz) continue;
      size_t max_n = static_cast<size_t>(str_sz - st_name);
      const char* s = dynstr + st_name;
      for (int k = 0; k < 5; ++k) {
        size_t rk = strlen(kRequired[k]);
        if (rk < max_n && memcmp(s, kRequired[k], rk) == 0 && s[rk] == '\0') {
          found_mask |= (1u << k);
        }
      }
    }
  }
  return found_mask == 0x1fu;
}

#ifndef RW_SAP_PURE_PARSERS_ONLY

// ============================================================================
// Runtime FairPlay SAP v1 (mode 200) Unicorn ARM64 Engine + Loopback :8099
// ============================================================================
#import <Foundation/Foundation.h>
#include <unicorn/unicorn.h>
#include <zlib.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <functional>
#include <map>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <string_view>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>

namespace rw_sap {

using LogFn = std::function<void(const char*)>;
using NacSignFn = std::function<bool(const uint8_t*, size_t, std::vector<uint8_t>&, std::string*)>;

struct Elf64_Ehdr {
  uint8_t e_ident[16];
  uint16_t e_type, e_machine;
  uint32_t e_version;
  uint64_t e_entry, e_phoff, e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
};
struct Elf64_Phdr {
  uint32_t p_type, p_flags;
  uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
};
struct Elf64_Shdr {
  uint32_t sh_name, sh_type;
  uint64_t sh_flags, sh_addr, sh_offset, sh_size;
  uint32_t sh_link, sh_info;
  uint64_t sh_addralign, sh_entsize;
};
struct Elf64_Sym {
  uint32_t st_name;
  uint8_t st_info, st_other;
  uint16_t st_shndx;
  uint64_t st_value, st_size;
};
struct Elf64_Rela {
  uint64_t r_offset, r_info;
  int64_t r_addend;
};

struct linux_aarch64_stat {
  uint64_t st_dev;
  uint64_t st_ino;
  uint32_t st_mode;
  uint32_t st_nlink;
  uint32_t st_uid;
  uint32_t st_gid;
  uint64_t st_rdev;
  uint64_t __pad1;
  int64_t st_size;
  int32_t st_blksize;
  int32_t __pad2;
  int64_t st_blocks;
  int64_t st_atim_sec, st_atim_nsec;
  int64_t st_mtim_sec, st_mtim_nsec;
  int64_t st_ctim_sec, st_ctim_nsec;
  uint32_t __pad3[2];
};

static constexpr uint32_t kPtLoad = 1;
static constexpr uint32_t kRAarch64Abs64 = 257;
static constexpr uint32_t kRAarch64GlobDat = 1025;
static constexpr uint32_t kRAarch64JumpSlot = 1026;
static constexpr uint32_t kRAarch64Relative = 1027;

static constexpr uint64_t kHeapBase = 0x30000000ULL;
static constexpr uint64_t kHeapSize = 0x01000000ULL; // 16 MiB
static constexpr uint64_t kStackBase = 0x40000000ULL;
static constexpr uint64_t kStackSize = 0x00200000ULL; // 2 MiB
static constexpr uint64_t kTlsBase = 0x42000000ULL;
static constexpr uint64_t kTlsSize = 0x00010000ULL;
static constexpr uint64_t kErrnoAddr = 0x42001000ULL;
static constexpr uint64_t kStubBase = 0x50000000ULL;
static constexpr uint64_t kStubSize = 0x00020000ULL;
static constexpr uint64_t kOnceRetSentinel = 0x5001FFE0ULL;
static constexpr uint64_t kRetSentinel = 0x5001FFF0ULL;

static inline uint64_t page_align_down(uint64_t x) { return x & ~0xFFFULL; }
static inline uint64_t page_align_up(uint64_t x) { return (x + 0xFFFULL) & ~0xFFFULL; }

static inline int64_t mono_ms() {
  struct timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

struct HeapBlock {
  uint64_t addr;
  size_t size;
  bool used;
};

struct LoadedElf {
  std::string name;
  uint64_t base = 0;
  uint64_t size = 0;
  std::map<std::string, uint64_t> exports;
  std::vector<uint64_t> init_funcs;
};

struct GuestEngine {
  uc_engine* uc = nullptr;
  uc_hook stub_hook = 0;
  uc_hook unmapped_hook = 0;
  std::string lib_dir = "/private/var/db/unixnu-auth/fp-engines";
  std::string fallback_lib_dir = "/usr/libexec/unixnu-fp-engines";
  std::string active_lib_dir;
  std::string serial = "IN2020H3920001";
  LogFn log_cb;

  uint64_t next_elf_base = 0x10000000ULL;
  std::vector<HeapBlock> heap_blocks;
  std::map<std::string, LoadedElf> elfs;
  std::map<uint64_t, std::string> dl_handles;
  uint64_t next_dl_handle = 0x70000001ULL;

  std::vector<std::string> stub_names;
  std::map<std::string, uint64_t> stub_addrs;
  std::map<uint32_t, uint64_t> tls_keys;
  std::vector<uint64_t> once_lr_stack;
  uint32_t next_tls_key = 1;

  void log_msg(const char* fmt, ...) const __attribute__((format(printf, 2, 3))) {
    if (!log_cb) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    log_cb(buf);
  }

  void init_heap() {
    heap_blocks.clear();
    heap_blocks.push_back({kHeapBase, static_cast<size_t>(kHeapSize), false});
  }

  uint64_t gmalloc(size_t sz) {
    if (sz == 0) sz = 16;
    sz = (sz + 15ULL) & ~15ULL;
    for (size_t i = 0; i < heap_blocks.size(); ++i) {
      if (!heap_blocks[i].used && heap_blocks[i].size >= sz) {
        uint64_t addr = heap_blocks[i].addr;
        size_t rem = heap_blocks[i].size - sz;
        heap_blocks[i].size = sz;
        heap_blocks[i].used = true;
        if (rem >= 16) {
          heap_blocks.insert(heap_blocks.begin() + static_cast<ptrdiff_t>(i) + 1, {addr + sz, rem, false});
        }
        return addr;
      }
    }
    return 0;
  }

  uint64_t gcalloc(size_t n, size_t sz) {
    if (n != 0 && sz > SIZE_MAX / n) return 0;
    size_t total = n * sz;
    uint64_t addr = gmalloc(total);
    if (addr && total) {
      std::vector<uint8_t> zeros(total, 0);
      uc_mem_write(uc, addr, zeros.data(), total);
    }
    return addr;
  }

  size_t gsize(uint64_t addr) const {
    for (const auto& b : heap_blocks) {
      if (b.used && b.addr == addr) return b.size;
    }
    return 0;
  }

  void gfree(uint64_t addr) {
    if (!addr) return;
    for (size_t i = 0; i < heap_blocks.size(); ++i) {
      if (heap_blocks[i].addr == addr && heap_blocks[i].used) {
        heap_blocks[i].used = false;
        if (i + 1 < heap_blocks.size() && !heap_blocks[i + 1].used) {
          heap_blocks[i].size += heap_blocks[i + 1].size;
          heap_blocks.erase(heap_blocks.begin() + static_cast<ptrdiff_t>(i) + 1);
        }
        if (i > 0 && !heap_blocks[i - 1].used) {
          heap_blocks[i - 1].size += heap_blocks[i].size;
          heap_blocks.erase(heap_blocks.begin() + static_cast<ptrdiff_t>(i));
        }
        return;
      }
    }
  }

  uint64_t grealloc(uint64_t old_addr, size_t new_sz) {
    if (!old_addr) return gmalloc(new_sz);
    if (new_sz == 0) {
      gfree(old_addr);
      return 0;
    }
    size_t old_sz = gsize(old_addr);
    if (old_sz >= new_sz) return old_addr;
    uint64_t fresh = gmalloc(new_sz);
    if (!fresh) return 0;
    if (old_sz > 0) {
      std::vector<uint8_t> tmp(old_sz);
      uc_mem_read(uc, old_addr, tmp.data(), old_sz);
      uc_mem_write(uc, fresh, tmp.data(), old_sz);
    }
    gfree(old_addr);
    return fresh;
  }

  std::string read_cstr(uint64_t addr, size_t max_len = 4096) {
    if (!addr) return "";
    std::string s;
    char buf[256];
    while (s.size() < max_len) {
      size_t chunk = std::min(sizeof(buf), max_len - s.size());
      if (uc_mem_read(uc, addr + s.size(), buf, chunk) != UC_ERR_OK) break;
      for (size_t i = 0; i < chunk; ++i) {
        if (buf[i] == '\0') return s;
        s.push_back(buf[i]);
      }
    }
    return s;
  }

  uint64_t alloc_cstr(const std::string& s) {
    uint64_t addr = gmalloc(s.size() + 1);
    if (addr) uc_mem_write(uc, addr, s.c_str(), s.size() + 1);
    return addr;
  }

  uint64_t get_or_create_stub(const std::string& name) {
    auto it = stub_addrs.find(name);
    if (it != stub_addrs.end()) return it->second;
    uint64_t idx = stub_names.size();
    uint64_t addr = kStubBase + idx * 4;
    stub_names.push_back(name);
    stub_addrs[name] = addr;
    uint32_t ret_insn = 0xd65f03c0U;
    uc_mem_write(uc, addr, &ret_insn, 4);
    return addr;
  }

  uint64_t resolve_symbol(const std::string& name) {
    for (auto& kv : elfs) {
      auto it = kv.second.exports.find(name);
      if (it != kv.second.exports.end()) return it->second;
    }
    return get_or_create_stub(name);
  }

  bool load_elf(const std::string& filename, LoadedElf** out = nullptr) {
    auto existing = elfs.find(filename);
    if (existing != elfs.end()) {
      if (out) *out = &existing->second;
      return true;
    }
    const std::string& dir = active_lib_dir.empty() ? lib_dir : active_lib_dir;
    std::string full = (filename.find('/') != std::string::npos) ? filename : (dir + "/" + filename);
    FILE* f = fopen(full.c_str(), "rb");
    if (!f) {
      log_msg("SAP    failed to open ELF %s errno=%d", full.c_str(), errno);
      return false;
    }
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsz <= 0) {
      fclose(f);
      return false;
    }
    std::vector<uint8_t> data(static_cast<size_t>(fsz));
    if (fread(data.data(), 1, data.size(), f) != data.size()) {
      fclose(f);
      return false;
    }
    fclose(f);

    if (data.size() < sizeof(Elf64_Ehdr) || memcmp(data.data(), "\x7f""ELF", 4) != 0) return false;
    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(data.data());

    uint64_t min_va = UINT64_MAX, max_va = 0;
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
      const auto* ph = reinterpret_cast<const Elf64_Phdr*>(data.data() + eh->e_phoff + i * eh->e_phentsize);
      if (ph->p_type == kPtLoad) {
        if (ph->p_vaddr < min_va) min_va = ph->p_vaddr;
        if (ph->p_vaddr + ph->p_memsz > max_va) max_va = ph->p_vaddr + ph->p_memsz;
      }
    }
    uint64_t base = next_elf_base;
    uint64_t map_size = page_align_up(max_va - page_align_down(min_va));
    next_elf_base = page_align_up(base + map_size + 0x01000000ULL);

    uc_err err = uc_mem_map(uc, base, static_cast<size_t>(map_size), UC_PROT_ALL);
    if (err != UC_ERR_OK) {
      log_msg("SAP    uc_mem_map(%s) failed: %s", filename.c_str(), uc_strerror(err));
      return false;
    }

    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
      const auto* ph = reinterpret_cast<const Elf64_Phdr*>(data.data() + eh->e_phoff + i * eh->e_phentsize);
      if (ph->p_type == kPtLoad && ph->p_filesz > 0) {
        uc_mem_write(uc, base + ph->p_vaddr, data.data() + ph->p_offset, static_cast<size_t>(ph->p_filesz));
      }
    }

    LoadedElf& elf = elfs[filename];
    elf.name = filename;
    elf.base = base;
    elf.size = map_size;

    const auto* shs = reinterpret_cast<const Elf64_Shdr*>(data.data() + eh->e_shoff);
    const char* shstr = reinterpret_cast<const char*>(data.data() + shs[eh->e_shstrndx].sh_offset);
    const Elf64_Shdr* dynsym_sh = nullptr;
    const Elf64_Shdr* dynstr_sh = nullptr;
    std::vector<const Elf64_Shdr*> rela_shs;
    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
      const char* sn = shstr + shs[i].sh_name;
      if (shs[i].sh_type == 11) dynsym_sh = &shs[i];
      else if (strcmp(sn, ".dynstr") == 0) dynstr_sh = &shs[i];
      else if (shs[i].sh_type == 4) rela_shs.push_back(&shs[i]);
      else if (shs[i].sh_type == 14) {
        for (uint64_t o = 0; o + 8 <= shs[i].sh_size; o += 8) {
          uint64_t fn = 0;
          memcpy(&fn, data.data() + shs[i].sh_offset + o, 8);
          if (fn && fn != UINT64_MAX) elf.init_funcs.push_back(base + fn);
        }
      }
    }

    const auto* syms = dynsym_sh ? reinterpret_cast<const Elf64_Sym*>(data.data() + dynsym_sh->sh_offset) : nullptr;
    size_t nsyms = dynsym_sh ? static_cast<size_t>(dynsym_sh->sh_size / sizeof(Elf64_Sym)) : 0;
    const char* dynstr = dynstr_sh ? reinterpret_cast<const char*>(data.data() + dynstr_sh->sh_offset) : "";

    for (size_t i = 0; i < nsyms; ++i) {
      if (syms[i].st_name && syms[i].st_shndx != 0 && syms[i].st_value != 0) {
        elf.exports[dynstr + syms[i].st_name] = base + syms[i].st_value;
      }
    }

    for (const auto* rsh : rela_shs) {
      size_t count = static_cast<size_t>(rsh->sh_size / sizeof(Elf64_Rela));
      const auto* relas = reinterpret_cast<const Elf64_Rela*>(data.data() + rsh->sh_offset);
      for (size_t i = 0; i < count; ++i) {
        uint32_t rtype = static_cast<uint32_t>(relas[i].r_info & 0xFFFFFFFFULL);
        uint32_t rsym = static_cast<uint32_t>(relas[i].r_info >> 32);
        uint64_t target_addr = base + relas[i].r_offset;
        uint64_t val = 0;
        if (rtype == kRAarch64Relative) {
          val = base + static_cast<uint64_t>(relas[i].r_addend);
        } else if (rtype == kRAarch64GlobDat || rtype == kRAarch64JumpSlot || rtype == kRAarch64Abs64) {
          if (rsym < nsyms) {
            const char* sname = dynstr + syms[rsym].st_name;
            if (syms[rsym].st_shndx != 0 && syms[rsym].st_value != 0) {
              val = base + syms[rsym].st_value + static_cast<uint64_t>(relas[i].r_addend);
            } else {
              val = resolve_symbol(sname) + static_cast<uint64_t>(relas[i].r_addend);
            }
          }
        } else {
          continue;
        }
        uc_mem_write(uc, target_addr, &val, 8);
      }
    }

    log_msg("SAP    loaded %s @ 0x%llx (size=0x%llx exports=%zu)",
            filename.c_str(), static_cast<unsigned long long>(base),
            static_cast<unsigned long long>(map_size), elf.exports.size());
    if (out) *out = &elf;
    return true;
  }

  uint64_t call(uint64_t fn, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0,
                uint64_t a3 = 0, uint64_t a4 = 0, uint64_t a5 = 0, uint64_t a6 = 0,
                uint64_t a7 = 0) {
    once_lr_stack.clear();
    uint64_t sp = kStackBase + kStackSize - 0x4000;
    uint64_t lr = kRetSentinel;
    uc_reg_write(uc, UC_ARM64_REG_SP, &sp);
    uc_reg_write(uc, UC_ARM64_REG_LR, &lr);
    uc_reg_write(uc, UC_ARM64_REG_X0, &a0);
    uc_reg_write(uc, UC_ARM64_REG_X1, &a1);
    uc_reg_write(uc, UC_ARM64_REG_X2, &a2);
    uc_reg_write(uc, UC_ARM64_REG_X3, &a3);
    uc_reg_write(uc, UC_ARM64_REG_X4, &a4);
    uc_reg_write(uc, UC_ARM64_REG_X5, &a5);
    uc_reg_write(uc, UC_ARM64_REG_X6, &a6);
    uc_reg_write(uc, UC_ARM64_REG_X7, &a7);

    uc_err err = uc_emu_start(uc, fn, kRetSentinel, 0, 0);
    if (err != UC_ERR_OK) {
      uint64_t pc = 0;
      uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
      log_msg("SAP    uc_emu_start(0x%llx) error=%s pc=0x%llx",
              static_cast<unsigned long long>(fn), uc_strerror(err),
              static_cast<unsigned long long>(pc));
    }
    uint64_t ret = 0;
    uc_reg_read(uc, UC_ARM64_REG_X0, &ret);
    return ret;
  }
};

static inline int translate_linux_oflags(int lf) {
  int df = lf & 3;
  if (lf & 0x0040) df |= O_CREAT;
  if (lf & 0x0080) df |= O_EXCL;
  if (lf & 0x0200) df |= O_TRUNC;
  if (lf & 0x0400) df |= O_APPEND;
  if (lf & 0x0800) df |= O_NONBLOCK;
  if (lf & 0x80000) df |= O_CLOEXEC;
  return df;
}

static inline void fill_linux_stat(const struct stat& st, linux_aarch64_stat& lst) {
  memset(&lst, 0, sizeof(lst));
  lst.st_dev = static_cast<uint64_t>(st.st_dev);
  lst.st_ino = static_cast<uint64_t>(st.st_ino);
  lst.st_mode = static_cast<uint32_t>(st.st_mode);
  lst.st_nlink = static_cast<uint32_t>(st.st_nlink);
  lst.st_uid = static_cast<uint32_t>(st.st_uid);
  lst.st_gid = static_cast<uint32_t>(st.st_gid);
  lst.st_rdev = static_cast<uint64_t>(st.st_rdev);
  lst.st_size = static_cast<int64_t>(st.st_size);
  lst.st_blksize = static_cast<int32_t>(st.st_blksize);
  lst.st_blocks = static_cast<int64_t>(st.st_blocks);
  lst.st_atim_sec = st.st_atimespec.tv_sec;
  lst.st_atim_nsec = st.st_atimespec.tv_nsec;
  lst.st_mtim_sec = st.st_mtimespec.tv_sec;
  lst.st_mtim_nsec = st.st_mtimespec.tv_nsec;
  lst.st_ctim_sec = st.st_ctimespec.tv_sec;
  lst.st_ctim_nsec = st.st_ctimespec.tv_nsec;
}

static inline void set_guest_errno(GuestEngine* eng, int e) {
  int32_t v = e;
  uc_mem_write(eng->uc, kErrnoAddr, &v, 4);
}

static void stub_dispatcher(uc_engine* uc, uint64_t address, uint32_t /*size*/, void* user_data) {
  auto* eng = static_cast<GuestEngine*>(user_data);
  if (address == kRetSentinel) {
    uc_emu_stop(uc);
    return;
  }
  if (address == kOnceRetSentinel) {
    uint64_t saved_lr = kRetSentinel;
    if (!eng->once_lr_stack.empty()) {
      saved_lr = eng->once_lr_stack.back();
      eng->once_lr_stack.pop_back();
    }
    uint64_t zero = 0;
    uc_reg_write(uc, UC_ARM64_REG_X0, &zero);
    uc_reg_write(uc, UC_ARM64_REG_LR, &saved_lr);
    uc_reg_write(uc, UC_ARM64_REG_PC, &saved_lr);
    return;
  }
  uint64_t idx = (address - kStubBase) / 4;
  if (idx >= eng->stub_names.size()) return;
  const std::string& sym = eng->stub_names[idx];

  uint64_t x[8] = {};
  static const int kRegs[8] = {UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                               UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7};
  for (int i = 0; i < 8; ++i) uc_reg_read(uc, kRegs[i], &x[i]);
  uint64_t ret = 0;

  if (sym == "malloc") {
    ret = eng->gmalloc(static_cast<size_t>(x[0]));
  } else if (sym == "calloc") {
    ret = eng->gcalloc(static_cast<size_t>(x[0]), static_cast<size_t>(x[1]));
  } else if (sym == "realloc") {
    ret = eng->grealloc(x[0], static_cast<size_t>(x[1]));
  } else if (sym == "free") {
    eng->gfree(x[0]);
  } else if (sym == "posix_memalign") {
    uint64_t ptr = eng->gmalloc(static_cast<size_t>(x[2]));
    uc_mem_write(uc, x[0], &ptr, 8);
    ret = ptr ? 0 : ENOMEM;
  } else if (sym == "memcpy" || sym == "memmove" || sym == "__memcpy_chk" || sym == "__memmove_chk") {
    if (x[2] > 0) {
      std::vector<uint8_t> buf(static_cast<size_t>(x[2]));
      uc_mem_read(uc, x[1], buf.data(), buf.size());
      uc_mem_write(uc, x[0], buf.data(), buf.size());
    }
    ret = x[0];
  } else if (sym == "memset" || sym == "__memset_chk") {
    if (x[2] > 0) {
      std::vector<uint8_t> buf(static_cast<size_t>(x[2]), static_cast<uint8_t>(x[1] & 0xFF));
      uc_mem_write(uc, x[0], buf.data(), buf.size());
    }
    ret = x[0];
  } else if (sym == "memcmp") {
    std::vector<uint8_t> a(static_cast<size_t>(x[2])), b(static_cast<size_t>(x[2]));
    uc_mem_read(uc, x[0], a.data(), a.size());
    uc_mem_read(uc, x[1], b.data(), b.size());
    ret = static_cast<uint64_t>(static_cast<int64_t>(memcmp(a.data(), b.data(), a.size())));
  } else if (sym == "memchr" || sym == "__memchr_chk") {
    std::vector<uint8_t> a(static_cast<size_t>(x[2]));
    uc_mem_read(uc, x[0], a.data(), a.size());
    void* p = memchr(a.data(), static_cast<int>(x[1] & 0xFF), a.size());
    ret = p ? (x[0] + static_cast<uint64_t>(static_cast<uint8_t*>(p) - a.data())) : 0;
  } else if (sym == "strncpy") {
    std::string src = eng->read_cstr(x[1], static_cast<size_t>(x[2]));
    std::vector<char> dst(static_cast<size_t>(x[2]), 0);
    memcpy(dst.data(), src.data(), std::min(src.size(), dst.size()));
    uc_mem_write(uc, x[0], dst.data(), dst.size());
    ret = x[0];
  } else if (sym == "strlcpy") {
    std::string src = eng->read_cstr(x[1], 65536);
    size_t cap = static_cast<size_t>(x[2]);
    if (cap > 0) {
      size_t copy = std::min(src.size(), cap - 1);
      std::vector<char> dst(copy + 1, 0);
      memcpy(dst.data(), src.data(), copy);
      uc_mem_write(uc, x[0], dst.data(), dst.size());
    }
    ret = src.size();
  } else if (sym == "strlen") {
    ret = eng->read_cstr(x[0], 65536).size();
  } else if (sym == "strnlen") {
    ret = eng->read_cstr(x[0], static_cast<size_t>(x[1])).size();
  } else if (sym == "strcmp") {
    ret = static_cast<uint64_t>(static_cast<int64_t>(
        strcmp(eng->read_cstr(x[0]).c_str(), eng->read_cstr(x[1]).c_str())));
  } else if (sym == "strncmp") {
    ret = static_cast<uint64_t>(static_cast<int64_t>(
        strncmp(eng->read_cstr(x[0], static_cast<size_t>(x[2])).c_str(),
                eng->read_cstr(x[1], static_cast<size_t>(x[2])).c_str(),
                static_cast<size_t>(x[2]))));
  } else if (sym == "strcasecmp") {
    ret = static_cast<uint64_t>(static_cast<int64_t>(
        strcasecmp(eng->read_cstr(x[0]).c_str(), eng->read_cstr(x[1]).c_str())));
  } else if (sym == "strchr") {
    std::string s = eng->read_cstr(x[0], 65536);
    char ch = static_cast<char>(x[1] & 0xFF);
    if (ch == '\0') {
      ret = x[0] + s.size();
    } else {
      auto p = s.find(ch);
      ret = (p != std::string::npos) ? (x[0] + p) : 0;
    }
  } else if (sym == "strrchr") {
    std::string s = eng->read_cstr(x[0], 65536);
    char ch = static_cast<char>(x[1] & 0xFF);
    if (ch == '\0') {
      ret = x[0] + s.size();
    } else {
      auto p = s.rfind(ch);
      ret = (p != std::string::npos) ? (x[0] + p) : 0;
    }
  } else if (sym == "arc4random") {
    ret = arc4random();
  } else if (sym == "arc4random_buf") {
    if (x[0] && x[1] > 0) {
      std::vector<uint8_t> buf(static_cast<size_t>(x[1]));
      arc4random_buf(buf.data(), buf.size());
      uc_mem_write(uc, x[0], buf.data(), buf.size());
    }
    ret = 0;
  } else if (sym == "getrandom") {
    if (x[0] && x[1] > 0) {
      std::vector<uint8_t> buf(static_cast<size_t>(x[1]));
      arc4random_buf(buf.data(), buf.size());
      uc_mem_write(uc, x[0], buf.data(), buf.size());
    }
    ret = x[1];
  } else if (sym == "rand") {
    ret = static_cast<uint64_t>(arc4random() & 0x7fffffffU);
  } else if (sym == "srand") {
    ret = 0;
  } else if (sym == "time") {
    time_t t = time(nullptr);
    if (x[0]) {
      int64_t v = static_cast<int64_t>(t);
      uc_mem_write(uc, x[0], &v, 8);
    }
    ret = static_cast<uint64_t>(static_cast<int64_t>(t));
  } else if (sym == "gettimeofday") {
    struct timeval tv{};
    int rc = gettimeofday(&tv, nullptr);
    if (rc == 0 && x[0]) {
      int64_t out[2] = {static_cast<int64_t>(tv.tv_sec), static_cast<int64_t>(tv.tv_usec)};
      uc_mem_write(uc, x[0], out, sizeof(out));
    }
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "clock_gettime") {
    struct timespec ts{};
    int rc = clock_gettime(CLOCK_REALTIME, &ts);
    if (rc == 0 && x[1]) {
      int64_t out[2] = {static_cast<int64_t>(ts.tv_sec), static_cast<int64_t>(ts.tv_nsec)};
      uc_mem_write(uc, x[1], out, sizeof(out));
    }
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "__errno") {
    ret = kErrnoAddr;
  } else if (sym == "__system_property_get") {
    std::string prop = eng->read_cstr(x[0]);
    std::string val;
    if (prop == "ro.product.model") val = "IN2020";
    else if (prop == "ro.build.version.release") val = "14";
    else if (prop == "ro.build.version.sdk") val = "34";
    else if (prop == "ro.serialno" || prop == "ro.boot.serialno" || prop == "ril.serialnumber") val = eng->serial;
    uc_mem_write(uc, x[1], val.c_str(), val.size() + 1);
    ret = val.size();
  } else if (sym == "open") {
    std::string path = eng->read_cstr(x[0]);
    int flags = translate_linux_oflags(static_cast<int>(x[1]));
    mode_t mode = static_cast<mode_t>(x[2] & 0777);
    int fd = ::open(path.c_str(), flags, mode ? mode : 0644);
    if (fd < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(fd));
  } else if (sym == "close") {
    int rc = ::close(static_cast<int>(x[0]));
    if (rc < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "read") {
    std::vector<uint8_t> buf(static_cast<size_t>(x[2]));
    ssize_t n = ::read(static_cast<int>(x[0]), buf.data(), buf.size());
    if (n > 0) uc_mem_write(uc, x[1], buf.data(), static_cast<size_t>(n));
    if (n < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(n));
  } else if (sym == "pread") {
    std::vector<uint8_t> buf(static_cast<size_t>(x[2]));
    ssize_t n = ::pread(static_cast<int>(x[0]), buf.data(), buf.size(), static_cast<off_t>(x[3]));
    if (n > 0) uc_mem_write(uc, x[1], buf.data(), static_cast<size_t>(n));
    if (n < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(n));
  } else if (sym == "write") {
    std::vector<uint8_t> buf(static_cast<size_t>(x[2]));
    uc_mem_read(uc, x[1], buf.data(), buf.size());
    ssize_t n = ::write(static_cast<int>(x[0]), buf.data(), buf.size());
    if (n < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(n));
  } else if (sym == "fstat") {
    struct stat st{};
    int rc = ::fstat(static_cast<int>(x[0]), &st);
    if (rc == 0 && x[1]) {
      linux_aarch64_stat lst{};
      fill_linux_stat(st, lst);
      uc_mem_write(uc, x[1], &lst, sizeof(lst));
    } else if (rc < 0) {
      set_guest_errno(eng, errno);
    }
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "lstat" || sym == "stat") {
    std::string path = eng->read_cstr(x[0]);
    struct stat st{};
    int rc = (sym == "lstat") ? ::lstat(path.c_str(), &st) : ::stat(path.c_str(), &st);
    if (rc == 0 && x[1]) {
      linux_aarch64_stat lst{};
      fill_linux_stat(st, lst);
      uc_mem_write(uc, x[1], &lst, sizeof(lst));
    } else if (rc < 0) {
      set_guest_errno(eng, errno);
    }
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "mkdir") {
    std::string path = eng->read_cstr(x[0]);
    int rc = ::mkdir(path.c_str(), static_cast<mode_t>(x[1] ? x[1] : 0755));
    if (rc < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "chmod") {
    std::string path = eng->read_cstr(x[0]);
    int rc = ::chmod(path.c_str(), static_cast<mode_t>(x[1]));
    if (rc < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "ftruncate") {
    int rc = ::ftruncate(static_cast<int>(x[0]), static_cast<off_t>(x[1]));
    if (rc < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "unlink") {
    std::string path = eng->read_cstr(x[0]);
    int rc = ::unlink(path.c_str());
    if (rc < 0) set_guest_errno(eng, errno);
    ret = static_cast<uint64_t>(static_cast<int64_t>(rc));
  } else if (sym == "umask") {
    ret = static_cast<uint64_t>(::umask(static_cast<mode_t>(x[0])));
  } else if (sym == "getpagesize") {
    ret = 4096;
  } else if (sym == "socket" || sym == "ioctl") {
    set_guest_errno(eng, 38); // Linux AArch64 ENOSYS
    ret = UINT64_MAX;
  } else if (sym == "sleep") {
    ret = 0;
  } else if (sym == "dlopen") {
    std::string path = eng->read_cstr(x[0]);
    std::string base_name = path;
    auto slash = path.rfind('/');
    if (slash != std::string::npos) base_name = path.substr(slash + 1);
    LoadedElf* loaded = nullptr;
    if (eng->load_elf(base_name, &loaded)) {
      uint64_t h = eng->next_dl_handle++;
      eng->dl_handles[h] = base_name;
      ret = h;
    } else {
      ret = 0;
    }
  } else if (sym == "dlsym") {
    std::string sname = eng->read_cstr(x[1]);
    auto hit = eng->dl_handles.find(x[0]);
    if (hit != eng->dl_handles.end()) {
      auto& elf = eng->elfs[hit->second];
      auto sit = elf.exports.find(sname);
      if (sit != elf.exports.end()) ret = sit->second;
    }
    if (!ret) ret = eng->resolve_symbol(sname);
  } else if (sym == "dlclose" || sym == "dlerror" || sym == "dl_iterate_phdr" || sym == "getauxval") {
    ret = 0;
  } else if (sym == "pthread_key_create") {
    uint32_t k = eng->next_tls_key++;
    eng->tls_keys[k] = 0;
    if (x[0]) uc_mem_write(uc, x[0], &k, 4);
    ret = 0;
  } else if (sym == "pthread_getspecific") {
    ret = eng->tls_keys[static_cast<uint32_t>(x[0])];
  } else if (sym == "pthread_setspecific") {
    eng->tls_keys[static_cast<uint32_t>(x[0])] = x[1];
    ret = 0;
  } else if (sym == "pthread_once") {
    uint32_t ctrl = 0;
    uc_mem_read(uc, x[0], &ctrl, 4);
    if (ctrl == 0 && x[1] != 0) {
      ctrl = 1;
      uc_mem_write(uc, x[0], &ctrl, 4);
      uint64_t caller_lr = 0;
      uc_reg_read(uc, UC_ARM64_REG_LR, &caller_lr);
      eng->once_lr_stack.push_back(caller_lr);
      uint64_t tramp = kOnceRetSentinel;
      uc_reg_write(uc, UC_ARM64_REG_LR, &tramp);
      uc_reg_write(uc, UC_ARM64_REG_PC, &x[1]);
      return;
    }
    ret = 0;
  } else if (sym.rfind("pthread_", 0) == 0 || sym == "__cxa_atexit" || sym == "__cxa_finalize" ||
             sym == "__register_atfork" || sym == "flock" || sym == "openlog" || sym == "closelog" ||
             sym == "__android_log_vprint") {
    ret = 0;
  } else if (sym == "atoi") {
    ret = static_cast<uint64_t>(static_cast<int64_t>(atoi(eng->read_cstr(x[0]).c_str())));
  } else if (sym == "atoll") {
    ret = static_cast<uint64_t>(static_cast<int64_t>(atoll(eng->read_cstr(x[0]).c_str())));
  } else if (sym == "abort" || sym == "__stack_chk_fail") {
    eng->log_msg("SAP    guest called %s; stopping emulation", sym.c_str());
    uc_emu_stop(uc);
    return;
  } else {
    eng->log_msg("SAP    unhandled stub %s(0x%llx, 0x%llx)",
                 sym.c_str(), static_cast<unsigned long long>(x[0]),
                 static_cast<unsigned long long>(x[1]));
    ret = 0;
  }

  uc_reg_write(uc, UC_ARM64_REG_X0, &ret);
}

static bool unmapped_mem_hook(uc_engine* uc, uc_mem_type type, uint64_t address,
                              int size, int64_t value, void* user_data) {
  auto* eng = static_cast<GuestEngine*>(user_data);
  uint64_t pc = 0, lr = 0;
  uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
  uc_reg_read(uc, UC_ARM64_REG_LR, &lr);
  eng->log_msg("SAP    UNMAPPED type=%d addr=0x%llx size=%d val=0x%llx pc=0x%llx lr=0x%llx",
               static_cast<int>(type), static_cast<unsigned long long>(address), size,
               static_cast<unsigned long long>(value),
               static_cast<unsigned long long>(pc), static_cast<unsigned long long>(lr));
  return false;
}

struct FairPlayHWInfo {
  uint32_t idLength;
  uint8_t id[20];
};

static constexpr int64_t kSapSessionTtlMs = 40LL * 60LL * 1000LL;
static NSString* const kApkUrl = @"https://apps.mzstatic.com/content/android-apple-music-apk/applemusic.apk";
static NSString* const kSapCertUrl1 = @"https://s.mzstatic.com/sap/setupCert.plist";
static NSString* const kSapCertUrl2 = @"https://init.itunes.apple.com/WebObjects/MZInit.woa/wa/signSapSetupCert";
static NSString* const kSapSetupUrl1 = @"https://fpinit.itunes.apple.com/v1/signSapSetup/legacy";
static NSString* const kSapSetupUrl2 = @"https://fpinit.itunes.apple.com/v1/signSapSetup";
static NSString* const kSapSetupUrl3 = @"https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/signSapSetup";
static NSString* const kSapUserAgent =
    @"AppStore/3.0 iOS/16.7.16 model/iPhone10,3 hwp/t8015 build/20H392 (6; dt:154) AMS/1";

class RwSapService {
 public:
  void configure(const std::string& lib_dir, const std::string& state_dir,
                 LogFn log_cb, NacSignFn nac_sign_cb) {
    pthread_mutex_lock(&mu_);
    eng_.lib_dir = lib_dir;
    state_dir_ = state_dir;
    eng_.log_cb = std::move(log_cb);
    nac_sign_cb_ = std::move(nac_sign_cb);
    pthread_mutex_unlock(&mu_);
  }

  bool libs_available() const {
    return !resolve_lib_dir().empty();
  }

  bool ensure_libs_cached() {
    pthread_mutex_lock(&fetch_mu_);
    bool ok = ensure_libs_cached_locked();
    pthread_mutex_unlock(&fetch_mu_);
    return ok;
  }

  bool warmup() {
    if (!ensure_libs_cached()) return false;
    pthread_mutex_lock(&mu_);
    bool ok = ensure_sap_session_locked();
    pthread_mutex_unlock(&mu_);
    return ok;
  }

  bool sign_bytes(const uint8_t* data, size_t len, std::vector<uint8_t>& sig_out) {
    sig_out.clear();
    if (!libs_available()) {
      (void)ensure_libs_cached();
    }
    pthread_mutex_lock(&mu_);
    bool ok = false;
    for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
      if (!ensure_sap_session_locked()) break;
      uint64_t msg_g = eng_.gmalloc(len ? len : 1);
      if (len > 0 && msg_g) {
        uc_mem_write(eng_.uc, msg_g, data, len);
      }
      uint64_t out_ptr_g = eng_.gmalloc(8);
      uint64_t out_len_g = eng_.gmalloc(4);
      uint64_t zero = 0;
      uc_mem_write(eng_.uc, out_ptr_g, &zero, 8);
      uc_mem_write(eng_.uc, out_len_g, &zero, 4);

      int32_t rc = static_cast<int32_t>(eng_.call(fn_sign_, sap_ctx_, msg_g, len, out_ptr_g, out_len_g));
      uint64_t sig_p = 0;
      uint32_t sig_len = 0;
      uc_mem_read(eng_.uc, out_ptr_g, &sig_p, 8);
      uc_mem_read(eng_.uc, out_len_g, &sig_len, 4);

      eng_.gfree(msg_g);
      eng_.gfree(out_ptr_g);
      eng_.gfree(out_len_g);

      if (rc == 0 && sig_p && sig_len > 0) {
        sig_out.resize(sig_len);
        uc_mem_read(eng_.uc, sig_p, sig_out.data(), sig_len);
        eng_.gfree(sig_p);
        signed_count_++;
        if (signed_count_ <= 10 || (signed_count_ % 25) == 0) {
          eng_.log_msg("SAP    signed #%llu (%zu B -> %u B)",
                       static_cast<unsigned long long>(signed_count_), len, sig_len);
        }
        ok = true;
      } else {
        if (sig_p) eng_.gfree(sig_p);
        eng_.log_msg("SAP    FairPlaySAPSign attempt=%d failed rc=%d len=%u; resetting",
                     attempt, rc, sig_len);
        teardown_sap_locked();
      }
    }
    pthread_mutex_unlock(&mu_);
    return ok;
  }

  bool nac_sign_forward(const uint8_t* data, size_t len,
                        std::vector<uint8_t>& sig_out, std::string* err_out) const {
    if (!nac_sign_cb_) {
      if (err_out) *err_out = "nac_unavailable";
      return false;
    }
    return nac_sign_cb_(data, len, sig_out, err_out);
  }

  std::string build_health_json() {
    pthread_mutex_lock(&mu_);
    bool avail = libs_available();
    bool loaded = engine_ready_;
    bool ready = (sap_ctx_ != 0);
    uint64_t sc = signed_count_;
    uint64_t hs = handshake_count_;
    pthread_mutex_unlock(&mu_);

    char buf[384];
    snprintf(buf, sizeof(buf),
             "{\"ok\":true,\"sap_available\":%s,\"engine_loaded\":%s,\"sap_ready\":%s,"
             "\"signed\":%llu,\"handshakes\":%llu,\"nac_available\":true}",
             avail ? "true" : "false",
             loaded ? "true" : "false",
             ready ? "true" : "false",
             static_cast<unsigned long long>(sc),
             static_cast<unsigned long long>(hs));
    return std::string(buf);
  }

 private:
  static bool dir_has_sap_libs(const std::string& dir) {
    if (dir.empty()) return false;
    std::string core = dir + "/libCoreFP.so";
    std::string store = dir + "/libstoreapi.so";
    struct stat st1{}, st2{};
    return stat(core.c_str(), &st1) == 0 && st1.st_size > 100000 &&
           stat(store.c_str(), &st2) == 0 && st2.st_size > 100000;
  }

  std::string resolve_lib_dir() const {
    if (dir_has_sap_libs(eng_.lib_dir)) return eng_.lib_dir;
    if (dir_has_sap_libs(eng_.fallback_lib_dir)) return eng_.fallback_lib_dir;
    return "";
  }

  uint64_t http_head_content_length(NSURLSession* sess, NSString* urlStr) {
    NSURL* url = [NSURL URLWithString:urlStr];
    if (!url || !sess) return 0;
    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:20.0];
    req.HTTPMethod = @"HEAD";
    [req setValue:@"Mozilla/5.0" forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];

    __block NSInteger status = 0;
    __block uint64_t clen = 0;
    __block NSError* respErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask* task =
        [sess dataTaskWithRequest:req
                completionHandler:^(NSData* d, NSURLResponse* r, NSError* e) {
                  (void)d;
                  respErr = e;
                  if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
                    NSHTTPURLResponse* hr = (NSHTTPURLResponse*)r;
                    status = hr.statusCode;
                    if (hr.expectedContentLength > 0) {
                      clen = static_cast<uint64_t>(hr.expectedContentLength);
                    }
                    if (clen == 0) {
                      id v = hr.allHeaderFields[@"Content-Length"];
                      if (!v) v = hr.allHeaderFields[@"content-length"];
                      if ([v isKindOfClass:[NSString class]]) {
                        clen = strtoull(((NSString*)v).UTF8String ?: "0", nullptr, 10);
                      }
                    }
                  }
                  dispatch_semaphore_signal(sem);
                }];
    [task resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(26 * NSEC_PER_SEC))) != 0) {
      [task cancel];
    }
    if (respErr || status != 200 || clen < 65536ULL) {
      eng_.log_msg("SAP    HEAD failed status=%ld clen=%llu err=%s",
                   static_cast<long>(status), static_cast<unsigned long long>(clen),
                   respErr.localizedDescription ? respErr.localizedDescription.UTF8String : "");
      return 0;
    }
    return clen;
  }

  NSData* http_range_once(NSURLSession* sess, NSString* urlStr, uint64_t start, uint64_t end,
                          bool send_range, NSInteger* statusOut, uint64_t* totalSizeOut) {
    if (statusOut) *statusOut = 0;
    NSURL* url = [NSURL URLWithString:urlStr];
    if (!url || !sess) return nil;
    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:30.0];
    req.HTTPMethod = @"GET";
    [req setValue:@"Mozilla/5.0" forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
    if (send_range) {
      NSString* rng = [NSString stringWithFormat:@"bytes=%llu-%llu",
                                                 static_cast<unsigned long long>(start),
                                                 static_cast<unsigned long long>(end)];
      [req setValue:rng forHTTPHeaderField:@"Range"];
    }

    __block NSData* respData = nil;
    __block NSInteger status = 0;
    __block NSError* respErr = nil;
    __block NSString* contentRange = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask* task =
        [sess dataTaskWithRequest:req
                completionHandler:^(NSData* d, NSURLResponse* r, NSError* e) {
                  respData = d;
                  respErr = e;
                  if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
                    NSHTTPURLResponse* hr = (NSHTTPURLResponse*)r;
                    status = hr.statusCode;
                    id cr = hr.allHeaderFields[@"Content-Range"];
                    if (!cr) cr = hr.allHeaderFields[@"content-range"];
                    if ([cr isKindOfClass:[NSString class]]) contentRange = (NSString*)cr;
                  }
                  dispatch_semaphore_signal(sem);
                }];
    [task resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(125 * NSEC_PER_SEC))) != 0) {
      [task cancel];
    }

    if (statusOut) *statusOut = status;
    if (totalSizeOut && contentRange) {
      const char* crs = contentRange.UTF8String;
      const char* sl = crs ? strchr(crs, '/') : nullptr;
      if (sl && sl[1] >= '0' && sl[1] <= '9') {
        *totalSizeOut = strtoull(sl + 1, nullptr, 10);
      }
    }
    if (respErr || (status != 206 && status != 200) || respData.length == 0) {
      eng_.log_msg("SAP    HTTP %s %llu-%llu failed status=%ld len=%lu err=%s",
                   send_range ? "Range" : "GET",
                   static_cast<unsigned long long>(start), static_cast<unsigned long long>(end),
                   static_cast<long>(status), static_cast<unsigned long>(respData.length),
                   respErr.localizedDescription ? respErr.localizedDescription.UTF8String : "");
      return nil;
    }
    return respData;
  }

  bool extract_from_full_apk_bytes(const uint8_t* apk, size_t apk_len) {
    if (!apk || apk_len < 65536u) return false;
    size_t tail_sz = std::min<size_t>(65557u, apk_len);
    uint32_t cd_off = 0, cd_size = 0;
    if (!rw_sap_zip_find_eocd(apk + (apk_len - tail_sz), tail_sz, &cd_off, &cd_size) ||
        static_cast<uint64_t>(cd_off) + static_cast<uint64_t>(cd_size) > apk_len) {
      eng_.log_msg("SAP    full-APK invalid ZIP EOCD (len=%zu)", apk_len);
      return false;
    }
    rw_sap_zip_entry_t core_ent{}, store_ent{};
    if (!rw_sap_zip_find_entry(apk + cd_off, cd_size, "lib/arm64-v8a/libCoreFP.so", &core_ent)) {
      eng_.log_msg("SAP    full-APK missing libCoreFP.so");
      return false;
    }
    const char* store_name = "lib/arm64-v8a/libstoreapi.so";
    if (!rw_sap_zip_find_entry(apk + cd_off, cd_size, store_name, &store_ent)) {
      store_name = "lib/arm64-v8a/libstoreservicescore.so";
      if (!rw_sap_zip_find_entry(apk + cd_off, cd_size, store_name, &store_ent)) {
        eng_.log_msg("SAP    full-APK missing libstoreapi.so/libstoreservicescore.so");
        return false;
      }
    }
    auto unpack_one = [&](const rw_sap_zip_entry_t& ent, const std::string& dst_path,
                          bool require_sap_syms, const char* label) -> bool {
      if (static_cast<uint64_t>(ent.lh_offset) + 30ULL > apk_len) return false;
      uint64_t data_off = 0;
      if (!rw_sap_zip_parse_lh_data_offset(apk + ent.lh_offset, 30u, ent.lh_offset, &data_off)) return false;
      if (data_off + ent.comp_size > apk_len) return false;
      std::vector<uint8_t> comp(apk + data_off, apk + data_off + ent.comp_size);
      std::vector<uint8_t> raw;
      if (ent.method == 0u) {
        raw.swap(comp);
      } else {
        if (!inflate_raw_deflate(comp, ent.uncomp_size, raw)) {
          eng_.log_msg("SAP    full-APK inflate failed for %s", label);
          return false;
        }
      }
      uLong actual_crc = crc32(0L, Z_NULL, 0);
      actual_crc = crc32(actual_crc, raw.data(), static_cast<uInt>(raw.size()));
      if (static_cast<uint32_t>(actual_crc) != ent.crc32) {
        eng_.log_msg("SAP    full-APK CRC32 mismatch for %s", label);
        return false;
      }
      if (!rw_sap_verify_aarch64_elf(raw.data(), raw.size(), require_sap_syms)) {
        eng_.log_msg("SAP    full-APK ELF64/SAP check failed for %s", label);
        return false;
      }
      if (!atomic_write_file(dst_path, raw)) {
        eng_.log_msg("SAP    full-APK write failed for %s errno=%d", dst_path.c_str(), errno);
        return false;
      }
      eng_.log_msg("SAP    cached %s (%zu B, full-APK fallback)", label, raw.size());
      return true;
    };
    return unpack_one(core_ent, eng_.lib_dir + "/libCoreFP.so", false, "libCoreFP.so") &&
           unpack_one(store_ent, eng_.lib_dir + "/libstoreapi.so", true, store_name);
  }

  bool fetch_range_bytes(NSURLSession* sess, uint64_t expected_total,
                         uint64_t start, uint64_t length, std::vector<uint8_t>& out) {
    out.clear();
    out.reserve(static_cast<size_t>(length));
    constexpr uint64_t kChunk = 2ULL * 1024ULL * 1024ULL;
    uint64_t got = 0;
    while (got < length) {
      uint64_t part = std::min(kChunk, length - got);
      uint64_t s = start + got;
      uint64_t e = s + part - 1;
      NSData* d = nil;
      for (int tries = 0; tries < 3 && !d; ++tries) {
        NSInteger st = 0;
        uint64_t obs_total = 0;
        d = http_range_once(sess, kApkUrl, s, e, true, &st, &obs_total);
        if (d && expected_total > 0 && obs_total > 0 && obs_total != expected_total) {
          eng_.log_msg("SAP    CDN edge total mismatch obs=%llu want=%llu",
                       static_cast<unsigned long long>(obs_total),
                       static_cast<unsigned long long>(expected_total));
          out.clear();
          return false;
        }
        if (!d && tries + 1 < 3) sleep(1);
      }
      if (!d || d.length != part) {
        eng_.log_msg("SAP    range chunk %llu+%llu got %lu B",
                     static_cast<unsigned long long>(s), static_cast<unsigned long long>(part),
                     static_cast<unsigned long>(d ? d.length : 0));
        out.clear();
        return false;
      }
      const uint8_t* p = static_cast<const uint8_t*>(d.bytes);
      out.insert(out.end(), p, p + d.length);
      got += part;
    }
    return true;
  }

  static bool inflate_raw_deflate(const std::vector<uint8_t>& src, size_t expected_uncomp,
                                  std::vector<uint8_t>& dst) {
    dst.clear();
    dst.reserve(expected_uncomp);
    z_stream zs{};
    if (inflateInit2(&zs, -15) != Z_OK) return false;
    zs.next_in = const_cast<Bytef*>(src.data());
    zs.avail_in = static_cast<uInt>(src.size());

    uint8_t chunk[65536];
    int zrc = Z_OK;
    while (zrc == Z_OK) {
      zs.next_out = chunk;
      zs.avail_out = static_cast<uInt>(sizeof(chunk));
      zrc = inflate(&zs, Z_NO_FLUSH);
      size_t produced = sizeof(chunk) - static_cast<size_t>(zs.avail_out);
      if (produced > 0u) {
        if (dst.size() + produced > expected_uncomp + 65536u) {
          inflateEnd(&zs);
          dst.clear();
          return false;
        }
        dst.insert(dst.end(), chunk, chunk + produced);
      }
    }
    inflateEnd(&zs);
    if (zrc != Z_STREAM_END || dst.size() != expected_uncomp) {
      dst.clear();
      return false;
    }
    return true;
  }

  static bool atomic_write_file(const std::string& path, const std::vector<uint8_t>& data) {
    std::string tmp = path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < data.size()) {
      ssize_t w = write(fd, data.data() + off, data.size() - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) {
        close(fd);
        unlink(tmp.c_str());
        return false;
      }
      off += static_cast<size_t>(w);
    }
    (void)fchmod(fd, 0644);
    close(fd);
    if (rename(tmp.c_str(), path.c_str()) != 0) {
      unlink(tmp.c_str());
      return false;
    }
    return true;
  }

  bool extract_one_so(NSURLSession* sess, uint64_t apk_size,
                      const rw_sap_zip_entry_t& ent, const std::string& dst_path,
                      bool require_sap_syms, const char* label) {
    std::vector<uint8_t> lh;
    if (!fetch_range_bytes(sess, apk_size, ent.lh_offset, 30u, lh)) return false;
    uint64_t data_off = 0;
    if (!rw_sap_zip_parse_lh_data_offset(lh.data(), lh.size(), ent.lh_offset, &data_off)) {
      eng_.log_msg("SAP    bad ZIP local header for %s", label);
      return false;
    }
    std::vector<uint8_t> comp;
    if (!fetch_range_bytes(sess, apk_size, data_off, ent.comp_size, comp)) return false;

    std::vector<uint8_t> raw;
    if (ent.method == 0u) {
      raw.swap(comp);
    } else {
      if (!inflate_raw_deflate(comp, ent.uncomp_size, raw)) {
        eng_.log_msg("SAP    deflate inflate failed for %s", label);
        return false;
      }
    }
    uLong actual_crc = crc32(0L, Z_NULL, 0);
    actual_crc = crc32(actual_crc, raw.data(), static_cast<uInt>(raw.size()));
    if (static_cast<uint32_t>(actual_crc) != ent.crc32) {
      eng_.log_msg("SAP    CRC32 mismatch for %s (got=0x%08x want=0x%08x)",
                   label, static_cast<unsigned>(actual_crc), static_cast<unsigned>(ent.crc32));
      return false;
    }
    if (!rw_sap_verify_aarch64_elf(raw.data(), raw.size(), require_sap_syms)) {
      eng_.log_msg("SAP    ELF64/SAP symbol verification failed for %s", label);
      return false;
    }
    if (!atomic_write_file(dst_path, raw)) {
      eng_.log_msg("SAP    failed to write %s errno=%d", dst_path.c_str(), errno);
      return false;
    }
    eng_.log_msg("SAP    cached %s (%zu B, comp=%u B)", label, raw.size(), ent.comp_size);
    return true;
  }

  bool ensure_libs_cached_locked() {
    if (libs_available()) return true;
    int64_t now = mono_ms();
    if (last_fetch_fail_ms_ > 0 && (now - last_fetch_fail_ms_) < 4000LL) {
      return false;
    }
    int64_t t0 = mono_ms();
    eng_.log_msg("SAP    extracting Apple Music arm64-v8a FairPlay engines via HTTP Range...");

    (void)mkdir("/private/var/db/unixnu-auth", 0755);
    (void)mkdir(eng_.lib_dir.c_str(), 0755);

    @autoreleasepool {
      // Single keep-alive HTTP/2 NSURLSession pins all Range requests to the same Akamai edge node.
      NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.timeoutIntervalForRequest = 30.0;
      cfg.timeoutIntervalForResource = 120.0;
      NSURLSession* sess = [NSURLSession sessionWithConfiguration:cfg];

      auto try_range_flow = [&]() -> bool {
        uint64_t apk_size = http_head_content_length(sess, kApkUrl);
        if (apk_size < 65536ULL) return false;
        eng_.log_msg("SAP    applemusic.apk HEAD size=%llu B", static_cast<unsigned long long>(apk_size));

        uint64_t tail_sz = std::min<uint64_t>(65557ULL, apk_size);
        NSInteger tst = 0;
        uint64_t tail_total = 0;
        NSData* tail_ns = http_range_once(sess, kApkUrl, apk_size - tail_sz, apk_size - 1, true, &tst, &tail_total);
        if (!tail_ns) return false;
        if (tst == 200 && tail_ns.length >= 65536u) {
          eng_.log_msg("SAP    CDN returned full APK (%lu B, HTTP 200); unpacking directly",
                       static_cast<unsigned long>(tail_ns.length));
          return extract_from_full_apk_bytes(static_cast<const uint8_t*>(tail_ns.bytes), tail_ns.length);
        }
        if (tail_ns.length != tail_sz || (tail_total > 0 && tail_total != apk_size)) {
          eng_.log_msg("SAP    tail mismatch len=%lu want=%llu total=%llu/%llu",
                       static_cast<unsigned long>(tail_ns.length),
                       static_cast<unsigned long long>(tail_sz),
                       static_cast<unsigned long long>(tail_total),
                       static_cast<unsigned long long>(apk_size));
          return false;
        }

        uint32_t cd_off = 0, cd_size = 0;
        if (!rw_sap_zip_find_eocd(static_cast<const uint8_t*>(tail_ns.bytes), tail_ns.length, &cd_off, &cd_size) ||
            static_cast<uint64_t>(cd_off) + static_cast<uint64_t>(cd_size) > apk_size ||
            cd_size > 16u * 1024u * 1024u) {
          eng_.log_msg("SAP    invalid ZIP EOCD in applemusic.apk");
          return false;
        }

        std::vector<uint8_t> cd;
        if (!fetch_range_bytes(sess, apk_size, cd_off, cd_size, cd)) return false;

        rw_sap_zip_entry_t core_ent{}, store_ent{};
        if (!rw_sap_zip_find_entry(cd.data(), cd.size(), "lib/arm64-v8a/libCoreFP.so", &core_ent)) {
          eng_.log_msg("SAP    missing lib/arm64-v8a/libCoreFP.so in APK");
          return false;
        }
        const char* store_name = "lib/arm64-v8a/libstoreapi.so";
        if (!rw_sap_zip_find_entry(cd.data(), cd.size(), store_name, &store_ent)) {
          store_name = "lib/arm64-v8a/libstoreservicescore.so";
          if (!rw_sap_zip_find_entry(cd.data(), cd.size(), store_name, &store_ent)) {
            eng_.log_msg("SAP    missing libstoreapi.so/libstoreservicescore.so in APK");
            return false;
          }
        }

        std::string core_dst = eng_.lib_dir + "/libCoreFP.so";
        std::string store_dst = eng_.lib_dir + "/libstoreapi.so";
        return extract_one_so(sess, apk_size, core_ent, core_dst, false, "libCoreFP.so") &&
               extract_one_so(sess, apk_size, store_ent, store_dst, true, store_name);
      };

      bool ok = try_range_flow();
      if (!ok) {
        // Fallback: single atomic full-APK GET guarantees self-consistent ZIP even across split CDN edges.
        eng_.log_msg("SAP    Range flow failed; falling back to single full-APK GET...");
        NSInteger fst = 0;
        NSData* full = http_range_once(sess, kApkUrl, 0, 0, false, &fst, nullptr);
        if (full && full.length >= 65536u) {
          ok = extract_from_full_apk_bytes(static_cast<const uint8_t*>(full.bytes), full.length);
        }
      }
      [sess finishTasksAndInvalidate];
      if (ok) {
        eng_.log_msg("SAP    extraction complete in %lld ms", static_cast<long long>(mono_ms() - t0));
      } else {
        last_fetch_fail_ms_ = mono_ms();
      }
      return ok;
    }
  }

  void load_or_create_hwid(FairPlayHWInfo& hw) {
    memset(&hw, 0, sizeof(hw));
    hw.idLength = 6;
    static const uint8_t kDef[6] = {0x3c, 0x22, 0xfb, 0xd4, 0xf2, 0x12};
    memcpy(hw.id, kDef, 6);

    std::string path = state_dir_ + "/sap_hwid.bin";
    FILE* f = fopen(path.c_str(), "rb");
    if (f) {
      uint8_t buf[6];
      if (fread(buf, 1, 6, f) == 6) {
        memcpy(hw.id, buf, 6);
        fclose(f);
        return;
      }
      fclose(f);
    }
    uint8_t fresh[6];
    arc4random_buf(fresh, 6);
    fresh[0] = static_cast<uint8_t>((fresh[0] & 0xfe) | 0x02);
    memcpy(hw.id, fresh, 6);
    (void)mkdir(state_dir_.c_str(), 0755);
    FILE* wf = fopen(path.c_str(), "wb");
    if (wf) {
      (void)fwrite(fresh, 1, 6, wf);
      fclose(wf);
    }
  }

  bool ensure_engine_locked() {
    if (engine_ready_) return true;
    std::string resolved_dir = resolve_lib_dir();
    if (resolved_dir.empty()) return false;
    eng_.active_lib_dir = resolved_dir;

    uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &eng_.uc);
    if (err != UC_ERR_OK) {
      eng_.log_msg("SAP    uc_open failed: %s", uc_strerror(err));
      return false;
    }
    uint64_t cpacr = (3ULL << 20);
    uc_reg_write(eng_.uc, UC_ARM64_REG_CPACR_EL1, &cpacr);
    uc_mem_map(eng_.uc, kHeapBase, static_cast<size_t>(kHeapSize), UC_PROT_READ | UC_PROT_WRITE);
    uc_mem_map(eng_.uc, kStackBase, static_cast<size_t>(kStackSize), UC_PROT_READ | UC_PROT_WRITE);
    uc_mem_map(eng_.uc, kTlsBase, static_cast<size_t>(kTlsSize), UC_PROT_READ | UC_PROT_WRITE);
    uc_mem_map(eng_.uc, kStubBase, static_cast<size_t>(kStubSize), UC_PROT_READ | UC_PROT_EXEC);
    uint64_t tpidr = kTlsBase + 0x100;
    uc_reg_write(eng_.uc, UC_ARM64_REG_TPIDR_EL0, &tpidr);
    uint32_t ret_insn = 0xd65f03c0U;
    uc_mem_write(eng_.uc, kOnceRetSentinel, &ret_insn, 4);
    uc_mem_write(eng_.uc, kRetSentinel, &ret_insn, 4);
    uc_hook_add(eng_.uc, &eng_.stub_hook, UC_HOOK_CODE, reinterpret_cast<void*>(stub_dispatcher),
                &eng_, kStubBase, kStubBase + kStubSize - 1);
    uc_hook_add(eng_.uc, &eng_.unmapped_hook, UC_HOOK_MEM_UNMAPPED,
                reinterpret_cast<void*>(unmapped_mem_hook), &eng_, 1, 0);
    eng_.init_heap();

    LoadedElf* corefp = nullptr;
    LoadedElf* storeapi = nullptr;
    if (!eng_.load_elf("libCoreFP.so", &corefp) || !eng_.load_elf("libstoreapi.so", &storeapi)) {
      return false;
    }
    for (uint64_t fn : corefp->init_funcs) eng_.call(fn);
    for (uint64_t fn : storeapi->init_funcs) eng_.call(fn);

    fn_load_ = storeapi->exports["N8jdR29h"];
    fn_init_ = storeapi->exports["cp2g1b9ro"];
    fn_exch_ = storeapi->exports["Mib5yocT"];
    fn_sign_ = storeapi->exports["Fc3vhtJDvr"];
    fn_tear_ = storeapi->exports["IPaI1oem5iL"];
    if (!fn_load_ || !fn_init_ || !fn_exch_ || !fn_sign_) {
      eng_.log_msg("SAP    missing libstoreapi.so SAP exports");
      return false;
    }

    uint64_t dir_g = eng_.alloc_cstr(eng_.active_lib_dir);
    int32_t lrc = static_cast<int32_t>(eng_.call(fn_load_, dir_g));
    eng_.gfree(dir_g);
    if (lrc != 0) {
      eng_.log_msg("SAP    FairPlayLoadLibraryWithPath(%s) failed rc=%d",
                   eng_.active_lib_dir.c_str(), lrc);
      return false;
    }

    FairPlayHWInfo hw{};
    load_or_create_hwid(hw);
    hw_g_ = eng_.gmalloc(sizeof(hw));
    if (!hw_g_) return false;
    uc_mem_write(eng_.uc, hw_g_, &hw, sizeof(hw));

    engine_ready_ = true;
    eng_.log_msg("SAP    Unicorn ARM64 SAP engine ready (dir=%s hwid=%02x%02x%02x%02x%02x%02x)",
                 eng_.active_lib_dir.c_str(),
                 hw.id[0], hw.id[1], hw.id[2], hw.id[3], hw.id[4], hw.id[5]);
    return true;
  }

  NSData* http_sync(NSString* urlStr, NSString* method, NSData* body,
                    NSString* contentType, NSInteger* codeOut) {
    if (codeOut) *codeOut = 0;
    NSURL* url = [NSURL URLWithString:urlStr];
    if (!url) return nil;
    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:15.0];
    req.HTTPMethod = method;
    [req setValue:kSapUserAgent forHTTPHeaderField:@"User-Agent"];
    if (contentType) [req setValue:contentType forHTTPHeaderField:@"Content-Type"];
    if (body) req.HTTPBody = body;

    NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 15.0;
    cfg.timeoutIntervalForResource = 20.0;
    NSURLSession* sess = [NSURLSession sessionWithConfiguration:cfg];

    __block NSData* respData = nil;
    __block NSInteger status = 0;
    __block NSError* respErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask* task =
        [sess dataTaskWithRequest:req
                completionHandler:^(NSData* d, NSURLResponse* r, NSError* e) {
                  respData = d;
                  respErr = e;
                  if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
                    status = ((NSHTTPURLResponse*)r).statusCode;
                  }
                  dispatch_semaphore_signal(sem);
                }];
    [task resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(20 * NSEC_PER_SEC))) != 0) {
      [task cancel];
    }
    [sess finishTasksAndInvalidate];

    if (codeOut) *codeOut = status;
    if (respErr || status != 200 || respData.length == 0) {
      eng_.log_msg("SAP    HTTP %s %s -> status=%ld err=%s",
                   method.UTF8String ?: "?", urlStr.UTF8String ?: "?",
                   static_cast<long>(status),
                   respErr.localizedDescription ? respErr.localizedDescription.UTF8String : "");
      return nil;
    }
    return respData;
  }

  void teardown_sap_locked() {
    if (sap_ctx_ && fn_tear_ && engine_ready_) {
      eng_.call(fn_tear_, sap_ctx_);
    }
    sap_ctx_ = 0;
    sap_established_ms_ = 0;
  }

  bool ensure_sap_session_locked() {
    if (!ensure_engine_locked()) return false;
    int64_t now = mono_ms();
    if (sap_ctx_ != 0 && (now - sap_established_ms_) < kSapSessionTtlMs) {
      return true;
    }
    teardown_sap_locked();

    int64_t t0 = mono_ms();
    if (cached_cert_.empty()) {
      NSInteger code = 0;
      NSData* raw = http_sync(kSapCertUrl1, @"GET", nil, nil, &code);
      if (!raw) raw = http_sync(kSapCertUrl2, @"GET", nil, nil, &code);
      if (!raw) return false;
      id pl = [NSPropertyListSerialization propertyListWithData:raw options:0 format:NULL error:nil];
      NSData* certData = [pl isKindOfClass:[NSDictionary class]]
                             ? ((NSDictionary*)pl)[@"sign-sap-setup-cert"]
                             : nil;
      if (![certData isKindOfClass:[NSData class]] || certData.length == 0) {
        eng_.log_msg("SAP    setupCert.plist missing sign-sap-setup-cert");
        return false;
      }
      const uint8_t* cp = static_cast<const uint8_t*>(certData.bytes);
      cached_cert_.assign(cp, cp + certData.length);
    }

    uint64_t ctx_ptr = eng_.gmalloc(8);
    uint64_t zero = 0;
    uc_mem_write(eng_.uc, ctx_ptr, &zero, 8);
    int32_t rc = static_cast<int32_t>(eng_.call(fn_init_, ctx_ptr, hw_g_));
    uint64_t ctx = 0;
    uc_mem_read(eng_.uc, ctx_ptr, &ctx, 8);
    eng_.gfree(ctx_ptr);
    if (rc != 0 || !ctx) {
      eng_.log_msg("SAP    FairPlaySAPInit failed rc=%d", rc);
      return false;
    }

    uint64_t cert_g = eng_.gmalloc(cached_cert_.size());
    uint64_t out_ptr_g = eng_.gmalloc(8);
    uint64_t out_len_g = eng_.gmalloc(4);
    uint64_t ret_val_g = eng_.gmalloc(4);
    uc_mem_write(eng_.uc, cert_g, cached_cert_.data(), cached_cert_.size());
    uc_mem_write(eng_.uc, out_ptr_g, &zero, 8);
    uc_mem_write(eng_.uc, out_len_g, &zero, 4);
    uc_mem_write(eng_.uc, ret_val_g, &zero, 4);

    rc = static_cast<int32_t>(eng_.call(fn_exch_, 200, hw_g_, ctx, cert_g, cached_cert_.size(),
                                        out_ptr_g, out_len_g, ret_val_g));
    uint64_t out1_p = 0;
    uint32_t out1_len = 0;
    int32_t rv1 = 0;
    uc_mem_read(eng_.uc, out_ptr_g, &out1_p, 8);
    uc_mem_read(eng_.uc, out_len_g, &out1_len, 4);
    uc_mem_read(eng_.uc, ret_val_g, &rv1, 4);
    eng_.gfree(cert_g);

    if (rc != 0 || !out1_p || out1_len == 0) {
      eng_.log_msg("SAP    FairPlaySAPExchange step1 failed rc=%d len=%u rv=%d", rc, out1_len, rv1);
      eng_.gfree(out_ptr_g);
      eng_.gfree(out_len_g);
      eng_.gfree(ret_val_g);
      if (fn_tear_) eng_.call(fn_tear_, ctx);
      return false;
    }
    std::vector<uint8_t> req1(out1_len);
    uc_mem_read(eng_.uc, out1_p, req1.data(), out1_len);
    eng_.gfree(out1_p);

    NSData* reqPlist = [NSPropertyListSerialization
        dataWithPropertyList:@{
          @"sign-sap-setup-buffer": [NSData dataWithBytes:req1.data() length:req1.size()]
        }
                      format:NSPropertyListXMLFormat_v1_0
                     options:0
                       error:nil];
    NSInteger code = 0;
    NSData* servRaw = http_sync(kSapSetupUrl1, @"POST", reqPlist, @"application/x-apple-plist", &code);
    if (!servRaw) servRaw = http_sync(kSapSetupUrl2, @"POST", reqPlist, @"application/x-apple-plist", &code);
    if (!servRaw) servRaw = http_sync(kSapSetupUrl3, @"POST", reqPlist, @"application/x-apple-plist", &code);

    NSData* servBuf = nil;
    if (servRaw) {
      id pl = [NSPropertyListSerialization propertyListWithData:servRaw options:0 format:NULL error:nil];
      if ([pl isKindOfClass:[NSDictionary class]]) {
        id v = ((NSDictionary*)pl)[@"sign-sap-setup-buffer"];
        if ([v isKindOfClass:[NSData class]]) servBuf = (NSData*)v;
      }
    }
    if (!servBuf || servBuf.length == 0) {
      eng_.log_msg("SAP    signSapSetup missing server buffer (status=%ld)", static_cast<long>(code));
      eng_.gfree(out_ptr_g);
      eng_.gfree(out_len_g);
      eng_.gfree(ret_val_g);
      if (fn_tear_) eng_.call(fn_tear_, ctx);
      return false;
    }

    uint64_t serv_g = eng_.gmalloc(servBuf.length);
    uc_mem_write(eng_.uc, serv_g, servBuf.bytes, servBuf.length);
    uc_mem_write(eng_.uc, out_ptr_g, &zero, 8);
    uc_mem_write(eng_.uc, out_len_g, &zero, 4);
    uc_mem_write(eng_.uc, ret_val_g, &zero, 4);
    rc = static_cast<int32_t>(eng_.call(fn_exch_, 200, hw_g_, ctx, serv_g, servBuf.length,
                                        out_ptr_g, out_len_g, ret_val_g));
    uint64_t out2_p = 0;
    int32_t rv2 = 0;
    uc_mem_read(eng_.uc, out_ptr_g, &out2_p, 8);
    uc_mem_read(eng_.uc, ret_val_g, &rv2, 4);
    eng_.gfree(serv_g);
    if (out2_p) eng_.gfree(out2_p);
    eng_.gfree(out_ptr_g);
    eng_.gfree(out_len_g);
    eng_.gfree(ret_val_g);

    if (rc != 0 || rv2 != 0) {
      eng_.log_msg("SAP    FairPlaySAPExchange step2 failed rc=%d rv=%d", rc, rv2);
      if (fn_tear_) eng_.call(fn_tear_, ctx);
      return false;
    }

    sap_ctx_ = ctx;
    sap_established_ms_ = mono_ms();
    handshake_count_++;
    eng_.log_msg("SAP    handshake #%llu OK in %lld ms (cert=%zu req=%zu serv=%lu)",
                 static_cast<unsigned long long>(handshake_count_),
                 static_cast<long long>(sap_established_ms_ - t0),
                 cached_cert_.size(), req1.size(),
                 static_cast<unsigned long>(servBuf.length));
    return true;
  }

  pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
  pthread_mutex_t fetch_mu_ = PTHREAD_MUTEX_INITIALIZER;
  GuestEngine eng_;
  std::string state_dir_ = "/private/var/db/unixnu-auth/adi";
  NacSignFn nac_sign_cb_;
  bool engine_ready_ = false;
  uint64_t fn_load_ = 0;
  uint64_t fn_init_ = 0;
  uint64_t fn_exch_ = 0;
  uint64_t fn_sign_ = 0;
  uint64_t fn_tear_ = 0;
  uint64_t hw_g_ = 0;
  uint64_t sap_ctx_ = 0;
  int64_t sap_established_ms_ = 0;
  std::vector<uint8_t> cached_cert_;
  uint64_t signed_count_ = 0;
  uint64_t handshake_count_ = 0;
  int64_t last_fetch_fail_ms_ = 0;
};

static inline bool send_all(int fd, const void* buf, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(buf);
  size_t off = 0;
  while (off < len) {
    ssize_t n = send(fd, p + off, len - off, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

static inline void send_http(int fd, int status, const char* reason,
                             const char* ctype, const void* body, size_t len) {
  char hdr[256];
  int hl = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                    "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                    status, reason, ctype, len);
  if (hl > 0) (void)send_all(fd, hdr, static_cast<size_t>(hl));
  if (body && len > 0) (void)send_all(fd, body, len);
}

struct SapClientArgs {
  RwSapService* svc;
  int fd;
};

static void* handle_sap_client(void* arg) {
  auto* ca = static_cast<SapClientArgs*>(arg);
  RwSapService* svc = ca->svc;
  int fd = ca->fd;
  delete ca;

  @autoreleasepool {
    struct timeval tv{35, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    std::vector<uint8_t> buf;
    buf.reserve(4096);
    uint8_t tmp[4096];
    size_t hdr_end = std::string::npos;
    size_t content_len = 0;

    while (buf.size() < 4u * 1024u * 1024u) {
      ssize_t r = recv(fd, tmp, sizeof(tmp), 0);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      buf.insert(buf.end(), tmp, tmp + r);
      if (hdr_end == std::string::npos && buf.size() >= 4) {
        std::string_view sv(reinterpret_cast<const char*>(buf.data()), buf.size());
        size_t pos = sv.find("\r\n\r\n");
        if (pos != std::string_view::npos) {
          hdr_end = pos + 4;
          std::string hdrs(sv.substr(0, pos));
          size_t lp = 0;
          while (lp < hdrs.size()) {
            size_t eol = hdrs.find("\r\n", lp);
            std::string line = (eol == std::string::npos) ? hdrs.substr(lp) : hdrs.substr(lp, eol - lp);
            std::string lower = line;
            for (char& c : lower) {
              if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
            }
            if (lower.rfind("content-length:", 0) == 0) {
              content_len = strtoull(line.c_str() + 15, nullptr, 10);
              if (content_len > 4u * 1024u * 1024u) {
                const char* m = "{\"error\":\"payload_too_large\"}";
                send_http(fd, 413, "Payload Too Large", "application/json", m, strlen(m));
                close(fd);
                return nullptr;
              }
            }
            if (eol == std::string::npos) break;
            lp = eol + 2;
          }
        }
      }
      if (hdr_end != std::string::npos && buf.size() >= hdr_end + content_len) break;
    }

    if (hdr_end != std::string::npos) {
      size_t rl_end = std::string_view(reinterpret_cast<const char*>(buf.data()), hdr_end).find("\r\n");
      std::string first_line(reinterpret_cast<const char*>(buf.data()),
                             rl_end == std::string::npos ? 0 : rl_end);
      size_t sp1 = first_line.find(' ');
      size_t sp2 = (sp1 != std::string::npos) ? first_line.find(' ', sp1 + 1) : std::string::npos;
      if (sp1 == std::string::npos || sp2 == std::string::npos) {
        const char* m = "{\"error\":\"bad_request\"}";
        send_http(fd, 400, "Bad Request", "application/json", m, strlen(m));
      } else {
        std::string method = first_line.substr(0, sp1);
        std::string target = first_line.substr(sp1 + 1, sp2 - sp1 - 1);
        std::string path = target.substr(0, target.find('?'));
        const uint8_t* bptr = (buf.size() > hdr_end) ? (buf.data() + hdr_end) : nullptr;
        size_t blen = (buf.size() > hdr_end) ? (buf.size() - hdr_end) : 0;
        if (content_len > 0 && blen > content_len) blen = content_len;

        if (method == "GET" && path == "/health") {
          std::string h = svc->build_health_json();
          send_http(fd, 200, "OK", "application/json", h.data(), h.size());
        } else if (method == "GET" && (path == "/absinthe-healthz" || path == "/healthz")) {
          bool mescal_ok = svc->libs_available();
          char jb[192];
          int n = snprintf(jb, sizeof(jb),
                           "{\"status\":\"ok\",\"engine\":\"unixnu-nacd-sap\",\"mescal\":%s}",
                           mescal_ok ? "true" : "false");
          send_http(fd, 200, "OK", "application/json", jb, static_cast<size_t>(n));
        } else if (path == "/sign" || path == "/mescal-sign" || path == "/mescal") {
          if (method != "POST") {
            const char* m = "{\"error\":\"method_not_allowed\"}";
            send_http(fd, 405, "Method Not Allowed", "application/json", m, strlen(m));
          } else {
            std::vector<uint8_t> sig;
            if (svc->sign_bytes(bptr, blen, sig) && !sig.empty()) {
              send_http(fd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
            } else {
              const char* m = "{\"error\":\"sap_sign_failed\"}";
              send_http(fd, 503, "Service Unavailable", "application/json", m, strlen(m));
            }
          }
        } else if (path == "/absinthe-sign" || path == "/absinthe") {
          if (method != "POST") {
            const char* m = "{\"error\":\"method_not_allowed\"}";
            send_http(fd, 405, "Method Not Allowed", "application/json", m, strlen(m));
          } else {
            std::vector<uint8_t> sig;
            std::string err;
            if (svc->nac_sign_forward(bptr, blen, sig, &err) && !sig.empty()) {
              send_http(fd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
            } else {
              const char* m = "{\"error\":\"nac_sign_failed\"}";
              send_http(fd, 503, "Service Unavailable", "application/json", m, strlen(m));
            }
          }
        } else {
          const char* m = "{\"error\":\"not_found\"}";
          send_http(fd, 404, "Not Found", "application/json", m, strlen(m));
        }
      }
    }
    close(fd);
  }
  return nullptr;
}

struct SapServerArgs {
  RwSapService* svc;
  std::atomic<bool>* stop_flag;
  LogFn log_cb;
  uint16_t port;
};

static void* sap_server_thread(void* arg) {
  auto* sa_arg = static_cast<SapServerArgs*>(arg);
  RwSapService* svc = sa_arg->svc;
  std::atomic<bool>* stop_flag = sa_arg->stop_flag;
  LogFn log_cb = sa_arg->log_cb;
  uint16_t port = sa_arg->port;
  delete sa_arg;

  int lfd = socket(AF_INET, SOCK_STREAM, 0);
  if (lfd < 0) {
    if (log_cb) log_cb("SAP    socket() failed");
    return nullptr;
  }
  int one = 1;
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  (void)fcntl(lfd, F_SETFD, FD_CLOEXEC);

  struct sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_port = htons(port);
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(lfd, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) != 0 ||
      listen(lfd, 16) != 0) {
    char msg[128];
    snprintf(msg, sizeof(msg), "SAP    bind/listen 127.0.0.1:%u failed errno=%d",
             static_cast<unsigned>(port), errno);
    if (log_cb) log_cb(msg);
    close(lfd);
    return nullptr;
  }
  {
    char msg[160];
    snprintf(msg, sizeof(msg), "SAP    listening on http://127.0.0.1:%u (libs_cached=%d)",
             static_cast<unsigned>(port), svc->libs_available() ? 1 : 0);
    if (log_cb) log_cb(msg);
  }

  while (!stop_flag->load()) {
    struct pollfd pfd{lfd, POLLIN, 0};
    int pr = poll(&pfd, 1, 1000);
    if (pr <= 0) continue;
    int cfd = accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      usleep(50000);
      continue;
    }
    (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
    int nosig = 1;
    setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    auto* ca = new SapClientArgs{svc, cfd};
    pthread_t th;
    if (pthread_create(&th, nullptr, handle_sap_client, ca) == 0) {
      pthread_detach(th);
    } else {
      delete ca;
      close(cfd);
    }
  }
  close(lfd);
  return nullptr;
}

static inline void start_sap_server(RwSapService* svc, std::atomic<bool>* stop_flag,
                                    LogFn log_cb, uint16_t port = 8099) {
  auto* args = new SapServerArgs{svc, stop_flag, std::move(log_cb), port};
  pthread_t th;
  if (pthread_create(&th, nullptr, sap_server_thread, args) == 0) {
    pthread_detach(th);
  } else {
    delete args;
  }
}

}  // namespace rw_sap

#endif  // !RW_SAP_PURE_PARSERS_ONLY
#endif  // RW_SAP_ENGINE_H
