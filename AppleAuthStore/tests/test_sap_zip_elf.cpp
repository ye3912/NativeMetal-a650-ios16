// Host ASan+UBSan unit tests for rw_sap_engine.h ZIP EOCD/CD/LH & ELF64-AArch64 parsers.
#define RW_SAP_PURE_PARSERS_ONLY 1
#include "../nacd/rw_sap_engine.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

static void put16(std::vector<uint8_t>& v, size_t off, uint16_t val) {
  v[off] = static_cast<uint8_t>(val & 0xffu);
  v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xffu);
}

static void put32(std::vector<uint8_t>& v, size_t off, uint32_t val) {
  v[off] = static_cast<uint8_t>(val & 0xffu);
  v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xffu);
  v[off + 2] = static_cast<uint8_t>((val >> 16) & 0xffu);
  v[off + 3] = static_cast<uint8_t>((val >> 24) & 0xffu);
}

static void put64(std::vector<uint8_t>& v, size_t off, uint64_t val) {
  put32(v, off, static_cast<uint32_t>(val & 0xffffffffULL));
  put32(v, off + 4, static_cast<uint32_t>(val >> 32));
}

static void test_zip_eocd_and_cd() {
  // 1. EOCD with 5-byte comment
  std::vector<uint8_t> tail(64, 0);
  size_t epos = 64 - 22 - 5;
  tail[epos] = 0x50; tail[epos + 1] = 0x4b; tail[epos + 2] = 0x05; tail[epos + 3] = 0x06;
  put32(tail, epos + 12, 0x1234u);
  put32(tail, epos + 16, 0x567800u);
  put16(tail, epos + 20, 5u);
  uint32_t off = 0, sz = 0;
  assert(rw_sap_zip_find_eocd(tail.data(), tail.size(), &off, &sz));
  assert(off == 0x567800u && sz == 0x1234u);

  // Truncated / bogus
  assert(!rw_sap_zip_find_eocd(tail.data(), 10, &off, &sz));
  tail[epos + 20] = 99;
  assert(!rw_sap_zip_find_eocd(tail.data(), tail.size(), &off, &sz));

  // 2. Central directory with 2 entries
  auto make_cd_entry = [](const char* name, uint16_t method, uint32_t crc,
                          uint32_t csz, uint32_t usz, uint32_t lhoff) {
    size_t nlen = strlen(name);
    std::vector<uint8_t> e(46 + nlen + 4, 0);
    e[0] = 0x50; e[1] = 0x4b; e[2] = 0x01; e[3] = 0x02;
    put16(e, 10, method);
    put32(e, 16, crc);
    put32(e, 20, csz);
    put32(e, 24, usz);
    put16(e, 28, static_cast<uint16_t>(nlen));
    put16(e, 30, 4u); // 4-byte extra
    put32(e, 42, lhoff);
    memcpy(e.data() + 46, name, nlen);
    return e;
  };
  auto e1 = make_cd_entry("lib/arm64-v8a/libCoreFP.so", 8, 0xdeadbeefu, 6000000u, 8000000u, 1000u);
  auto e2 = make_cd_entry("lib/arm64-v8a/libstoreservicescore.so", 8, 0x11223344u, 900000u, 2300000u, 7000000u);
  std::vector<uint8_t> cd;
  cd.insert(cd.end(), e1.begin(), e1.end());
  cd.insert(cd.end(), e2.begin(), e2.end());

  rw_sap_zip_entry_t ent{};
  assert(rw_sap_zip_find_entry(cd.data(), cd.size(), "lib/arm64-v8a/libCoreFP.so", &ent));
  assert(ent.crc32 == 0xdeadbeefu && ent.comp_size == 6000000u && ent.lh_offset == 1000u);
  assert(rw_sap_zip_find_entry(cd.data(), cd.size(), "lib/arm64-v8a/libstoreservicescore.so", &ent));
  assert(ent.crc32 == 0x11223344u && ent.uncomp_size == 2300000u && ent.lh_offset == 7000000u);
  assert(!rw_sap_zip_find_entry(cd.data(), cd.size(), "lib/arm64-v8a/libstoreapi.so", &ent));

  // 3. Local header offset
  std::vector<uint8_t> lh(30, 0);
  lh[0] = 0x50; lh[1] = 0x4b; lh[2] = 0x03; lh[3] = 0x04;
  put16(lh, 26, 26u);
  put16(lh, 28, 12u);
  uint64_t doff = 0;
  assert(rw_sap_zip_parse_lh_data_offset(lh.data(), lh.size(), 1000u, &doff));
  assert(doff == 1000u + 30u + 26u + 12u);
  lh[0] = 0;
  assert(!rw_sap_zip_parse_lh_data_offset(lh.data(), lh.size(), 1000u, &doff));
}

static std::vector<uint8_t> make_synthetic_elf(uint16_t machine, bool include_all_5) {
  // Layout: [0..64) ehdr, [64..256) dynstr, [256..448) dynsym (8*24=192), [448..640) 3 shdrs
  std::vector<uint8_t> img(640, 0);
  img[0] = 0x7f; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
  img[4] = 2; img[5] = 1;
  put16(img, 18, machine);
  put64(img, 40, 448u); // e_shoff
  put16(img, 58, 64u);  // e_shentsize
  put16(img, 60, 3u);   // e_shnum

  const char* syms[5] = {"N8jdR29h", "cp2g1b9ro", "Mib5yocT", "Fc3vhtJDvr", "IPaI1oem5iL"};
  size_t str_pos = 1; // index 0 is '\0'
  size_t sym_idx = 1;
  int limit = include_all_5 ? 5 : 4;
  for (int i = 0; i < limit; ++i) {
    size_t n = strlen(syms[i]);
    memcpy(img.data() + 64 + str_pos, syms[i], n + 1);
    size_t soff = 256 + sym_idx * 24;
    put32(img, soff + 0, static_cast<uint32_t>(str_pos));
    put16(img, soff + 6, 1u); // defined in section 1
    put64(img, soff + 8, 0x1000u + static_cast<uint64_t>(i * 0x10));
    str_pos += n + 1;
    sym_idx++;
  }

  // shdr[1]: SHT_DYNSYM (type 11, link=2)
  size_t sh1 = 448 + 64;
  put32(img, sh1 + 4, 11u);
  put64(img, sh1 + 24, 256u);
  put64(img, sh1 + 32, 192u);
  put32(img, sh1 + 40, 2u);
  put64(img, sh1 + 56, 24u);

  // shdr[2]: SHT_STRTAB (type 3)
  size_t sh2 = 448 + 128;
  put32(img, sh2 + 4, 3u);
  put64(img, sh2 + 24, 64u);
  put64(img, sh2 + 32, 192u);
  return img;
}

static void test_elf_verifier() {
  auto ok = make_synthetic_elf(183u, true);
  assert(rw_sap_verify_aarch64_elf(ok.data(), ok.size(), false));
  assert(rw_sap_verify_aarch64_elf(ok.data(), ok.size(), true));

  auto miss = make_synthetic_elf(183u, false);
  assert(rw_sap_verify_aarch64_elf(miss.data(), miss.size(), false));
  assert(!rw_sap_verify_aarch64_elf(miss.data(), miss.size(), true));

  auto x86 = make_synthetic_elf(62u, true);
  assert(!rw_sap_verify_aarch64_elf(x86.data(), x86.size(), false));

  assert(!rw_sap_verify_aarch64_elf(ok.data(), 32u, true));
}

int main() {
  test_zip_eocd_and_cd();
  test_elf_verifier();
  printf("PASS: test_sap_zip_elf\n");
  return 0;
}
