#include "elf_arm64_inspect.hpp"
#include "sf_fod_patcher_lib.hpp"

#include <cassert>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static void WriteU16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

static void WriteU32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

static void WriteU64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

static std::vector<uint8_t> MakeMinimalElf64() {
  std::vector<uint8_t> elf(0x2000, 0);
  elf[0] = 0x7f;
  elf[1] = 'E';
  elf[2] = 'L';
  elf[3] = 'F';
  elf[4] = 2;  // ELF64
  elf[5] = 1;  // LE
  WriteU64(elf, 32, 64);   // e_phoff
  WriteU16(elf, 54, 56);   // e_phentsize
  WriteU16(elf, 56, 1);    // e_phnum

  WriteU32(elf, 64, 1);       // p_type = PT_LOAD
  WriteU32(elf, 68, 5);       // p_flags = PF_R | PF_X
  WriteU64(elf, 72, 0);       // p_offset
  WriteU64(elf, 80, 0x10000); // p_vaddr
  WriteU64(elf, 96, 0x2000);  // p_filesz
  return elf;
}

static std::vector<uint8_t> MakeVendorHwcElf64(const std::string& sym_name,
                                                const std::vector<uint32_t>& fn_insns,
                                                const std::vector<uint32_t>& callee_insns = {}) {
  // Layout inside 0x3000 PT_LOAD (vaddr 0x10000..0x13000):
  //  0x400: sym_name function
  //  0x600: callee function
  //  0x1000: .dynstr ("\0" + sym_name + "\0")
  //  0x1200: .dynsym (null sym + sym)
  //  0x1400: .shstrtab ("\0.shstrtab\0.dynstr\0.dynsym\0")
  //  0x1800: 4 Elf64_Shdr entries (NULL, .shstrtab, .dynstr, .dynsym)
  std::vector<uint8_t> elf(0x3000, 0);
  elf[0] = 0x7f;
  elf[1] = 'E';
  elf[2] = 'L';
  elf[3] = 'F';
  elf[4] = 2;
  elf[5] = 1;
  WriteU64(elf, 32, 64);      // e_phoff
  WriteU64(elf, 40, 0x1800);  // e_shoff
  WriteU16(elf, 54, 56);      // e_phentsize
  WriteU16(elf, 56, 1);       // e_phnum
  WriteU16(elf, 58, 64);      // e_shentsize
  WriteU16(elf, 60, 4);       // e_shnum
  WriteU16(elf, 62, 1);       // e_shstrndx = 1

  WriteU32(elf, 64, 1);       // PT_LOAD
  WriteU32(elf, 68, 5);       // PF_R | PF_X
  WriteU64(elf, 72, 0);       // p_offset
  WriteU64(elf, 80, 0x10000); // p_vaddr
  WriteU64(elf, 96, 0x3000);  // p_filesz

  for (size_t i = 0; i < fn_insns.size(); ++i) {
    WriteU32(elf, 0x400 + i * 4, fn_insns[i]);
  }
  for (size_t i = 0; i < callee_insns.size(); ++i) {
    WriteU32(elf, 0x600 + i * 4, callee_insns[i]);
  }

  // .dynstr at 0x1000
  std::memcpy(elf.data() + 0x1001, sym_name.data(), sym_name.size());

  // .dynsym at 0x1200 (2 * 24 bytes)
  WriteU32(elf, 0x1200 + 24, 1);                      // st_name = 1
  elf[0x1200 + 24 + 4] = 0x12;                        // STB_GLOBAL | STT_FUNC
  WriteU16(elf, 0x1200 + 24 + 6, 1);                  // st_shndx != 0
  WriteU64(elf, 0x1200 + 24 + 8, 0x10400);            // st_value
  WriteU64(elf, 0x1200 + 24 + 16, fn_insns.size() * 4);  // st_size

  // .shstrtab at 0x1400
  const char shstrs[] = "\0.shstrtab\0.dynstr\0.dynsym\0";
  std::memcpy(elf.data() + 0x1400, shstrs, sizeof(shstrs));
  // Offsets: .shstrtab=1, .dynstr=11, .dynsym=19

  auto write_shdr = [&](size_t idx, uint32_t sh_name, uint32_t sh_type,
                        uint64_t sh_addr, uint64_t sh_off, uint64_t sh_size,
                        uint32_t sh_link, uint64_t sh_entsize) {
    size_t b = 0x1800 + idx * 64;
    WriteU32(elf, b + 0, sh_name);
    WriteU32(elf, b + 4, sh_type);
    WriteU64(elf, b + 16, sh_addr);
    WriteU64(elf, b + 24, sh_off);
    WriteU64(elf, b + 32, sh_size);
    WriteU32(elf, b + 40, sh_link);
    WriteU64(elf, b + 56, sh_entsize);
  };
  write_shdr(0, 0, 0, 0, 0, 0, 0, 0);
  write_shdr(1, 1, 3, 0x11400, 0x1400, sizeof(shstrs), 0, 0);
  write_shdr(2, 11, 3, 0x11000, 0x1000, sym_name.size() + 2, 0, 0);
  write_shdr(3, 19, 11, 0x11200, 0x1200, 48, 2, 24);
  return elf;
}

static void TestInspectorBasics() {
  auto elf = MakeMinimalElf64();
  const char* s = "SurfaceView[UdfpsControllerOverlay](BLAST)";
  std::memcpy(elf.data() + 0x1200, s, std::strlen(s) + 1);

  // ADRP X1, 0x11000 (+1 page = 0xB0000001)
  WriteU32(elf, 0x400, 0xB0000001U);
  // ADD X1, X1, #0x200 (0x91080021)
  WriteU32(elf, 0x404, 0x91080021U);
  // MOVZ W8, #0x33
  WriteU32(elf, 0x408, 0x52800668U);
  // MOVK W8, #0x4100, LSL #16
  WriteU32(elf, 0x40C, 0x72A82008U);
  // CMP X0, #42
  WriteU32(elf, 0x410, 0xF100A81FU);

  std::vector<sf_inspect::Segment> segs;
  std::vector<sf_inspect::Section> secs;
  assert(sf_inspect::ParseElf64(elf, segs, secs));
  assert(segs.size() == 1);

  auto strs = sf_inspect::FindStrings(elf, segs, {s});
  assert(strs.size() == 1);
  assert(strs[0].vaddr == 0x11200);

  auto xrefs = sf_inspect::ScanCodeXrefs(elf, segs, strs);
  assert(xrefs.size() == 2);
  assert(xrefs[0].kind == "STR_XREF");
  assert(xrefs[0].pc == 0x10400);
  assert(xrefs[1].kind == "MOVK_4100");
  assert(xrefs[1].pc == 0x1040C);

  std::map<uint64_t, std::string> plt;
  std::string d0 = sf_inspect::DescribeInsn(elf, segs, plt, 0x10400, 0xB0000001U, 0x91080021U);
  assert(d0.find("ADRP X1") != std::string::npos);
  assert(d0.find("SurfaceView[UdfpsControllerOverlay](BLAST)") != std::string::npos);

  std::string d1 = sf_inspect::DescribeInsn(elf, segs, plt, 0x10410, 0xF100A81FU, 0);
  assert(d1.find("CMP X0, #42") != std::string::npos);

  std::string d_add32 = sf_inspect::DescribeInsn(elf, segs, plt, 0x539298, 0x1100bac8U, 0);
  assert(d_add32.find("ADD W8, W22, #0x2e") != std::string::npos);

  std::string d_csel = sf_inspect::DescribeInsn(elf, segs, plt, 0x5392a0, 0x1a880321U, 0);
  assert(d_csel.find("CSEL W1, W25, W8, EQ") != std::string::npos);

  std::string d_and = sf_inspect::DescribeInsn(elf, segs, plt, 0x50e54, 0x12027821U, 0);
  assert(d_and.find("AND W1, W1, #0xdfffffff") != std::string::npos);

  std::string d_orr = sf_inspect::DescribeInsn(elf, segs, plt, 0x50e64, 0x321a0108U, 0);
  assert(d_orr.find("ORR W8, W8, #0x40") != std::string::npos);
}

static void TestBlastTruncationWithLeadingSpace() {
  auto elf = MakeMinimalElf64();
  const char* s = " SurfaceView[UdfpsControllerOverlay](BLAST)";
  std::memcpy(elf.data() + 0x1200, s, std::strlen(s) + 1);

  WriteU32(elf, 0x400, 0xB0000001U);
  WriteU32(elf, 0x404, 0x91080021U);
  WriteU32(elf, 0x408, 0x52800562U);  // MOVZ W2, #43

  std::ostringstream log;
  auto status = sf_patcher::PatchSurfaceFlingerBuffer(elf, log);
  assert(status == sf_patcher::PatchStatus::kPatched);
  std::string patched_str(reinterpret_cast<const char*>(elf.data() + 0x1200));
  assert(patched_str == " SurfaceView[UdfpsControllerOverlay]");
  uint32_t movz_after = sf_inspect::ReadU32(elf, 0x408);
  assert(movz_after == (0x52800002U | (36U << 5)));
  assert(log.str().find("PATCH_STR") != std::string::npos);
  assert(log.str().find("PATCH_MOVZ") != std::string::npos);
}

static void TestStubReplacementForUdfpsExtension() {
  auto elf = MakeMinimalElf64();
  const char* s_dim = "Dim Layer for UDFPS";
  const char* s_ctrl = "UdfpsControllerOverlay";
  std::memcpy(elf.data() + 0x1200, s_dim, std::strlen(s_dim) + 1);
  std::memcpy(elf.data() + 0x1240, s_ctrl, std::strlen(s_ctrl) + 1);

  WriteU32(elf, 0x800, 0xD65F03C0U);  // RET

  WriteU32(elf, 0x400, 0xB0000001U);
  WriteU32(elf, 0x404, 0x91080021U);
  WriteU32(elf, 0x408, 0x2A1403E0U);  // MOV W0, W20
  WriteU32(elf, 0x40C, 0x940000FDU);  // BL 0x10800
  WriteU32(elf, 0x410, 0xB9001260U);  // STR W0, [X19, #0x10]

  WriteU32(elf, 0x500, 0xB0000001U);
  WriteU32(elf, 0x504, 0x91090021U);
  WriteU32(elf, 0x508, 0x52800021U);  // MOV W1, #1
  WriteU32(elf, 0x50C, 0x940000BDU);  // BL 0x10800
  WriteU32(elf, 0x510, 0x2A0003F5U);  // MOV W21, W0

  std::ostringstream log;
  auto status = sf_patcher::PatchSurfaceFlingerBuffer(elf, log);
  assert(status == sf_patcher::PatchStatus::kPatched);

  assert(sf_inspect::ReadU32(elf, 0x408) == 0x52800620U);
  assert(sf_inspect::ReadU32(elf, 0x40C) == 0x72A82000U);
  assert(sf_inspect::ReadU32(elf, 0x508) == 0x52800660U);
  assert(sf_inspect::ReadU32(elf, 0x50C) == 0x72A82000U);
  assert(sf_inspect::ReadU32(elf, 0x800) == 0xD65F03C0U);
}

static void TestVendorHwcInspectionAndZOrderAlignment() {
  // 1) Vendor HWC with SetLayerZOrder calling callee checking 0x41000031 & 0x41000032
  auto hwc = MakeVendorHwcElf64(
      "_ZN3sdm10HWCDisplay14SetLayerZOrderEmj",
      {0x94000080U, 0xD65F03C0U},
      {0x52800628U, 0x72A82008U, 0x52800649U, 0x72A82009U, 0xD65F03C0U});

  std::ostringstream v_log;
  auto vinfo = sf_patcher::InspectVendorBuffer(hwc, "hwcomposer.qcom.so", v_log, true);
  assert(vinfo.inspected);
  assert(!vinfo.requires_bit29_flag);
  assert(vinfo.set_layer_zorder_4100_consts.size() == 2);
  assert(vinfo.recommended_pressed_zorder == 0x41000032U);
  assert(v_log.str().find("VENDOR_CALLEE") != std::string::npos);

  // 2) Vendor HWC expecting 0x20000031 via ADD after MOVK
  auto hwc2 = MakeVendorHwcElf64(
      "_ZN3sdm8HWCLayer14SetLayerZOrderEj",
      {0x528000A8U, 0x72A40008U, 0x1100B108U, 0xD65F03C0U});
  std::ostringstream v_log2;
  auto vinfo2 = sf_patcher::InspectVendorBuffer(hwc2, "hwcomposer2", v_log2, false);
  assert(vinfo2.recommended_pressed_zorder == 0x20000031U);

  // 2b) Exact Xiaomi tucana HWCLayer::SetLayerZOrderEj checking bit 29 (TBZ W1, #29 + AND #0xdfffffff)
  auto hwc_tucana = MakeVendorHwcElf64(
      "_ZN3sdm8HWCLayer14SetLayerZOrderEj",
      {0xB9400808U, 0x6B01011FU, 0x54000120U, 0x36E80081U,
       0x52800028U, 0x12027821U, 0x39020808U, 0xD65F03C0U});
  std::ostringstream v_log3;
  auto vinfo_tucana = sf_patcher::InspectVendorBuffer(hwc_tucana, "hwc_tucana", v_log3, false);
  assert(vinfo_tucana.requires_bit29_flag);
  assert(vinfo_tucana.recommended_zorder_mask == 0x20000000U);
  assert(vinfo_tucana.recommended_pressed_zorder == 0x61000033U);

  // 3) Lunaris SurfaceFlinger pattern: already truncated string, W22 = 0x41000005, ADD W8, W22, #0x2e (0x41000033)
  auto sf = MakeMinimalElf64();
  const char* s = " SurfaceView[UdfpsControllerOverlay]";
  std::memcpy(sf.data() + 0x1200, s, std::strlen(s) + 1);
  WriteU32(sf, 0x400, 0x528000B6U);  // MOVZ W22, #5
  WriteU32(sf, 0x404, 0x72A82016U);  // MOVK W22, #0x4100, LSL #16
  WriteU32(sf, 0x410, 0xB0000001U);
  WriteU32(sf, 0x414, 0x91080021U);
  WriteU32(sf, 0x418, 0xD503201FU);
  WriteU32(sf, 0x41C, 0x1100BAC8U);  // ADD W8, W22, #0x2e
  WriteU32(sf, 0x420, 0xF100001FU);
  WriteU32(sf, 0x424, 0x1A880321U);  // CSEL W1, W25, W8, EQ

  // 3a) When HWC already matches 0x41000033 & no bit29 -> kAlreadyApplied
  {
    auto sf_copy = sf;
    std::ostringstream log;
    auto st = sf_patcher::PatchSurfaceFlingerBuffer(sf_copy, log, 0x41000033U, 0);
    assert(st == sf_patcher::PatchStatus::kAlreadyApplied);
    assert(log.str().find("already_applied=1") != std::string::npos);
  }

  // 3b) When HWC expects 0x41000032 -> ADD W8, W22, #0x2d (0x1100b6c8)
  {
    auto sf_copy = sf;
    std::ostringstream log;
    auto st = sf_patcher::PatchSurfaceFlingerBuffer(sf_copy, log, vinfo.recommended_pressed_zorder, 0);
    assert(st == sf_patcher::PatchStatus::kPatched);
    assert(sf_inspect::ReadU32(sf_copy, 0x41C) == 0x1100B6C8U);
    assert(log.str().find("PATCH_ZORDER") != std::string::npos);
  }

  // 3c) When HWC expects tucana bit29 (0x61000033) -> surgical MOVK W22, #0x6100 (0x72ac2016), ADD & MOVZ preserved!
  {
    auto sf_copy = sf;
    std::ostringstream log;
    auto st = sf_patcher::PatchSurfaceFlingerBuffer(
        sf_copy, log, vinfo_tucana.recommended_pressed_zorder, vinfo_tucana.recommended_zorder_mask);
    assert(st == sf_patcher::PatchStatus::kPatched);
    assert(sf_inspect::ReadU32(sf_copy, 0x400) == 0x528000B6U);
    assert(sf_inspect::ReadU32(sf_copy, 0x404) == 0x72AC2016U);
    assert(sf_inspect::ReadU32(sf_copy, 0x41C) == 0x1100BAC8U);
    assert(log.str().find("PATCH_ZORDER") != std::string::npos);

    // Re-running on already-patched binary returns kAlreadyApplied
    std::ostringstream log_rerun;
    auto st2 = sf_patcher::PatchSurfaceFlingerBuffer(
        sf_copy, log_rerun, vinfo_tucana.recommended_pressed_zorder,
        vinfo_tucana.recommended_zorder_mask);
    assert(st2 == sf_patcher::PatchStatus::kAlreadyApplied);
  }

  // 3d) When HWC expects 0x20000031 -> updates MOVK #0x2000 + ADD #0x2c
  {
    auto sf_copy = sf;
    std::ostringstream log;
    auto st = sf_patcher::PatchSurfaceFlingerBuffer(sf_copy, log, vinfo2.recommended_pressed_zorder, 0);
    assert(st == sf_patcher::PatchStatus::kPatched);
    assert(sf_inspect::ReadU32(sf_copy, 0x404) == 0x72A40016U);
    assert(sf_inspect::ReadU32(sf_copy, 0x41C) == 0x1100B2C8U);  // 0x20000005 + 0x2c = 0x20000031
  }
}

static void TestNoMatchStillDumpsXrefs() {
  auto elf = MakeMinimalElf64();
  const char* s = "UdfpsControllerOverlay";
  std::memcpy(elf.data() + 0x1200, s, std::strlen(s) + 1);
  WriteU32(elf, 0x400, 0xB0000001U);
  WriteU32(elf, 0x404, 0x91080021U);

  std::ostringstream log;
  auto status = sf_patcher::PatchSurfaceFlingerBuffer(elf, log);
  assert(status == sf_patcher::PatchStatus::kNoMatch);
  assert(log.str().find("STR_FULL") != std::string::npos);
  assert(log.str().find("STR_XREF") != std::string::npos);
  assert(log.str().find("HEX[") != std::string::npos);
}

int main() {
  TestInspectorBasics();
  TestBlastTruncationWithLeadingSpace();
  TestStubReplacementForUdfpsExtension();
  TestVendorHwcInspectionAndZOrderAlignment();
  TestNoMatchStillDumpsXrefs();
  std::cout << "All sf_fod_inspect & sf_fod_patcher unit tests passed.\n";
  return 0;
}
