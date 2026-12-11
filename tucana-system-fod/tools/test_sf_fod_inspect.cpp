#include "elf_arm64_inspect.hpp"
#include "sf_fod_patcher_lib.hpp"

#include <cassert>
#include <cstring>
#include <iostream>
#include <sstream>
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
}

static void TestBlastTruncationWithLeadingSpace() {
  auto elf = MakeMinimalElf64();
  const char* s = " SurfaceView[UdfpsControllerOverlay](BLAST)";
  std::memcpy(elf.data() + 0x1200, s, std::strlen(s) + 1);

  // ADRP X1, 0x11000 ; ADD X1, X1, #0x200
  WriteU32(elf, 0x400, 0xB0000001U);
  WriteU32(elf, 0x404, 0x91080021U);
  // MOVZ W2, #43 (0x52800002 | (43 << 5) = 0x52800562)
  WriteU32(elf, 0x408, 0x52800562U);

  std::ostringstream log;
  auto status = sf_patcher::PatchSurfaceFlingerBuffer(elf, log);
  assert(status == sf_patcher::PatchStatus::kPatched);
  std::string patched_str(reinterpret_cast<const char*>(elf.data() + 0x1200));
  assert(patched_str == " SurfaceView[UdfpsControllerOverlay]");
  // Verify MOVZ W2, #43 -> #36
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

  // Stub function at 0x800 (va=0x10800): RET
  WriteU32(elf, 0x800, 0xD65F03C0U);

  // Caller 1 at 0x400 (Dim Layer for UDFPS):
  //   0x400: ADRP X1, 0x11000
  //   0x404: ADD X1, X1, #0x200
  //   0x408: MOV W0, W20          (0x2A1403E0)
  //   0x40C: BL 0x10800           (delta = +0x3F4 bytes = +0xFD insns -> 0x940000FD)
  //   0x410: STR W0, [X19, #0x10] (0xB9001260)
  WriteU32(elf, 0x400, 0xB0000001U);
  WriteU32(elf, 0x404, 0x91080021U);
  WriteU32(elf, 0x408, 0x2A1403E0U);
  WriteU32(elf, 0x40C, 0x940000FDU);
  WriteU32(elf, 0x410, 0xB9001260U);

  // Caller 2 at 0x500 (UdfpsControllerOverlay):
  //   0x500: ADRP X1, 0x11000
  //   0x504: ADD X1, X1, #0x240
  //   0x508: MOV W1, #1           (0x52800021)
  //   0x50C: BL 0x10800           (delta = +0x2F4 bytes = +0xBD insns -> 0x940000BD)
  //   0x510: MOV W21, W0          (0x2A0003F5)
  WriteU32(elf, 0x500, 0xB0000001U);
  WriteU32(elf, 0x504, 0x91090021U);
  WriteU32(elf, 0x508, 0x52800021U);
  WriteU32(elf, 0x50C, 0x940000BDU);
  WriteU32(elf, 0x510, 0x2A0003F5U);

  std::ostringstream log;
  auto status = sf_patcher::PatchSurfaceFlingerBuffer(elf, log);
  assert(status == sf_patcher::PatchStatus::kPatched);

  // Caller 1 -> MOVZ W0, #0x31 ; MOVK W0, #0x4100, LSL #16
  assert(sf_inspect::ReadU32(elf, 0x408) == 0x52800620U);
  assert(sf_inspect::ReadU32(elf, 0x40C) == 0x72A82000U);
  // Caller 2 -> MOVZ W0, #0x33 ; MOVK W0, #0x4100, LSL #16
  assert(sf_inspect::ReadU32(elf, 0x508) == 0x52800660U);
  assert(sf_inspect::ReadU32(elf, 0x50C) == 0x72A82000U);
  // Stub itself remains untouched (safe for ICF!)
  assert(sf_inspect::ReadU32(elf, 0x800) == 0xD65F03C0U);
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
  TestNoMatchStillDumpsXrefs();
  std::cout << "All sf_fod_inspect & sf_fod_patcher unit tests passed.\n";
  return 0;
}
