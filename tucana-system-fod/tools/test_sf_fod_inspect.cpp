#include "elf_arm64_inspect.hpp"

#include <cassert>
#include <cstring>
#include <iostream>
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

int main() {
  // Build a minimal 8KB ELF64 binary with one RX PT_LOAD (0x0..0x2000)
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

  // PT_LOAD at off=64
  WriteU32(elf, 64, 1);       // p_type = PT_LOAD
  WriteU32(elf, 68, 5);       // p_flags = PF_R | PF_X
  WriteU64(elf, 72, 0);       // p_offset
  WriteU64(elf, 80, 0x10000); // p_vaddr
  WriteU64(elf, 96, 0x2000);  // p_filesz

  // Place target string at 0x1200 (va=0x11200)
  const char* s = "SurfaceView[UdfpsControllerOverlay](BLAST)";
  std::memcpy(elf.data() + 0x1200, s, std::strlen(s) + 1);

  // Code at 0x400 (va=0x10400):
  // ADRP X1, 0x11000 (page delta = +1 page -> imm21=1 -> immlo=1, immhi=0 -> 0xB0000001)
  // Wait: ADRP opcode bit31=1, bits28..24=10000 -> 0x90000000 | (1<<29) | 1 = 0xB0000001
  WriteU32(elf, 0x400, 0xB0000001U);
  // ADD X1, X1, #0x200 -> 0x91000000 | (0x200<<10) | (1<<5) | 1 = 0x91080021
  WriteU32(elf, 0x404, 0x91080021U);
  // MOVZ W8, #0x33 -> 0x52800668
  WriteU32(elf, 0x408, 0x52800668U);
  // MOVK W8, #0x4100, LSL #16 -> 0x72A82008
  WriteU32(elf, 0x40C, 0x72A82008U);
  // CMP X0, #42 -> 0xF100A81F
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

  std::cout << "All sf_fod_inspect unit tests passed.\n";
  return 0;
}
