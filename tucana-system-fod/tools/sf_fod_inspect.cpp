#include "elf_arm64_inspect.hpp"

#include <fstream>
#include <iostream>
#include <vector>

int main(int argc, char** argv) {
  const char* path = (argc > 1) ? argv[1] : "/system/bin/surfaceflinger";
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    std::cerr << "ERREUR ouverture: " << path << "\n";
    return 1;
  }
  std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());

  std::vector<sf_inspect::Segment> segments;
  std::vector<sf_inspect::Section> sections;
  if (!sf_inspect::ParseElf64(buf, segments, sections)) {
    std::cerr << "ERREUR ELF64 invalide: " << path << "\n";
    return 1;
  }

  auto plt_map = sf_inspect::ResolvePltSymbols(buf, sections);
  std::cout << "ELF size=" << buf.size() << " segments=" << segments.size()
            << " sections=" << sections.size() << " plt_syms=" << plt_map.size() << "\n";

  std::vector<std::string> needles = {
      "SurfaceView[UdfpsControllerOverlay](BLAST)",
      "Dim Layer for UDFPS",
      "UdfpsControllerOverlay",
  };
  auto strings = sf_inspect::FindStrings(buf, segments, needles);
  for (const auto& s : strings) {
    std::cout << "STR off=0x" << std::hex << s.offset << " va=0x" << s.vaddr
              << " text=\"" << s.text << "\"\n";
  }

  auto xrefs = sf_inspect::ScanCodeXrefs(buf, segments, strings);
  std::cout << "XREFS count=" << std::dec << xrefs.size() << "\n";
  for (const auto& xr : xrefs) {
    std::cout << "\n=== " << xr.kind << " pc=0x" << std::hex << xr.pc
              << " off=0x" << xr.file_off << " (" << xr.detail << ") ===\n";
    uint64_t win_start = (xr.file_off >= 64) ? (xr.file_off - 64) : 0;
    uint64_t win_end = xr.file_off + 180;
    if (win_end > buf.size()) win_end = buf.size();
    for (uint64_t p = win_start; p + 4 <= win_end; p += 4) {
      uint64_t cur_va = 0;
      if (!sf_inspect::OffToVa(segments, p, cur_va)) continue;
      uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
      uint32_t next_ins = (p + 8 <= win_end) ? sf_inspect::ReadU32(buf, static_cast<size_t>(p + 4)) : 0;
      std::cout << sf_inspect::DescribeInsn(buf, segments, plt_map, cur_va, ins, next_ins) << "\n";
    }
  }
  return 0;
}
