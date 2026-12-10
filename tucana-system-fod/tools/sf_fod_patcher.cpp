#include "elf_arm64_inspect.hpp"

#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr const char kTargetLayer[] = "SurfaceView[UdfpsControllerOverlay](BLAST)";
constexpr size_t kOldLen = 42;  // strlen(kTargetLayer)
constexpr size_t kNewLen = 35;  // strlen("SurfaceView[UdfpsControllerOverlay]")

bool PatchSurfaceFlinger(std::vector<uint8_t>& buf, std::ostream& log) {
  std::vector<sf_inspect::Segment> segments;
  std::vector<sf_inspect::Section> sections;
  if (!sf_inspect::ParseElf64(buf, segments, sections)) {
    log << "ERR: ELF64 invalide\n";
    return false;
  }

  auto plt_map = sf_inspect::ResolvePltSymbols(buf, sections);
  auto strings = sf_inspect::FindStrings(
      buf, segments,
      {kTargetLayer, "Dim Layer for UDFPS", "UdfpsControllerOverlay"});

  std::vector<sf_inspect::StringHit> blast_hits;
  for (const auto& s : strings) {
    log << "STR off=0x" << std::hex << s.offset << " va=0x" << s.vaddr
        << " text=\"" << s.text << "\"\n";
    if (s.text == kTargetLayer) {
      blast_hits.push_back(s);
    }
  }
  if (blast_hits.empty()) {
    log << "ERR: Chaine cible introuvable dans surfaceflinger\n";
    return false;
  }

  auto xrefs = sf_inspect::ScanCodeXrefs(buf, segments, strings);
  int patched_strings = 0;
  int patched_lens = 0;
  bool saw_cmp42 = false;

  // 1. Truncate "SurfaceView[UdfpsControllerOverlay](BLAST)" -> "SurfaceView[UdfpsControllerOverlay]"
  for (const auto& s : blast_hits) {
    if (s.offset + kOldLen <= buf.size() &&
        buf[static_cast<size_t>(s.offset + kNewLen)] == '(') {
      buf[static_cast<size_t>(s.offset + kNewLen)] = '\0';
      ++patched_strings;
      log << "PATCH_STR off=0x" << std::hex << (s.offset + kNewLen)
          << " '(' -> '\\0' (prefix len=35)\n";
    }
  }

  // 2. Patch any MOVZ Wd/Xd, #42 near xrefs to kTargetLayer -> #35
  for (const auto& xr : xrefs) {
    log << "\n=== " << xr.kind << " pc=0x" << std::hex << xr.pc
        << " off=0x" << xr.file_off << " (" << xr.detail << ") ===\n";

    if (xr.detail.find(kTargetLayer) != std::string::npos) {
      uint64_t scan_s = (xr.file_off >= 32) ? (xr.file_off - 32) : 0;
      uint64_t scan_e = xr.file_off + 48;
      if (scan_e > buf.size()) scan_e = buf.size();
      for (uint64_t p = scan_s; p + 4 <= scan_e; p += 4) {
        uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
        // MOVZ Wd/Xd, #42
        if ((ins & 0x7FFFFFE0U) == (0x52800000U | (kOldLen << 5))) {
          uint32_t patched = (ins & ~(0xFFFFU << 5)) | (static_cast<uint32_t>(kNewLen) << 5);
          std::memcpy(buf.data() + p, &patched, sizeof(patched));
          ++patched_lens;
          log << "PATCH_MOVZ off=0x" << std::hex << p << " 42 -> 35\n";
        }
        // Check for CMP Rn, #42 (exact length check)
        if ((ins & 0x7FFFFC1FU) == (0x7100001FU | (kOldLen << 10))) {
          saw_cmp42 = true;
          log << "WARN: CMP Rn, #42 detecte a off=0x" << std::hex << p << "\n";
        }
      }
    }

    uint64_t win_s = (xr.file_off >= 48) ? (xr.file_off - 48) : 0;
    uint64_t win_e = xr.file_off + 120;
    if (win_e > buf.size()) win_e = buf.size();
    for (uint64_t p = win_s; p + 4 <= win_e; p += 4) {
      uint64_t cur_va = 0;
      if (!sf_inspect::OffToVa(segments, p, cur_va)) continue;
      uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
      uint32_t next_ins = (p + 8 <= win_e) ? sf_inspect::ReadU32(buf, static_cast<size_t>(p + 4)) : 0;
      log << sf_inspect::DescribeInsn(buf, segments, plt_map, cur_va, ins, next_ins) << "\n";
    }
  }

  log << "SUMMARY patched_strings=" << std::dec << patched_strings
      << " patched_lens=" << patched_lens
      << " saw_cmp42=" << (saw_cmp42 ? 1 : 0) << "\n";
  return patched_strings > 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3) {
    std::cerr << "Usage: " << argv[0] << " <input_surfaceflinger> <output_surfaceflinger>\n";
    return 2;
  }
  std::ifstream ifs(argv[1], std::ios::binary);
  if (!ifs) {
    std::cerr << "ERR: impossible d'ouvrir " << argv[1] << "\n";
    return 1;
  }
  std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());
  if (!PatchSurfaceFlinger(buf, std::cout)) {
    return 1;
  }
  std::ofstream ofs(argv[2], std::ios::binary | std::ios::trunc);
  if (!ofs) {
    std::cerr << "ERR: impossible d'ecrire " << argv[2] << "\n";
    return 1;
  }
  ofs.write(reinterpret_cast<const char*>(buf.data()),
            static_cast<std::streamsize>(buf.size()));
  return ofs ? 0 : 1;
}
