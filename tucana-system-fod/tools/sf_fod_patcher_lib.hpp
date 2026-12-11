#pragma once

#include "elf_arm64_inspect.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <ostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace sf_patcher {

enum class PatchStatus {
  kPatched = 0,
  kNoMatch = 10,
  kError = 1,
};

inline bool ContainsCaseInsensitive(const std::string& hay, const std::string& needle) {
  auto it = std::search(
      hay.begin(), hay.end(), needle.begin(), needle.end(),
      [](char a, char b) {
        return std::tolower(static_cast<unsigned char>(a)) ==
               std::tolower(static_cast<unsigned char>(b));
      });
  return it != hay.end();
}

inline void DumpHexContext(std::ostream& log,
                           const std::vector<uint8_t>& buf,
                           uint64_t center_start,
                           uint64_t center_end) {
  uint64_t s = (center_start >= 8) ? (center_start - 8) : 0;
  uint64_t e = center_end + 8;
  if (e > buf.size()) e = buf.size();
  log << "  HEX[0x" << std::hex << s << "..0x" << e << "]:";
  for (uint64_t i = s; i < e; ++i) {
    log << ' ' << std::setw(2) << std::setfill('0')
        << static_cast<unsigned>(buf[static_cast<size_t>(i)]);
  }
  log << std::dec << "\n";
}

inline bool UsesW0ShortlyAfter(const std::vector<uint8_t>& buf, uint64_t bl_off, uint64_t end) {
  for (uint64_t k = 1; k <= 5 && bl_off + 4 * k + 4 <= end; ++k) {
    uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(bl_off + 4 * k));
    // STR W0/X0, [Xn, #imm] -> rt == 0
    if ((ins & 0xBFC0001FU) == 0xB9000000U) return true;
    // STP W0/X0, ... -> rt == 0
    if ((ins & 0x7FC0001FU) == 0x29000000U) return true;
    // MOV Wd/Xd, W0/X0 -> (ins & 0x7FE0FFE0) == 0x2A0003E0 && rm == 0
    if ((ins & 0x7FE0FFE0U) == 0x2A0003E0U && ((ins >> 16) & 0x1FU) == 0) return true;
    // ADD/SUB/CMP with Rn == W0
    if ((ins & 0x7F000000U) == 0x71000000U && ((ins >> 5) & 0x1FU) == 0) return true;
    // CBZ/CBNZ W0/X0
    if ((ins & 0x7E00001FU) == 0x34000000U) return true;
    // STUR W0/X0
    if ((ins & 0xBFE0001FU) == 0xB8000000U) return true;
    // Stop if W0 is overwritten before being read
    if ((ins & 0x7F80001FU) == 0x52800000U || (ins & 0xBFC0001FU) == 0xB9400000U) return false;
  }
  return false;
}

inline PatchStatus PatchSurfaceFlingerBuffer(std::vector<uint8_t>& buf, std::ostream& log) {
  std::vector<sf_inspect::Segment> segments;
  std::vector<sf_inspect::Section> sections;
  if (!sf_inspect::ParseElf64(buf, segments, sections)) {
    log << "ERR: ELF64 invalide\n";
    return PatchStatus::kError;
  }

  auto plt_map = sf_inspect::ResolvePltSymbols(buf, sections);
  log << "ELF size=" << std::dec << buf.size()
      << " segments=" << segments.size()
      << " sections=" << sections.size()
      << " plt_syms=" << plt_map.size() << "\n";

  auto raw_hits = sf_inspect::FindStrings(
      buf, segments,
      {"Dim Layer for UDFPS", "UdfpsControllerOverlay", "Udfps", "fod_ui"});

  std::set<uint64_t> seen_starts;
  std::vector<sf_inspect::EnclosingString> full_strings;
  std::vector<sf_inspect::StringHit> xref_targets;
  std::set<uint64_t> target_vas;

  auto add_target = [&](const std::string& label, uint64_t off, uint64_t va) {
    if (target_vas.insert(va).second) {
      xref_targets.push_back({label, off, va});
    }
  };

  for (const auto& h : raw_hits) {
    sf_inspect::EnclosingString enc;
    if (sf_inspect::ExtractEnclosingCString(buf, segments, h.offset, enc)) {
      if (seen_starts.insert(enc.start_off).second) {
        full_strings.push_back(enc);
        log << "STR_FULL start=0x" << std::hex << enc.start_off
            << " va=0x" << enc.start_va
            << " len=" << std::dec << enc.text.size()
            << " text=\"" << enc.text << "\"\n";
        DumpHexContext(log, buf, enc.start_off, enc.end_off);
      }
      add_target(enc.text, enc.start_off, enc.start_va);
    }
    add_target(h.text, h.offset, h.vaddr);
  }

  if (raw_hits.empty()) {
    log << "INFO: Aucune chaine UDFPS/fod_ui dans ce binaire\n";
  }

  auto xrefs = sf_inspect::ScanCodeXrefs(buf, segments, xref_targets);
  log << "XREFS_TOTAL=" << std::dec << xrefs.size() << "\n";

  int patched_strings = 0;
  int patched_lens = 0;
  int patched_stubs = 0;
  bool saw_cmp_len = false;
  bool has_4100_const = false;
  int dumped_4100 = 0;

  for (const auto& xr : xrefs) {
    if (xr.kind == "MOVK_4100" || xr.kind == "MOVZ_4100" || xr.kind == "LIT_4100") {
      has_4100_const = true;
    }
  }

  // Strategy 1: Truncate "SurfaceView[UdfpsControllerOverlay](BLAST)" -> "SurfaceView[UdfpsControllerOverlay]"
  std::vector<std::pair<std::string, std::pair<size_t, size_t>>> truncated_targets;
  for (const auto& enc : full_strings) {
    size_t pos_sv = enc.text.find("SurfaceView[UdfpsControllerOverlay](BLAST)");
    if (pos_sv != std::string::npos) {
      size_t cut_rel = pos_sv + std::strlen("SurfaceView[UdfpsControllerOverlay]");
      size_t cut_off = static_cast<size_t>(enc.start_off) + cut_rel;
      if (cut_off < buf.size() && buf[cut_off] == '(') {
        size_t old_len = enc.text.size();
        size_t new_len = cut_rel;
        buf[cut_off] = '\0';
        ++patched_strings;
        truncated_targets.push_back({enc.text, {old_len, new_len}});
        log << "PATCH_STR off=0x" << std::hex << cut_off
            << " '(' -> '\\0' (old_len=" << std::dec << old_len
            << " -> new_len=" << new_len << ")\n";
      }
    }
  }

  for (const auto& xr : xrefs) {
    bool is_4100 = (xr.kind == "MOVK_4100" || xr.kind == "MOVZ_4100" || xr.kind == "LIT_4100");
    if (is_4100 && dumped_4100 >= 12) continue;
    if (is_4100) ++dumped_4100;

    log << "\n=== " << xr.kind << " pc=0x" << std::hex << xr.pc
        << " off=0x" << xr.file_off << " (" << xr.detail << ") ===\n";

    // Adjust MOVZ length constants near truncated string xrefs
    for (const auto& t : truncated_targets) {
      if (xr.detail.find(t.first) != std::string::npos ||
          xr.detail.find("SurfaceView[UdfpsControllerOverlay]") != std::string::npos) {
        size_t old_len = t.second.first;
        size_t new_len = t.second.second;
        uint64_t scan_s = (xr.file_off >= 32) ? (xr.file_off - 32) : 0;
        uint64_t scan_e = xr.file_off + 64;
        if (scan_e > buf.size()) scan_e = buf.size();
        for (uint64_t p = scan_s; p + 4 <= scan_e; p += 4) {
          uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
          if ((ins & 0x7FFFFFE0U) == (0x52800000U | (static_cast<uint32_t>(old_len) << 5))) {
            uint32_t patched = (ins & ~(0xFFFFU << 5)) | (static_cast<uint32_t>(new_len) << 5);
            std::memcpy(buf.data() + p, &patched, sizeof(patched));
            ++patched_lens;
            log << "PATCH_MOVZ off=0x" << std::hex << p << " "
                << std::dec << old_len << " -> " << new_len << "\n";
          }
          if ((ins & 0x7FFFFC1FU) == (0x7100001FU | (static_cast<uint32_t>(old_len) << 10))) {
            saw_cmp_len = true;
            log << "WARN: CMP Rn, #" << std::dec << old_len
                << " detecte a off=0x" << std::hex << p << "\n";
          }
        }
      }
    }

    // Strategy 2: If binary has no 0x4100 constants yet, detect & patch no-op getUdfpsZOrder stub calls
    if (!has_4100_const && !is_4100 &&
        (xr.detail.find("Dim Layer for UDFPS") != std::string::npos ||
         xr.detail.find("SurfaceView[UdfpsControllerOverlay]") != std::string::npos ||
         xr.detail.find("UdfpsControllerOverlay") != std::string::npos)) {
      bool is_dim = (xr.detail.find("Dim Layer for UDFPS") != std::string::npos);
      uint32_t target_zorder_lo = is_dim ? 0x31U : 0x33U;
      uint64_t scan_e = xr.file_off + 96;
      if (scan_e > buf.size()) scan_e = buf.size();
      for (uint64_t p = xr.file_off + 4; p + 4 <= scan_e; p += 4) {
        uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
        if ((ins & 0xFC000000U) != 0x94000000U) continue;  // BL
        int64_t imm26 = sf_inspect::SignExtend(ins & 0x3FFFFFFU, 26);
        uint64_t cur_pc = 0;
        if (!sf_inspect::OffToVa(segments, p, cur_pc)) continue;
        uint64_t target_va = cur_pc + static_cast<uint64_t>(imm26 * 4);
        if (plt_map.count(target_va)) continue;
        std::string stub_kind;
        if (!sf_inspect::IsStubReturnFunc(buf, segments, target_va, stub_kind)) continue;
        if (!UsesW0ShortlyAfter(buf, p, scan_e)) continue;

        uint32_t prev = sf_inspect::ReadU32(buf, static_cast<size_t>(p - 4));
        bool prev_sets_arg01 =
            ((prev & 0x7FE0FFE0U) == 0x2A0003E0U && (prev & 0x1EU) == 0) ||
            ((prev & 0x7F800000U) == 0x52800000U && (prev & 0x1EU) == 0) ||
            ((prev & 0xBFC00000U) == 0xB9400000U && (prev & 0x1EU) == 0);
        if (!prev_sets_arg01) continue;

        // Safe inline replacement:
        //   MOVZ W0, #0x31/#0x33     -> 0x52800000 | (lo << 5)
        //   MOVK W0, #0x4100, LSL#16 -> 0x72A82000
        uint32_t movz_w0 = 0x52800000U | (target_zorder_lo << 5);
        uint32_t movk_w0 = 0x72A82000U;
        std::memcpy(buf.data() + p - 4, &movz_w0, sizeof(movz_w0));
        std::memcpy(buf.data() + p, &movk_w0, sizeof(movk_w0));
        ++patched_stubs;
        log << "PATCH_STUB off=0x" << std::hex << (p - 4)
            << " BL(" << stub_kind << ") -> MOV W0, #0x410000" << target_zorder_lo
            << " (" << xr.detail << ")\n";
        break;
      }
    }

    if (xr.kind != "LIT_4100") {
      uint64_t win_s = (xr.file_off >= 48) ? (xr.file_off - 48) : 0;
      uint64_t win_e = xr.file_off + 128;
      if (win_e > buf.size()) win_e = buf.size();
      for (uint64_t p = win_s; p + 4 <= win_e; p += 4) {
        uint64_t cur_va = 0;
        if (!sf_inspect::OffToVa(segments, p, cur_va)) continue;
        uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
        uint32_t next_ins =
            (p + 8 <= win_e) ? sf_inspect::ReadU32(buf, static_cast<size_t>(p + 4)) : 0;
        log << sf_inspect::DescribeInsn(buf, segments, plt_map, cur_va, ins, next_ins) << "\n";
      }
    }
  }

  log << "SUMMARY has_4100=" << (has_4100_const ? 1 : 0)
      << " patched_strings=" << std::dec << patched_strings
      << " patched_lens=" << patched_lens
      << " patched_stubs=" << patched_stubs
      << " saw_cmp_len=" << (saw_cmp_len ? 1 : 0) << "\n";

  return (patched_strings + patched_lens + patched_stubs > 0)
             ? PatchStatus::kPatched
             : PatchStatus::kNoMatch;
}

}  // namespace sf_patcher
