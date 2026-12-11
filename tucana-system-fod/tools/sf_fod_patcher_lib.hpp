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
  kAlreadyApplied = 11,
  kNoMatch = 10,
  kError = 1,
};

struct VendorZOrderInfo {
  bool inspected = false;
  bool requires_bit29_flag = false;
  std::vector<uint32_t> set_layer_zorder_4100_consts;
  std::vector<uint32_t> set_layer_zorder_2000_consts;
  uint32_t recommended_zorder_mask = 0;
  uint32_t recommended_pressed_zorder = 0;
  std::string source_symbol;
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

inline void DumpDisasmRange(std::ostream& log,
                            const std::vector<uint8_t>& buf,
                            const std::vector<sf_inspect::Segment>& segments,
                            const std::map<uint64_t, std::string>& plt_map,
                            uint64_t win_s,
                            uint64_t win_e) {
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

inline uint64_t ComputeFuncEndOff(const std::vector<uint8_t>& buf,
                                  const std::vector<sf_inspect::Segment>& segments,
                                  const sf_inspect::ElfSymbol& sym) {
  uint64_t max_bytes = 1024;
  if (sym.size >= 4 && sym.size <= 2048) {
    uint64_t end = sym.file_off + sym.size;
    return (end <= buf.size()) ? end : buf.size();
  }
  uint64_t limit = sym.file_off + max_bytes;
  if (limit > buf.size()) limit = buf.size();
  uint64_t max_branch_off = sym.file_off + 4;
  for (uint64_t off = sym.file_off; off + 4 <= limit; off += 4) {
    uint64_t cur_va = 0;
    if (!sf_inspect::OffToVa(segments, off, cur_va)) break;
    uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(off));
    uint64_t target_va = 0;
    bool has_branch = false;
    if ((ins & 0xFC000000U) == 0x14000000U) {
      int64_t imm26 = sf_inspect::SignExtend(ins & 0x3FFFFFFU, 26);
      target_va = cur_va + static_cast<uint64_t>(imm26 * 4);
      has_branch = true;
    } else if ((ins & 0xFF000010U) == 0x54000000U ||
               (ins & 0x7E000000U) == 0x34000000U) {
      int64_t imm19 = sf_inspect::SignExtend((ins >> 5) & 0x7FFFFU, 19);
      target_va = cur_va + static_cast<uint64_t>(imm19 * 4);
      has_branch = true;
    } else if ((ins & 0x7E000000U) == 0x36000000U) {
      int64_t imm14 = sf_inspect::SignExtend((ins >> 5) & 0x3FFFU, 14);
      target_va = cur_va + static_cast<uint64_t>(imm14 * 4);
      has_branch = true;
    }
    if (has_branch && target_va > cur_va) {
      uint64_t toff = 0;
      if (sf_inspect::VaToOff(segments, target_va, toff) && toff < limit &&
          toff > max_branch_off) {
        max_branch_off = toff;
      }
    }
    if (ins == 0xD65F03C0U && off >= max_branch_off) {
      return off + 4;
    }
  }
  return limit;
}

inline VendorZOrderInfo InspectVendorBuffer(const std::vector<uint8_t>& buf,
                                            const std::string& label,
                                            std::ostream& log,
                                            bool verbose_dump = true) {
  VendorZOrderInfo info;
  std::vector<sf_inspect::Segment> segments;
  std::vector<sf_inspect::Section> sections;
  if (!sf_inspect::ParseElf64(buf, segments, sections)) {
    if (verbose_dump) {
      log << "VENDOR_WARN " << label << ": ELF64 invalide\n";
    }
    return info;
  }

  info.inspected = true;
  auto plt_map = sf_inspect::ResolvePltSymbols(buf, sections);
  if (verbose_dump) {
    log << "\n=== VENDOR_INSPECT " << label << " size=" << std::dec << buf.size()
        << " segments=" << segments.size()
        << " sections=" << sections.size()
        << " plt_syms=" << plt_map.size() << " ===\n";
  }

  auto zorder_syms = sf_inspect::FindElfFunctions(buf, segments, sections, {"SetLayerZOrder"});
  std::set<uint32_t> found_4100;
  std::set<uint32_t> found_2000;
  std::set<uint64_t> analyzed_offs;

  auto analyze_range = [&](const std::string& sym_name, uint64_t s_off, uint64_t e_off,
                           bool is_zorder_fn) {
    auto consts = sf_inspect::Extract32BitConstantsInRange(buf, segments, s_off, e_off);
    for (const auto& c : consts) {
      if (c.value >= 0x41000000U && c.value <= 0x4100FFFFU) {
        if (is_zorder_fn) {
          found_4100.insert(c.value);
          if (info.source_symbol.empty()) info.source_symbol = sym_name;
        }
      } else if (c.value >= 0x20000000U && c.value <= 0x2000FFFFU) {
        if (is_zorder_fn) {
          found_2000.insert(c.value);
          if (info.source_symbol.empty()) info.source_symbol = sym_name;
        }
      }
      if (verbose_dump) {
        log << "  CONST pc=0x" << std::hex << c.pc << " W" << std::dec << c.reg
            << "=0x" << std::hex << c.value << std::dec << "\n";
      }
    }

    if (is_zorder_fn) {
      uint64_t end = (e_off <= buf.size()) ? e_off : buf.size();
      for (uint64_t p = s_off; p + 4 <= end; p += 4) {
        uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
        // Detect bit 29 (0x20000000) check: TBZ/TBNZ W*, #29 or AND/TST #0x20000000/#0xDFFFFFFF
        bool is_tbz29 = ((ins & 0xFFF80000U) == 0x36E80000U) ||
                        ((ins & 0xFFF80000U) == 0x37E80000U);
        bool is_bit29_mask = false;
        if ((ins & 0x1F800000U) == 0x12000000U) {
          uint32_t imm = 0;
          if (sf_inspect::DecodeBitmaskImm32(ins, imm) &&
              (imm == 0x20000000U || imm == 0xDFFFFFFFU)) {
            is_bit29_mask = true;
          }
        }
        if (is_tbz29 || is_bit29_mask) {
          info.requires_bit29_flag = true;
          info.recommended_zorder_mask = 0x20000000U;
          if (info.source_symbol.empty()) info.source_symbol = sym_name;
        }
      }
    }

    if (verbose_dump) {
      DumpDisasmRange(log, buf, segments, plt_map, s_off, e_off);
    }
  };

  for (const auto& sym : zorder_syms) {
    if (!analyzed_offs.insert(sym.file_off).second) continue;
    uint64_t end_off = ComputeFuncEndOff(buf, segments, sym);
    if (verbose_dump) {
      log << "\n--- VENDOR_FN " << sym.name << " va=0x" << std::hex << sym.vaddr
          << " off=0x" << sym.file_off << "..0x" << end_off << std::dec << " ---\n";
    }
    analyze_range(sym.name, sym.file_off, end_off, true);

    int local_callees = 0;
    for (uint64_t p = sym.file_off; p + 4 <= end_off && local_callees < 6; p += 4) {
      uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
      if ((ins & 0xFC000000U) != 0x94000000U) continue;
      uint64_t pc = 0;
      if (!sf_inspect::OffToVa(segments, p, pc)) continue;
      int64_t imm26 = sf_inspect::SignExtend(ins & 0x3FFFFFFU, 26);
      uint64_t tva = pc + static_cast<uint64_t>(imm26 * 4);
      if (plt_map.count(tva)) continue;
      std::string stub;
      if (sf_inspect::IsStubReturnFunc(buf, segments, tva, stub)) continue;
      uint64_t toff = 0;
      if (!sf_inspect::VaToOff(segments, tva, toff)) continue;
      if (!analyzed_offs.insert(toff).second) continue;
      ++local_callees;
      sf_inspect::ElfSymbol callee{"callee_0x" + ([&]() {
                                     std::ostringstream os;
                                     os << std::hex << tva;
                                     return os.str();
                                   })(),
                                   tva, toff, 0};
      uint64_t cend = ComputeFuncEndOff(buf, segments, callee);
      if (cend - toff > 384) cend = toff + 384;
      if (verbose_dump) {
        log << "\n--- VENDOR_CALLEE " << callee.name << " from " << sym.name
            << " off=0x" << std::hex << toff << "..0x" << cend << std::dec << " ---\n";
      }
      analyze_range(callee.name, toff, cend, true);
    }
  }

  if (verbose_dump) {
    auto extra_syms = sf_inspect::FindElfFunctions(
        buf, segments, sections, {"Fod", "Udfps", "Hbm", "XiaomiUdfpsHandler"});
    int extra_count = 0;
    for (const auto& sym : extra_syms) {
      if (analyzed_offs.count(sym.file_off)) continue;
      if (extra_count >= 12) break;
      ++extra_count;
      uint64_t end_off = ComputeFuncEndOff(buf, segments, sym);
      if (end_off - sym.file_off > 384) end_off = sym.file_off + 384;
      log << "\n--- VENDOR_EXTRA_FN " << sym.name << " va=0x" << std::hex << sym.vaddr
          << " off=0x" << sym.file_off << "..0x" << end_off << std::dec << " ---\n";
      analyze_range(sym.name, sym.file_off, end_off, false);
    }

    auto vhits = sf_inspect::FindStrings(
        buf, segments, {"fod_ui", "xiaomi_sm6150", "Udfps", "UDFPS", "FOD", "SetLayerZOrder"});
    std::set<uint64_t> seen_str;
    std::vector<sf_inspect::StringHit> str_targets;
    for (const auto& h : vhits) {
      sf_inspect::EnclosingString enc;
      if (sf_inspect::ExtractEnclosingCString(buf, segments, h.offset, enc) &&
          seen_str.insert(enc.start_off).second) {
        if (str_targets.size() < 24) {
          log << "VENDOR_STR off=0x" << std::hex << enc.start_off
              << " va=0x" << enc.start_va << " text=\"" << enc.text << "\"\n";
          str_targets.push_back({enc.text, enc.start_off, enc.start_va});
        }
      }
    }
    auto vxrefs = sf_inspect::ScanCodeXrefs(buf, segments, str_targets);
    int vx_dumped = 0;
    for (const auto& xr : vxrefs) {
      if (vx_dumped >= 10) break;
      if (xr.kind == "LIT_4100") {
        log << "VENDOR_LIT " << xr.detail << " va=0x" << std::hex << xr.pc
            << " off=0x" << xr.file_off << std::dec << "\n";
        continue;
      }
      ++vx_dumped;
      log << "\n--- VENDOR_XREF " << xr.kind << " pc=0x" << std::hex << xr.pc
          << " (" << xr.detail << ") ---\n";
      uint64_t ws = (xr.file_off >= 48) ? (xr.file_off - 48) : 0;
      uint64_t we = xr.file_off + 96;
      DumpDisasmRange(log, buf, segments, plt_map, ws, we);
    }
  }

  info.set_layer_zorder_4100_consts.assign(found_4100.begin(), found_4100.end());
  info.set_layer_zorder_2000_consts.assign(found_2000.begin(), found_2000.end());

  if (!found_4100.empty()) {
    uint32_t base_z = 0;
    if (found_4100.count(0x41000033U)) {
      base_z = 0x41000033U;
    } else {
      uint32_t best_3x = 0;
      uint32_t best_nonzero = 0;
      for (uint32_t c : found_4100) {
        if (c >= 0x41000030U && c <= 0x4100003FU && c > best_3x) best_3x = c;
        if (c > 0x41000000U && c <= 0x410000FFU && c > best_nonzero) best_nonzero = c;
      }
      base_z = best_3x ? best_3x : best_nonzero;
    }
    if (base_z != 0 && info.requires_bit29_flag) {
      base_z |= 0x20000000U;
    }
    info.recommended_pressed_zorder = base_z;
  } else if (info.requires_bit29_flag) {
    // HWCLayer::SetLayerZOrder checks bit 29 (0x20000000) and strips it:
    // passing 0x61000033 (= 0x41000033 | 0x20000000) triggers fod flag AND keeps Z=0x41000033 above Dim layer
    info.recommended_pressed_zorder = 0x61000033U;
  } else if (!found_2000.empty()) {
    uint32_t best_2x = 0;
    for (uint32_t c : found_2000) {
      if (c > 0x20000000U && c <= 0x200000FFU && c > best_2x) best_2x = c;
    }
    info.recommended_pressed_zorder = best_2x;
  }

  log << "VENDOR_HWC_ZORDER label=" << label << " 4100=[";
  for (size_t i = 0; i < info.set_layer_zorder_4100_consts.size(); ++i) {
    if (i) log << ",";
    log << "0x" << std::hex << info.set_layer_zorder_4100_consts[i];
  }
  log << "] 2000=[";
  for (size_t i = 0; i < info.set_layer_zorder_2000_consts.size(); ++i) {
    if (i) log << ",";
    log << "0x" << std::hex << info.set_layer_zorder_2000_consts[i];
  }
  log << "] bit29=" << (info.requires_bit29_flag ? 1 : 0)
      << " mask=0x" << std::hex << info.recommended_zorder_mask
      << " recommended=0x" << info.recommended_pressed_zorder
      << std::dec << "\n";

  return info;
}

inline bool UsesW0ShortlyAfter(const std::vector<uint8_t>& buf, uint64_t bl_off, uint64_t end) {
  for (uint64_t k = 1; k <= 5 && bl_off + 4 * k + 4 <= end; ++k) {
    uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(bl_off + 4 * k));
    if ((ins & 0xBFC0001FU) == 0xB9000000U) return true;
    if ((ins & 0x7FC0001FU) == 0x29000000U) return true;
    if ((ins & 0x7FE0FFE0U) == 0x2A0003E0U && ((ins >> 16) & 0x1FU) == 0) return true;
    if ((ins & 0x7F000000U) == 0x71000000U && ((ins >> 5) & 0x1FU) == 0) return true;
    if ((ins & 0x7E00001FU) == 0x34000000U) return true;
    if ((ins & 0xBFE0001FU) == 0xB8000000U) return true;
    if ((ins & 0x7F80001FU) == 0x52800000U || (ins & 0xBFC0001FU) == 0xB9400000U) return false;
  }
  return false;
}

inline PatchStatus PatchSurfaceFlingerBuffer(std::vector<uint8_t>& buf,
                                             std::ostream& log,
                                             uint32_t desired_pressed_zorder = 0,
                                             uint32_t required_zorder_mask = 0) {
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
  int patched_zorders = 0;
  bool saw_cmp_len = false;
  bool has_4100_const = false;
  bool already_has_truncated_sv = false;
  bool already_zorder_aligned = false;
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
    } else if (enc.text.find("SurfaceView[UdfpsControllerOverlay]") != std::string::npos) {
      already_has_truncated_sv = true;
    }
  }

  std::set<uint64_t> dumped_branch_targets;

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

    // Strategy 3: Align SurfaceView[UdfpsControllerOverlay] FOD Z-order with vendor hwcomposer.qcom.so
    if (!is_4100 && (desired_pressed_zorder != 0 || required_zorder_mask != 0) &&
        xr.detail.find("SurfaceView[UdfpsControllerOverlay]") != std::string::npos) {
      uint64_t win_s = (xr.file_off >= 96) ? (xr.file_off - 96) : 0;
      uint64_t win_e = xr.file_off + 64;
      if (win_e > buf.size()) win_e = buf.size();

      bool has_val[32] = {};
      uint32_t val[32] = {};
      uint64_t movz_off[32] = {};
      uint64_t movk_off[32] = {};

      for (uint64_t p = win_s; p + 4 <= win_e; p += 4) {
        uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
        if ((ins & 0x7F800000U) == 0x52800000U) {
          uint32_t hw = (ins >> 21) & 3U;
          uint32_t imm16 = (ins >> 5) & 0xFFFFU;
          uint32_t rd = ins & 0x1FU;
          if (hw <= 1U && rd < 31U) {
            val[rd] = imm16 << (hw * 16U);
            has_val[rd] = true;
            movz_off[rd] = p;
            movk_off[rd] = 0;
          }
        } else if ((ins & 0x7F800000U) == 0x72800000U) {
          uint32_t hw = (ins >> 21) & 3U;
          uint32_t imm16 = (ins >> 5) & 0xFFFFU;
          uint32_t rd = ins & 0x1FU;
          if (hw <= 1U && rd < 31U && has_val[rd]) {
            uint32_t mask = 0xFFFFU << (hw * 16U);
            val[rd] = (val[rd] & ~mask) | (imm16 << (hw * 16U));
            movk_off[rd] = p;

            bool is_direct_tag =
                (val[rd] >= 0x41000030U && val[rd] <= 0x4100003FU) ||
                (val[rd] >= 0x61000030U && val[rd] <= 0x6100003FU) ||
                (val[rd] >= 0x20000001U && val[rd] <= 0x200000FFU);
            if (p + 16 >= xr.file_off && is_direct_tag && movz_off[rd] != 0) {
              uint32_t cur_z = val[rd];
              uint32_t target_z = desired_pressed_zorder
                                      ? (desired_pressed_zorder | required_zorder_mask)
                                      : (cur_z | required_zorder_mask);
              if (cur_z == target_z) {
                already_zorder_aligned = true;
              } else {
                uint32_t mz_ins = sf_inspect::ReadU32(buf, static_cast<size_t>(movz_off[rd]));
                uint32_t mk_ins = ins;
                uint32_t new_mz = (mz_ins & ~(0xFFFFU << 5)) | ((target_z & 0xFFFFU) << 5);
                uint32_t new_mk = (mk_ins & ~(0xFFFFU << 5)) | (((target_z >> 16) & 0xFFFFU) << 5);
                std::memcpy(buf.data() + movz_off[rd], &new_mz, sizeof(new_mz));
                std::memcpy(buf.data() + p, &new_mk, sizeof(new_mk));
                ++patched_zorders;
                log << "PATCH_ZORDER off=0x" << std::hex << movz_off[rd]
                    << " (MOVZ+MOVK) 0x" << cur_z << " -> 0x" << target_z << std::dec << "\n";
                break;
              }
            }
          }
        } else if ((ins & 0xFFC00000U) == 0x11000000U && p >= xr.file_off) {
          // Pattern A: ADD Wd, Wbase, #imm12 after strstr(" SurfaceView[UdfpsControllerOverlay]")
          uint32_t rn = (ins >> 5) & 0x1FU;
          uint32_t imm12 = (ins >> 10) & 0xFFFU;
          if (rn < 31U && has_val[rn] && movk_off[rn] != 0) {
            uint32_t base_val = val[rn];
            uint32_t cur_z = base_val + imm12;
            bool is_fod_tag = (cur_z >= 0x41000030U && cur_z <= 0x4100003FU) ||
                              (cur_z >= 0x61000030U && cur_z <= 0x6100003FU) ||
                              (cur_z >= 0x20000001U && cur_z <= 0x200000FFU);
            if (is_fod_tag) {
              uint32_t target_z = desired_pressed_zorder
                                      ? (desired_pressed_zorder | required_zorder_mask)
                                      : (cur_z | required_zorder_mask);
              if (cur_z == target_z) {
                already_zorder_aligned = true;
              } else if ((target_z & 0xFFFF0000U) == (base_val & 0xFFFF0000U) &&
                         target_z >= base_val && (target_z - base_val) <= 0xFFFU) {
                uint32_t new_imm = target_z - base_val;
                uint32_t patched = (ins & ~(0xFFFU << 10)) | (new_imm << 10);
                std::memcpy(buf.data() + p, &patched, sizeof(patched));
                ++patched_zorders;
                log << "PATCH_ZORDER off=0x" << std::hex << p
                    << " (ADD W" << std::dec << (ins & 0x1FU) << ", W" << rn
                    << ") 0x" << std::hex << cur_z << " -> 0x" << target_z << std::dec << "\n";
                break;
              } else if (movz_off[rn] != 0 && movz_off[rn] + 64 >= xr.file_off) {
                uint32_t cand_base = (target_z & 0xFFFF0000U) | (base_val & 0xFFFFU);
                if (target_z >= cand_base && (target_z - cand_base) <= 0xFFFU) {
                  // Surgical: only update MOVK upper 16 bits (+ ADD imm12 if low bits changed)
                  uint32_t mk_ins = sf_inspect::ReadU32(buf, static_cast<size_t>(movk_off[rn]));
                  uint32_t new_mk = (mk_ins & ~(0xFFFFU << 5)) |
                                    (((target_z >> 16) & 0xFFFFU) << 5);
                  std::memcpy(buf.data() + movk_off[rn], &new_mk, sizeof(new_mk));
                  uint32_t new_imm = target_z - cand_base;
                  if (new_imm != imm12) {
                    uint32_t new_add = (ins & ~(0xFFFU << 10)) | (new_imm << 10);
                    std::memcpy(buf.data() + p, &new_add, sizeof(new_add));
                  }
                  ++patched_zorders;
                  log << "PATCH_ZORDER off=0x" << std::hex << movk_off[rn]
                      << " (MOVK+ADD) 0x" << cur_z << " -> 0x" << target_z << std::dec << "\n";
                  break;
                }
                uint32_t mz_ins = sf_inspect::ReadU32(buf, static_cast<size_t>(movz_off[rn]));
                uint32_t mk_ins = sf_inspect::ReadU32(buf, static_cast<size_t>(movk_off[rn]));
                uint32_t new_mz = (mz_ins & ~(0xFFFFU << 5)) | ((target_z & 0xFFFFU) << 5);
                uint32_t new_mk = (mk_ins & ~(0xFFFFU << 5)) | (((target_z >> 16) & 0xFFFFU) << 5);
                uint32_t new_add = (ins & ~(0xFFFU << 10));
                std::memcpy(buf.data() + movz_off[rn], &new_mz, sizeof(new_mz));
                std::memcpy(buf.data() + movk_off[rn], &new_mk, sizeof(new_mk));
                std::memcpy(buf.data() + p, &new_add, sizeof(new_add));
                ++patched_zorders;
                log << "PATCH_ZORDER off=0x" << std::hex << movz_off[rn]
                    << "..0x" << p << " (MOVZ+MOVK+ADD) 0x" << cur_z
                    << " -> 0x" << target_z << std::dec << "\n";
                break;
              }
            }
          }
        } else if ((ins & 0x7FE0FFE0U) == 0x2A0003E0U) {
          uint32_t rm = (ins >> 16) & 0x1FU;
          uint32_t rd = ins & 0x1FU;
          if (rd < 31U && rm < 31U) {
            has_val[rd] = has_val[rm];
            val[rd] = val[rm];
            movz_off[rd] = movz_off[rm];
            movk_off[rd] = movk_off[rm];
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
      uint32_t fallback_z = is_dim
                                ? 0x41000031U
                                : ((desired_pressed_zorder ? desired_pressed_zorder : 0x41000033U) |
                                   required_zorder_mask);
      uint32_t z_lo = fallback_z & 0xFFFFU;
      uint32_t z_hi = (fallback_z >> 16) & 0xFFFFU;
      uint64_t scan_e = xr.file_off + 96;
      if (scan_e > buf.size()) scan_e = buf.size();
      for (uint64_t p = xr.file_off + 4; p + 4 <= scan_e; p += 4) {
        uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
        if ((ins & 0xFC000000U) != 0x94000000U) continue;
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

        uint32_t movz_w0 = 0x52800000U | (z_lo << 5);
        uint32_t movk_w0 = 0x72A00000U | (z_hi << 5);
        std::memcpy(buf.data() + p - 4, &movz_w0, sizeof(movz_w0));
        std::memcpy(buf.data() + p, &movk_w0, sizeof(movk_w0));
        ++patched_stubs;
        log << "PATCH_STUB off=0x" << std::hex << (p - 4)
            << " BL(" << stub_kind << ") -> MOV W0, #0x" << fallback_z
            << " (" << xr.detail << ")\n";
        break;
      }
    }

    if (xr.kind != "LIT_4100") {
      uint64_t win_s = is_4100
                           ? ((xr.file_off >= 48) ? (xr.file_off - 48) : 0)
                           : ((xr.file_off >= 80) ? (xr.file_off - 80) : 0);
      uint64_t win_e = is_4100 ? (xr.file_off + 128) : (xr.file_off + 160);
      if (win_e > buf.size()) win_e = buf.size();
      DumpDisasmRange(log, buf, segments, plt_map, win_s, win_e);

      if (!is_4100) {
        int btargets = 0;
        for (uint64_t p = win_s; p + 4 <= win_e && btargets < 2; p += 4) {
          uint64_t cur_va = 0;
          if (!sf_inspect::OffToVa(segments, p, cur_va)) continue;
          uint32_t ins = sf_inspect::ReadU32(buf, static_cast<size_t>(p));
          uint64_t tva = 0;
          if ((ins & 0x7E000000U) == 0x34000000U || (ins & 0xFF000010U) == 0x54000000U) {
            int64_t imm19 = sf_inspect::SignExtend((ins >> 5) & 0x7FFFFU, 19);
            tva = cur_va + static_cast<uint64_t>(imm19 * 4);
          } else {
            continue;
          }
          int64_t delta = static_cast<int64_t>(tva) - static_cast<int64_t>(xr.pc);
          if (delta < -0x2000 || delta > 0x2000) continue;
          uint64_t toff = 0;
          if (!sf_inspect::VaToOff(segments, tva, toff)) continue;
          if (toff >= win_s && toff + 32 <= win_e) continue;
          if (!dumped_branch_targets.insert(toff).second) continue;
          ++btargets;
          log << "--- BRANCH_TARGET va=0x" << std::hex << tva
              << " (from 0x" << cur_va << ") ---\n";
          uint64_t bs = (toff >= 16) ? (toff - 16) : 0;
          uint64_t be = toff + 80;
          DumpDisasmRange(log, buf, segments, plt_map, bs, be);
        }
      }
    }
  }

  bool already_applied =
      (patched_strings + patched_lens + patched_stubs + patched_zorders == 0) &&
      already_has_truncated_sv &&
      ((desired_pressed_zorder == 0 && required_zorder_mask == 0) || already_zorder_aligned);

  log << "SUMMARY has_4100=" << (has_4100_const ? 1 : 0)
      << " patched_strings=" << std::dec << patched_strings
      << " patched_lens=" << patched_lens
      << " patched_stubs=" << patched_stubs
      << " patched_zorders=" << patched_zorders
      << " already_applied=" << (already_applied ? 1 : 0)
      << " desired_zorder=0x" << std::hex << desired_pressed_zorder
      << " mask=0x" << required_zorder_mask
      << std::dec << " saw_cmp_len=" << (saw_cmp_len ? 1 : 0) << "\n";

  if (patched_strings + patched_lens + patched_stubs + patched_zorders > 0) {
    return PatchStatus::kPatched;
  }
  return already_applied ? PatchStatus::kAlreadyApplied : PatchStatus::kNoMatch;
}

}  // namespace sf_patcher
