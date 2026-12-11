#pragma once

#include <cctype>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace sf_inspect {

struct Segment {
  uint32_t flags = 0;
  uint64_t offset = 0;
  uint64_t vaddr = 0;
  uint64_t filesz = 0;
};

struct Section {
  std::string name;
  uint32_t type = 0;
  uint64_t flags = 0;
  uint64_t addr = 0;
  uint64_t offset = 0;
  uint64_t size = 0;
  uint32_t link = 0;
  uint64_t entsize = 0;
};

struct StringHit {
  std::string text;
  uint64_t offset = 0;
  uint64_t vaddr = 0;
};

struct EnclosingString {
  std::string text;
  uint64_t start_off = 0;
  uint64_t start_va = 0;
  uint64_t end_off = 0;
};

inline uint32_t ReadU32(const std::vector<uint8_t>& buf, size_t off) {
  uint32_t v = 0;
  std::memcpy(&v, buf.data() + off, sizeof(v));
  return v;
}

inline uint64_t ReadU64(const std::vector<uint8_t>& buf, size_t off) {
  uint64_t v = 0;
  std::memcpy(&v, buf.data() + off, sizeof(v));
  return v;
}

inline uint16_t ReadU16(const std::vector<uint8_t>& buf, size_t off) {
  uint16_t v = 0;
  std::memcpy(&v, buf.data() + off, sizeof(v));
  return v;
}

inline int64_t SignExtend(uint64_t val, int bits) {
  uint64_t m = 1ULL << (bits - 1);
  return static_cast<int64_t>((val ^ m) - m);
}

inline bool DecodeBitmaskImm32(uint32_t ins, uint32_t& out_imm) {
  uint32_t sf = (ins >> 31) & 1U;
  uint32_t n = (ins >> 22) & 1U;
  if (sf != 0 || n != 0) return false;
  uint32_t immr = (ins >> 16) & 0x3FU;
  uint32_t imms = (ins >> 10) & 0x3FU;

  // Compute element size esize from highest 0 in (~imms & 0x3f)
  uint32_t not_imms = (~imms) & 0x3FU;
  uint32_t len = 0;
  for (int bit = 5; bit >= 1; --bit) {
    if ((not_imms >> bit) & 1U) {
      len = static_cast<uint32_t>(bit);
      break;
    }
  }
  if (len == 0) return false;
  uint32_t esize = 1U << len;
  uint32_t levels = esize - 1U;
  uint32_t s = imms & levels;
  uint32_t r = immr & levels;
  if (s == levels) return false;

  uint32_t welem = (s + 1U >= 32U) ? 0xFFFFFFFFU : ((1U << (s + 1U)) - 1U);
  if (r > 0) {
    uint32_t emask = (esize >= 32U) ? 0xFFFFFFFFU : ((1U << esize) - 1U);
    welem &= emask;
    welem = ((welem >> r) | (welem << (esize - r))) & emask;
  }
  uint32_t res = 0;
  for (uint32_t shift = 0; shift < 32U; shift += esize) {
    res |= (welem << shift);
  }
  out_imm = res;
  return true;
}

inline bool ParseElf64(const std::vector<uint8_t>& buf,
                       std::vector<Segment>& segments,
                       std::vector<Section>& sections) {
  if (buf.size() < 64) return false;
  if (buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') {
    return false;
  }
  if (buf[4] != 2 || buf[5] != 1) return false;  // ELF64 little-endian

  uint64_t e_phoff = ReadU64(buf, 32);
  uint64_t e_shoff = ReadU64(buf, 40);
  uint16_t e_phentsize = ReadU16(buf, 54);
  uint16_t e_phnum = ReadU16(buf, 56);
  uint16_t e_shentsize = ReadU16(buf, 58);
  uint16_t e_shnum = ReadU16(buf, 60);
  uint16_t e_shstrndx = ReadU16(buf, 62);

  segments.clear();
  for (uint16_t i = 0; i < e_phnum; ++i) {
    size_t off = static_cast<size_t>(e_phoff + static_cast<uint64_t>(i) * e_phentsize);
    if (off + 56 > buf.size()) break;
    uint32_t p_type = ReadU32(buf, off);
    if (p_type == 1) {  // PT_LOAD
      Segment s;
      s.flags = ReadU32(buf, off + 4);
      s.offset = ReadU64(buf, off + 8);
      s.vaddr = ReadU64(buf, off + 16);
      s.filesz = ReadU64(buf, off + 32);
      segments.push_back(s);
    }
  }

  sections.clear();
  if (e_shoff != 0 && e_shnum > 0 && e_shentsize >= 64) {
    for (uint16_t i = 0; i < e_shnum; ++i) {
      size_t off = static_cast<size_t>(e_shoff + static_cast<uint64_t>(i) * e_shentsize);
      if (off + 64 > buf.size()) break;
      Section sec;
      sec.type = ReadU32(buf, off + 4);
      sec.flags = ReadU64(buf, off + 8);
      sec.addr = ReadU64(buf, off + 16);
      sec.offset = ReadU64(buf, off + 24);
      sec.size = ReadU64(buf, off + 32);
      sec.link = ReadU32(buf, off + 40);
      sec.entsize = ReadU64(buf, off + 56);
      sections.push_back(sec);
    }
    if (e_shstrndx < sections.size()) {
      const Section& strsec = sections[e_shstrndx];
      for (uint16_t i = 0; i < sections.size(); ++i) {
        size_t off = static_cast<size_t>(e_shoff + static_cast<uint64_t>(i) * e_shentsize);
        uint32_t name_off = ReadU32(buf, off);
        uint64_t pos = strsec.offset + name_off;
        if (pos < buf.size()) {
          size_t end = static_cast<size_t>(pos);
          while (end < buf.size() && buf[end] != 0) ++end;
          sections[i].name.assign(reinterpret_cast<const char*>(buf.data() + pos),
                                  end - static_cast<size_t>(pos));
        }
      }
    }
  }
  return !segments.empty();
}

inline bool OffToVa(const std::vector<Segment>& segments, uint64_t off, uint64_t& va) {
  for (const auto& s : segments) {
    if (off >= s.offset && off < s.offset + s.filesz) {
      va = s.vaddr + (off - s.offset);
      return true;
    }
  }
  return false;
}

inline bool VaToOff(const std::vector<Segment>& segments, uint64_t va, uint64_t& off) {
  for (const auto& s : segments) {
    if (va >= s.vaddr && va < s.vaddr + s.filesz) {
      off = s.offset + (va - s.vaddr);
      return true;
    }
  }
  return false;
}

inline bool IsPrintableAscii(uint8_t c) {
  return c >= 0x20 && c < 0x7f;
}

inline bool ExtractEnclosingCString(const std::vector<uint8_t>& buf,
                                    const std::vector<Segment>& segments,
                                    uint64_t hit_off,
                                    EnclosingString& out) {
  if (hit_off >= buf.size()) return false;
  uint64_t start = hit_off;
  uint64_t min_start = (hit_off > 96) ? (hit_off - 96) : 0;
  while (start > min_start && IsPrintableAscii(buf[static_cast<size_t>(start - 1)])) {
    --start;
  }
  uint64_t end = hit_off;
  uint64_t max_end = hit_off + 128;
  if (max_end > buf.size()) max_end = buf.size();
  while (end < max_end && IsPrintableAscii(buf[static_cast<size_t>(end)])) {
    ++end;
  }
  uint64_t va = 0;
  if (!OffToVa(segments, start, va)) return false;
  out.start_off = start;
  out.start_va = va;
  out.end_off = end;
  out.text.assign(reinterpret_cast<const char*>(buf.data() + start),
                  static_cast<size_t>(end - start));
  return true;
}

inline std::string ReadCStringAtVa(const std::vector<uint8_t>& buf,
                                   const std::vector<Segment>& segments,
                                   uint64_t va,
                                   size_t max_len = 96) {
  uint64_t off = 0;
  if (!VaToOff(segments, va, off) || off >= buf.size()) return "";
  std::string out;
  for (size_t i = 0; i < max_len && off + i < buf.size(); ++i) {
    uint8_t c = buf[static_cast<size_t>(off + i)];
    if (c == 0) return out;
    if (!IsPrintableAscii(c)) return "";
    out.push_back(static_cast<char>(c));
  }
  return out;
}

inline std::map<uint64_t, std::string> ResolvePltSymbols(
    const std::vector<uint8_t>& buf,
    const std::vector<Section>& sections) {
  std::map<uint64_t, std::string> plt_map;
  const Section* dynsym = nullptr;
  const Section* dynstr = nullptr;
  const Section* plt = nullptr;
  std::vector<const Section*> relas;

  for (const auto& s : sections) {
    if (s.name == ".dynsym") dynsym = &s;
    else if (s.name == ".dynstr") dynstr = &s;
    else if (s.name == ".plt") plt = &s;
    else if (s.type == 4) relas.push_back(&s);  // SHT_RELA
  }
  if (!dynsym || !dynstr || !plt) return plt_map;

  std::map<uint64_t, std::string> got_to_name;
  for (const Section* rela : relas) {
    size_t entsz = rela->entsize ? static_cast<size_t>(rela->entsize) : 24;
    for (uint64_t pos = 0; pos + entsz <= rela->size; pos += entsz) {
      size_t roff = static_cast<size_t>(rela->offset + pos);
      if (roff + 24 > buf.size()) break;
      uint64_t r_offset = ReadU64(buf, roff);
      uint64_t r_info = ReadU64(buf, roff + 8);
      uint32_t sym_idx = static_cast<uint32_t>(r_info >> 32);
      size_t sym_off = static_cast<size_t>(dynsym->offset + static_cast<uint64_t>(sym_idx) * 24);
      if (sym_off + 24 > buf.size()) continue;
      uint32_t st_name = ReadU32(buf, sym_off);
      size_t str_off = static_cast<size_t>(dynstr->offset + st_name);
      if (str_off >= buf.size()) continue;
      size_t end = str_off;
      while (end < buf.size() && buf[end] != 0) ++end;
      got_to_name[r_offset] = std::string(reinterpret_cast<const char*>(buf.data() + str_off),
                                          end - str_off);
    }
  }

  for (uint64_t off = plt->offset; off + 12 <= plt->offset + plt->size; off += 4) {
    if (off + 8 > buf.size()) break;
    uint32_t ins0 = ReadU32(buf, static_cast<size_t>(off));
    if ((ins0 & 0x9F000000U) != 0x90000000U) continue;
    uint32_t rd = ins0 & 0x1FU;
    uint64_t pc = plt->addr + (off - plt->offset);
    uint64_t immlo = (ins0 >> 29) & 0x3U;
    uint64_t immhi = (ins0 >> 5) & 0x7FFFFU;
    int64_t imm = SignExtend((immhi << 2) | immlo, 21);
    uint64_t page = (pc & ~0xFFFULL) + static_cast<uint64_t>(imm << 12);

    uint32_t ins1 = ReadU32(buf, static_cast<size_t>(off + 4));
    // LDR X17, [X16, #imm12*8] -> (ins1 & 0xFFC00000) == 0xF9400000
    if ((ins1 & 0xFFC00000U) == 0xF9400000U && ((ins1 >> 5) & 0x1FU) == rd) {
      uint64_t got_va = page + (((ins1 >> 10) & 0xFFFU) << 3);
      auto it = got_to_name.find(got_va);
      if (it != got_to_name.end()) {
        plt_map[pc] = it->second;
      }
    }
  }
  return plt_map;
}

inline std::vector<StringHit> FindStrings(const std::vector<uint8_t>& buf,
                                          const std::vector<Segment>& segments,
                                          const std::vector<std::string>& needles) {
  std::vector<StringHit> hits;
  for (const auto& needle : needles) {
    if (needle.empty()) continue;
    size_t pos = 0;
    while (pos + needle.size() <= buf.size()) {
      const void* p = std::memchr(buf.data() + pos, needle[0], buf.size() - pos);
      if (!p) break;
      size_t idx = static_cast<const uint8_t*>(p) - buf.data();
      if (idx + needle.size() <= buf.size() &&
          std::memcmp(buf.data() + idx, needle.data(), needle.size()) == 0) {
        uint64_t va = 0;
        if (OffToVa(segments, idx, va)) {
          hits.push_back({needle, idx, va});
        }
      }
      pos = idx + 1;
    }
  }
  return hits;
}

struct XrefHit {
  std::string kind;
  uint64_t pc = 0;
  uint64_t file_off = 0;
  std::string detail;
};

inline std::vector<XrefHit> ScanCodeXrefs(const std::vector<uint8_t>& buf,
                                          const std::vector<Segment>& segments,
                                          const std::vector<StringHit>& targets) {
  std::vector<XrefHit> out;
  std::map<uint64_t, std::string> target_by_va;
  for (const auto& t : targets) target_by_va[t.vaddr] = t.text;

  // Also index 8-byte pointers to target strings (e.g. static string_view / .data.rel.ro)
  for (const auto& seg : segments) {
    if (seg.flags & 1U) continue;
    uint64_t end = seg.offset + seg.filesz;
    if (end > buf.size()) end = buf.size();
    for (uint64_t off = seg.offset; off + 8 <= end; off += 8) {
      uint64_t ptr = ReadU64(buf, static_cast<size_t>(off));
      auto it = target_by_va.find(ptr);
      if (it != target_by_va.end()) {
        uint64_t pva = 0;
        if (OffToVa(segments, off, pva)) {
          target_by_va[pva] = "PTR->" + it->second;
        }
      }
    }
  }

  // Scan literal 32-bit FOD Z-order constants (0x41000030..0x4100003F) in non-exec rodata
  for (const auto& seg : segments) {
    if (seg.flags & 1U) continue;
    uint64_t end = seg.offset + seg.filesz;
    if (end > buf.size()) end = buf.size();
    for (uint64_t off = seg.offset; off + 4 <= end; off += 4) {
      uint32_t w = ReadU32(buf, static_cast<size_t>(off));
      if (w >= 0x41000030U && w <= 0x4100003FU) {
        uint64_t pva = 0;
        if (OffToVa(segments, off, pva)) {
          std::ostringstream oss;
          oss << "LIT_32=0x" << std::hex << w;
          out.push_back({"LIT_4100", pva, off, oss.str()});
          target_by_va[pva] = oss.str();
        }
      }
    }
  }

  for (const auto& seg : segments) {
    if ((seg.flags & 1U) == 0) continue;  // PF_X
    uint64_t end = seg.offset + seg.filesz;
    if (end > buf.size()) end = buf.size();
    for (uint64_t off = seg.offset; off + 4 <= end; off += 4) {
      uint32_t ins = ReadU32(buf, static_cast<size_t>(off));
      uint64_t pc = seg.vaddr + (off - seg.offset);

      // MOVK Wd/Xd, #0x4100, LSL #16
      if ((ins & 0x7FFFFFE0U) == 0x72A82000U) {
        out.push_back({"MOVK_4100", pc, off, "LSL #16 imm=0x4100"});
      }
      // MOVZ Wd/Xd, #0x4100, LSL #16
      if ((ins & 0x7FFFFFE0U) == 0x52A82000U) {
        out.push_back({"MOVZ_4100", pc, off, "LSL #16 imm=0x4100"});
      }
      // ADR Xd, label
      if ((ins & 0x9F000000U) == 0x10000000U) {
        uint64_t immlo = (ins >> 29) & 0x3U;
        uint64_t immhi = (ins >> 5) & 0x7FFFFU;
        int64_t imm = SignExtend((immhi << 2) | immlo, 21);
        uint64_t tva = pc + static_cast<uint64_t>(imm);
        auto it = target_by_va.find(tva);
        if (it != target_by_va.end()) {
          out.push_back({"ADR_XREF", pc, off, it->second});
        }
      }

      // ADRP Xd, page
      if ((ins & 0x9F000000U) == 0x90000000U) {
        uint32_t rd = ins & 0x1FU;
        uint64_t immlo = (ins >> 29) & 0x3U;
        uint64_t immhi = (ins >> 5) & 0x7FFFFU;
        int64_t imm = SignExtend((immhi << 2) | immlo, 21);
        uint64_t page = (pc & ~0xFFFULL) + static_cast<uint64_t>(imm << 12);

        for (uint64_t k = 1; k <= 8 && off + 4 * k + 4 <= end; ++k) {
          uint32_t ins2 = ReadU32(buf, static_cast<size_t>(off + 4 * k));
          // ADD Xd, Xn, #imm12
          if ((ins2 & 0xFF800000U) == 0x91000000U && ((ins2 >> 5) & 0x1FU) == rd) {
            uint32_t sh = (ins2 >> 22) & 1U;
            uint64_t imm12 = ((ins2 >> 10) & 0xFFFU) << (sh ? 12 : 0);
            uint64_t tva = page + imm12;
            auto it = target_by_va.find(tva);
            if (it != target_by_va.end()) {
              out.push_back({"STR_XREF", pc, off, it->second});
            }
          }
          // LDR Xd, [Xn, #imm12*8]
          if ((ins2 & 0xFFC00000U) == 0xF9400000U && ((ins2 >> 5) & 0x1FU) == rd) {
            uint64_t tva = page + (((ins2 >> 10) & 0xFFFU) << 3);
            auto it = target_by_va.find(tva);
            if (it != target_by_va.end()) {
              out.push_back({"LDR_XREF", pc, off, it->second});
            }
          }
          // LDR Wd, [Xn, #imm12*4]
          if ((ins2 & 0xFFC00000U) == 0xB9400000U && ((ins2 >> 5) & 0x1FU) == rd) {
            uint64_t tva = page + (((ins2 >> 10) & 0xFFFU) << 2);
            auto it = target_by_va.find(tva);
            if (it != target_by_va.end()) {
              out.push_back({"LDRW_XREF", pc, off, it->second});
            }
          }
        }
      }
    }
  }
  return out;
}

struct ElfSymbol {
  std::string name;
  uint64_t vaddr = 0;
  uint64_t file_off = 0;
  uint64_t size = 0;
};

struct ConstLoad {
  uint64_t pc = 0;
  uint64_t file_off = 0;
  uint32_t reg = 0;
  uint32_t value = 0;
};

inline bool ContainsAsciiNoCase(const std::string& hay, const std::string& needle) {
  if (needle.empty() || hay.size() < needle.size()) return false;
  for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
    bool ok = true;
    for (size_t j = 0; j < needle.size(); ++j) {
      char a = hay[i + j];
      char b = needle[j];
      if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
      if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
      if (a != b) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

inline std::vector<ElfSymbol> FindElfFunctions(
    const std::vector<uint8_t>& buf,
    const std::vector<Segment>& segments,
    const std::vector<Section>& sections,
    const std::vector<std::string>& substrings) {
  std::vector<ElfSymbol> out;
  std::map<std::pair<uint64_t, std::string>, size_t> seen;

  auto read_str = [&](const Section* strtab, uint32_t st_name) -> std::string {
    if (!strtab) return "";
    uint64_t pos = strtab->offset + st_name;
    if (pos >= buf.size()) return "";
    uint64_t limit = strtab->offset + strtab->size;
    if (limit > buf.size()) limit = buf.size();
    size_t end = static_cast<size_t>(pos);
    while (end < limit && buf[end] != 0) ++end;
    return std::string(reinterpret_cast<const char*>(buf.data() + pos),
                       end - static_cast<size_t>(pos));
  };

  for (const auto& sec : sections) {
    if (sec.type != 2U && sec.type != 11U) continue;  // SHT_SYMTAB or SHT_DYNSYM
    const Section* strtab = (sec.link < sections.size()) ? &sections[sec.link] : nullptr;
    if (!strtab) {
      const char* fallback = (sec.type == 11U) ? ".dynstr" : ".strtab";
      for (const auto& s2 : sections) {
        if (s2.name == fallback) {
          strtab = &s2;
          break;
        }
      }
    }
    size_t entsz = sec.entsize ? static_cast<size_t>(sec.entsize) : 24;
    if (entsz < 24) continue;
    for (uint64_t pos = 0; pos + entsz <= sec.size; pos += entsz) {
      size_t off = static_cast<size_t>(sec.offset + pos);
      if (off + 24 > buf.size()) break;
      uint32_t st_name = ReadU32(buf, off);
      uint8_t st_info = buf[off + 4];
      uint16_t st_shndx = ReadU16(buf, off + 6);
      uint64_t st_value = ReadU64(buf, off + 8);
      uint64_t st_size = ReadU64(buf, off + 16);
      uint8_t st_type = st_info & 0xFU;
      if (st_shndx == 0 || st_value == 0) continue;
      if (st_type != 2U && st_type != 0U) continue;  // STT_FUNC or STT_NOTYPE

      std::string name = read_str(strtab, st_name);
      if (name.empty()) continue;

      bool match = substrings.empty();
      for (const auto& sub : substrings) {
        if (ContainsAsciiNoCase(name, sub)) {
          match = true;
          break;
        }
      }
      if (!match) continue;

      uint64_t foff = 0;
      if (!VaToOff(segments, st_value, foff)) continue;
      auto key = std::make_pair(st_value, name);
      auto it = seen.find(key);
      if (it == seen.end()) {
        seen[key] = out.size();
        out.push_back({name, st_value, foff, st_size});
      } else if (out[it->second].size == 0 && st_size > 0) {
        out[it->second].size = st_size;
      }
    }
  }
  return out;
}

inline std::vector<ConstLoad> Extract32BitConstantsInRange(
    const std::vector<uint8_t>& buf,
    const std::vector<Segment>& segments,
    uint64_t start_off,
    uint64_t end_off) {
  std::vector<ConstLoad> out;
  if (start_off >= end_off || end_off > buf.size()) return out;

  bool has_val[32] = {};
  uint32_t val[32] = {};
  bool has_page[32] = {};
  uint64_t page[32] = {};

  auto maybe_record = [&](uint64_t pc, uint64_t off, uint32_t reg, uint32_t v) {
    if ((v >= 0x41000000U && v <= 0x4100FFFFU) ||
        (v >= 0x20000000U && v <= 0x2000FFFFU)) {
      out.push_back({pc, off, reg, v});
    }
  };

  for (uint64_t off = start_off; off + 4 <= end_off; off += 4) {
    uint64_t pc = 0;
    if (!OffToVa(segments, off, pc)) continue;
    uint32_t ins = ReadU32(buf, static_cast<size_t>(off));

    if ((ins & 0x7F800000U) == 0x52800000U) {  // MOVZ
      uint32_t hw = (ins >> 21) & 3U;
      uint32_t imm16 = (ins >> 5) & 0xFFFFU;
      uint32_t rd = ins & 0x1FU;
      has_page[rd] = false;
      if (hw <= 1U && rd < 31U) {
        val[rd] = imm16 << (hw * 16U);
        has_val[rd] = true;
        maybe_record(pc, off, rd, val[rd]);
      } else {
        has_val[rd] = false;
      }
    } else if ((ins & 0x7F800000U) == 0x72800000U) {  // MOVK
      uint32_t hw = (ins >> 21) & 3U;
      uint32_t imm16 = (ins >> 5) & 0xFFFFU;
      uint32_t rd = ins & 0x1FU;
      has_page[rd] = false;
      if (hw <= 1U && rd < 31U) {
        uint32_t mask = 0xFFFFU << (hw * 16U);
        if (has_val[rd]) {
          val[rd] = (val[rd] & ~mask) | (imm16 << (hw * 16U));
          maybe_record(pc, off, rd, val[rd]);
        } else if (hw == 1U && (imm16 == 0x4100U || imm16 == 0x2000U)) {
          val[rd] = imm16 << 16U;
          has_val[rd] = true;
          maybe_record(pc, off, rd, val[rd]);
        }
      }
    } else if ((ins & 0x7FE0FFE0U) == 0x2A0003E0U) {  // MOV Wd/Xd, Wm/Xm
      uint32_t rm = (ins >> 16) & 0x1FU;
      uint32_t rd = ins & 0x1FU;
      has_page[rd] = false;
      if (rd < 31U) {
        if (rm == 31U) {
          val[rd] = 0;
          has_val[rd] = true;
        } else {
          has_val[rd] = has_val[rm];
          val[rd] = val[rm];
        }
      }
    } else if ((ins & 0x7F800000U) == 0x11000000U ||
               (ins & 0x7F800000U) == 0x51000000U) {  // ADD / SUB imm
      bool is_sub = (ins & 0x40000000U) != 0;
      uint32_t sh = (ins >> 22) & 1U;
      uint32_t imm12 = ((ins >> 10) & 0xFFFU) << (sh ? 12U : 0U);
      uint32_t rn = (ins >> 5) & 0x1FU;
      uint32_t rd = ins & 0x1FU;
      has_page[rd] = false;
      if (rd < 31U && rn < 31U && has_val[rn]) {
        val[rd] = is_sub ? (val[rn] - imm12) : (val[rn] + imm12);
        has_val[rd] = true;
        maybe_record(pc, off, rd, val[rd]);
      } else {
        has_val[rd] = false;
      }
    } else if ((ins & 0xFF000000U) == 0x18000000U) {  // LDR Wd, literal
      uint32_t rd = ins & 0x1FU;
      int64_t imm19 = SignExtend((ins >> 5) & 0x7FFFFU, 19);
      uint64_t tva = pc + static_cast<uint64_t>(imm19 * 4);
      uint64_t toff = 0;
      has_page[rd] = false;
      if (rd < 31U && VaToOff(segments, tva, toff) && toff + 4 <= buf.size()) {
        val[rd] = ReadU32(buf, static_cast<size_t>(toff));
        has_val[rd] = true;
        maybe_record(pc, off, rd, val[rd]);
      } else {
        has_val[rd] = false;
      }
    } else if ((ins & 0x9F000000U) == 0x90000000U) {  // ADRP
      uint32_t rd = ins & 0x1FU;
      uint64_t immlo = (ins >> 29) & 0x3U;
      uint64_t immhi = (ins >> 5) & 0x7FFFFU;
      int64_t imm = SignExtend((immhi << 2) | immlo, 21);
      page[rd] = (pc & ~0xFFFULL) + static_cast<uint64_t>(imm << 12);
      has_page[rd] = true;
      has_val[rd] = false;
    } else if ((ins & 0xFFC00000U) == 0xB9400000U) {  // LDR Wd, [Xn, #imm]
      uint32_t rt = ins & 0x1FU;
      uint32_t rn = (ins >> 5) & 0x1FU;
      uint64_t imm = ((ins >> 10) & 0xFFFU) << 2;
      if (rt < 31U && rn < 31U && has_page[rn]) {
        uint64_t tva = page[rn] + imm;
        uint64_t toff = 0;
        if (VaToOff(segments, tva, toff) && toff + 4 <= buf.size()) {
          val[rt] = ReadU32(buf, static_cast<size_t>(toff));
          has_val[rt] = true;
          maybe_record(pc, off, rt, val[rt]);
        } else {
          has_val[rt] = false;
        }
      } else {
        has_val[rt] = false;
      }
      has_page[rt] = false;
    } else if ((ins & 0xFC000000U) == 0x94000000U ||
               (ins & 0xFFFFFC1FU) == 0xD63F0000U) {  // BL / BLR
      for (int r = 0; r <= 18; ++r) {
        has_val[r] = false;
        has_page[r] = false;
      }
    }
  }
  return out;
}

inline bool IsStubReturnFunc(const std::vector<uint8_t>& buf,
                             const std::vector<Segment>& segments,
                             uint64_t target_va,
                             std::string& summary) {
  uint64_t toff = 0;
  if (!VaToOff(segments, target_va, toff) || toff + 4 > buf.size()) return false;
  uint32_t i0 = ReadU32(buf, static_cast<size_t>(toff));
  if (i0 == 0xD65F03C0U) {
    summary = "RET";
    return true;
  }
  if (toff + 8 <= buf.size() && (i0 == 0xD503245FU || i0 == 0xD503241FU || i0 == 0xD503249FU)) {
    uint32_t i1 = ReadU32(buf, static_cast<size_t>(toff + 4));
    if (i1 == 0xD65F03C0U) {
      summary = "BTI; RET";
      return true;
    }
  }
  if (toff + 8 <= buf.size() && (i0 & 0xFFE0FFE0U) == 0x2A0003E0U) {
    uint32_t i1 = ReadU32(buf, static_cast<size_t>(toff + 4));
    if (i1 == 0xD65F03C0U) {
      summary = "MOV W0, Wm; RET";
      return true;
    }
  }
  return false;
}

inline std::string DescribeInsn(const std::vector<uint8_t>& buf,
                                const std::vector<Segment>& segments,
                                const std::map<uint64_t, std::string>& plt_map,
                                uint64_t pc,
                                uint32_t ins,
                                uint32_t next_ins) {
  static const char* kCondNames[16] = {
      "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC",
      "HI", "LS", "GE", "LT", "GT", "LE", "AL", "NV"};
  std::ostringstream oss;
  oss << "0x" << std::hex << pc << ": " << std::setw(8) << std::setfill('0') << ins;

  if ((ins & 0x9F000000U) == 0x90000000U) {
    uint32_t rd = ins & 0x1FU;
    uint64_t immlo = (ins >> 29) & 0x3U;
    uint64_t immhi = (ins >> 5) & 0x7FFFFU;
    int64_t imm = SignExtend((immhi << 2) | immlo, 21);
    uint64_t page = (pc & ~0xFFFULL) + static_cast<uint64_t>(imm << 12);
    oss << "  ADRP X" << std::dec << rd << ", 0x" << std::hex << page;
    if ((next_ins & 0xFF800000U) == 0x91000000U && ((next_ins >> 5) & 0x1FU) == rd) {
      uint32_t sh = (next_ins >> 22) & 1U;
      uint64_t imm12 = ((next_ins >> 10) & 0xFFFU) << (sh ? 12 : 0);
      std::string s = ReadCStringAtVa(buf, segments, page + imm12);
      if (!s.empty()) oss << "  ; str=\"" << s << "\"";
    }
  } else if ((ins & 0x9F000000U) == 0x10000000U) {
    uint32_t rd = ins & 0x1FU;
    uint64_t immlo = (ins >> 29) & 0x3U;
    uint64_t immhi = (ins >> 5) & 0x7FFFFU;
    int64_t imm = SignExtend((immhi << 2) | immlo, 21);
    uint64_t target = pc + static_cast<uint64_t>(imm);
    oss << "  ADR X" << std::dec << rd << ", 0x" << std::hex << target;
    std::string s = ReadCStringAtVa(buf, segments, target);
    if (!s.empty()) oss << "  ; str=\"" << s << "\"";
  } else if ((ins & 0x7F800000U) == 0x11000000U ||
             (ins & 0x7F800000U) == 0x51000000U) {
    uint32_t sf = (ins >> 31) & 1U;
    bool is_sub = (ins & 0x40000000U) != 0;
    uint32_t rd = ins & 0x1FU;
    uint32_t rn = (ins >> 5) & 0x1FU;
    uint32_t sh = (ins >> 22) & 1U;
    uint64_t imm12 = ((ins >> 10) & 0xFFFU) << (sh ? 12 : 0);
    const char* rp = sf ? "X" : "W";
    oss << (is_sub ? "  SUB " : "  ADD ") << rp << std::dec << rd << ", " << rp << rn
        << ", #0x" << std::hex << imm12;
  } else if ((ins & 0xFFC00000U) == 0xF9400000U) {
    uint32_t rt = ins & 0x1FU;
    uint32_t rn = (ins >> 5) & 0x1FU;
    uint64_t imm = ((ins >> 10) & 0xFFFU) << 3;
    oss << "  LDR X" << std::dec << rt << ", [X" << rn << ", #0x" << std::hex << imm << "]";
  } else if ((ins & 0xFFC00000U) == 0xB9400000U) {
    uint32_t rt = ins & 0x1FU;
    uint32_t rn = (ins >> 5) & 0x1FU;
    uint64_t imm = ((ins >> 10) & 0xFFFU) << 2;
    oss << "  LDR W" << std::dec << rt << ", [X" << rn << ", #0x" << std::hex << imm << "]";
  } else if ((ins & 0xFFC00000U) == 0xB9000000U) {
    uint32_t rt = ins & 0x1FU;
    uint32_t rn = (ins >> 5) & 0x1FU;
    uint64_t imm = ((ins >> 10) & 0xFFFU) << 2;
    oss << "  STR W" << std::dec << rt << ", [X" << rn << ", #0x" << std::hex << imm << "]";
  } else if ((ins & 0xBF000000U) == 0x18000000U) {
    bool is64 = (ins >> 30) & 1U;
    uint32_t rt = ins & 0x1FU;
    int64_t imm19 = SignExtend((ins >> 5) & 0x7FFFFU, 19);
    uint64_t target = pc + static_cast<uint64_t>(imm19 * 4);
    oss << "  LDR " << (is64 ? "X" : "W") << std::dec << rt << ", 0x" << std::hex << target;
    uint64_t toff = 0;
    if (VaToOff(segments, target, toff)) {
      if (!is64 && toff + 4 <= buf.size()) {
        oss << "  ; lit=0x" << std::hex << ReadU32(buf, static_cast<size_t>(toff));
      } else if (is64 && toff + 8 <= buf.size()) {
        oss << "  ; lit=0x" << std::hex << ReadU64(buf, static_cast<size_t>(toff));
      }
    }
  } else if ((ins & 0x7F800000U) == 0x52800000U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t hw = (ins >> 21) & 3U;
    uint32_t imm16 = (ins >> 5) & 0xFFFFU;
    uint32_t rd = ins & 0x1FU;
    oss << "  MOVZ " << (sf ? "X" : "W") << std::dec << rd << ", #0x" << std::hex << imm16
        << ", LSL #" << std::dec << (hw * 16);
  } else if ((ins & 0x7F800000U) == 0x72800000U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t hw = (ins >> 21) & 3U;
    uint32_t imm16 = (ins >> 5) & 0xFFFFU;
    uint32_t rd = ins & 0x1FU;
    oss << "  MOVK " << (sf ? "X" : "W") << std::dec << rd << ", #0x" << std::hex << imm16
        << ", LSL #" << std::dec << (hw * 16);
  } else if ((ins & 0x7F800000U) == 0x12800000U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t hw = (ins >> 21) & 3U;
    uint32_t imm16 = (ins >> 5) & 0xFFFFU;
    uint32_t rd = ins & 0x1FU;
    oss << "  MOVN " << (sf ? "X" : "W") << std::dec << rd << ", #0x" << std::hex << imm16
        << ", LSL #" << std::dec << (hw * 16);
  } else if ((ins & 0x7FE0FFE0U) == 0x2A0003E0U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t rm = (ins >> 16) & 0x1FU;
    uint32_t rd = ins & 0x1FU;
    oss << "  MOV " << (sf ? "X" : "W") << std::dec << rd << ", " << (sf ? "X" : "W") << rm;
  } else if ((ins & 0x7FE00C00U) == 0x1A800000U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t op = (ins >> 30) & 1U;
    uint32_t o2 = (ins >> 10) & 1U;
    uint32_t cond = (ins >> 12) & 0xFU;
    uint32_t rn = (ins >> 5) & 0x1FU;
    uint32_t rm = (ins >> 16) & 0x1FU;
    uint32_t rd = ins & 0x1FU;
    const char* mnem = (op == 0) ? (o2 ? "CSINC" : "CSEL") : (o2 ? "CSNEG" : "CSINV");
    const char* rp = sf ? "X" : "W";
    oss << "  " << mnem << " " << rp << std::dec << rd << ", " << rp << rn << ", " << rp << rm
        << ", " << kCondNames[cond];
  } else if ((ins & 0x7F800000U) == 0x71000000U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t sh = (ins >> 22) & 1U;
    uint64_t imm12 = ((ins >> 10) & 0xFFFU) << (sh ? 12 : 0);
    uint32_t rn = (ins >> 5) & 0x1FU;
    uint32_t rd = ins & 0x1FU;
    if (rd == 31) {
      oss << "  CMP " << (sf ? "X" : "W") << std::dec << rn << ", #" << imm12
          << " (0x" << std::hex << imm12 << ")";
    } else {
      oss << "  SUBS " << (sf ? "X" : "W") << std::dec << rd << ", " << (sf ? "X" : "W") << rn
          << ", #0x" << std::hex << imm12;
    }
  } else if ((ins & 0x7F800000U) == 0x31000000U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t sh = (ins >> 22) & 1U;
    uint64_t imm12 = ((ins >> 10) & 0xFFFU) << (sh ? 12 : 0);
    uint32_t rn = (ins >> 5) & 0x1FU;
    uint32_t rd = ins & 0x1FU;
    if (rd == 31) {
      oss << "  CMN " << (sf ? "X" : "W") << std::dec << rn << ", #0x" << std::hex << imm12;
    } else {
      oss << "  ADDS " << (sf ? "X" : "W") << std::dec << rd << ", " << (sf ? "X" : "W") << rn
          << ", #0x" << std::hex << imm12;
    }
  } else if ((ins & 0x1F800000U) == 0x12000000U) {
    uint32_t opc = (ins >> 29) & 3U;
    uint32_t imm = 0;
    if (DecodeBitmaskImm32(ins, imm)) {
      uint32_t rn = (ins >> 5) & 0x1FU;
      uint32_t rd = ins & 0x1FU;
      if (opc == 3U && rd == 31U) {
        oss << "  TST W" << std::dec << rn << ", #0x" << std::hex << imm;
      } else if (opc == 1U && rn == 31U) {
        oss << "  MOV W" << std::dec << rd << ", #0x" << std::hex << imm;
      } else {
        static const char* kLogOps[4] = {"AND", "ORR", "EOR", "ANDS"};
        oss << "  " << kLogOps[opc] << " W" << std::dec << rd << ", W" << rn
            << ", #0x" << std::hex << imm;
      }
    }
  } else if ((ins & 0xFC000000U) == 0x94000000U) {
    int64_t imm26 = SignExtend(ins & 0x3FFFFFFU, 26);
    uint64_t target = pc + static_cast<uint64_t>(imm26 * 4);
    oss << "  BL 0x" << std::hex << target;
    auto it = plt_map.find(target);
    if (it != plt_map.end()) {
      oss << "  ; " << it->second;
    } else {
      std::string stub;
      if (IsStubReturnFunc(buf, segments, target, stub)) {
        oss << "  ; local_stub(" << stub << ")";
      }
    }
  } else if ((ins & 0xFFFFFC1FU) == 0xD63F0000U) {
    uint32_t rn = (ins >> 5) & 0x1FU;
    oss << "  BLR X" << std::dec << rn;
  } else if ((ins & 0xFC000000U) == 0x14000000U) {
    int64_t imm26 = SignExtend(ins & 0x3FFFFFFU, 26);
    uint64_t target = pc + static_cast<uint64_t>(imm26 * 4);
    oss << "  B 0x" << std::hex << target;
    auto it = plt_map.find(target);
    if (it != plt_map.end()) oss << "  ; " << it->second;
  } else if ((ins & 0xFF000010U) == 0x54000000U) {
    int64_t imm19 = SignExtend((ins >> 5) & 0x7FFFFU, 19);
    uint64_t target = pc + static_cast<uint64_t>(imm19 * 4);
    oss << "  B." << kCondNames[ins & 0xFU] << " 0x" << std::hex << target;
  } else if ((ins & 0x7E000000U) == 0x34000000U) {
    uint32_t sf = (ins >> 31) & 1U;
    uint32_t op = (ins >> 24) & 1U;
    int64_t imm19 = SignExtend((ins >> 5) & 0x7FFFFU, 19);
    uint32_t rt = ins & 0x1FU;
    oss << (op ? "  CBNZ " : "  CBZ ") << (sf ? "X" : "W") << std::dec << rt << ", 0x"
        << std::hex << (pc + static_cast<uint64_t>(imm19 * 4));
  } else if ((ins & 0x7E000000U) == 0x36000000U) {
    uint32_t b5 = (ins >> 31) & 1U;
    uint32_t op = (ins >> 24) & 1U;
    uint32_t b40 = (ins >> 19) & 0x1FU;
    int64_t imm14 = SignExtend((ins >> 5) & 0x3FFFU, 14);
    uint32_t rt = ins & 0x1FU;
    oss << (op ? "  TBNZ " : "  TBZ ") << (b5 ? "X" : "W") << std::dec << rt
        << ", #" << ((b5 << 5) | b40) << ", 0x" << std::hex
        << (pc + static_cast<uint64_t>(imm14 * 4));
  } else if (ins == 0xD65F03C0U) {
    oss << "  RET";
  } else if (ins == 0xD503201FU) {
    oss << "  NOP";
  }
  return oss.str();
}

}  // namespace sf_inspect
