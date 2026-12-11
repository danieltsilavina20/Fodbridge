#include "sf_fod_patcher_lib.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool ReadFile(const std::string& path, std::vector<uint8_t>& out) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return false;
  out.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "Usage:\n  " << argv[0]
              << " [--hwc <vendor_hwc_so>] [--zorder <hex>] <input_elf> <output_elf>\n  "
              << argv[0] << " --inspect-only <elf>...\n";
    return 2;
  }

  std::string first_arg = argv[1];
  if (first_arg == "--inspect-only") {
    if (argc < 3) return 2;
    for (int i = 2; i < argc; ++i) {
      std::vector<uint8_t> vbuf;
      if (!ReadFile(argv[i], vbuf)) {
        std::cout << "VENDOR_SKIP " << argv[i] << " (introuvable/illisible)\n";
        continue;
      }
      sf_patcher::InspectVendorBuffer(vbuf, argv[i], std::cout, true);
    }
    return 0;
  }

  std::string hwc_path;
  uint32_t desired_zorder = 0;
  uint32_t required_mask = 0;
  std::vector<std::string> positional;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--hwc" && i + 1 < argc) {
      hwc_path = argv[++i];
    } else if (a == "--zorder" && i + 1 < argc) {
      desired_zorder = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
    } else {
      positional.push_back(a);
    }
  }

  if (positional.size() != 2) {
    std::cerr << "Usage: " << argv[0]
              << " [--hwc <vendor_hwc_so>] [--zorder <hex>] <input_elf> <output_elf>\n";
    return 2;
  }

  if (!hwc_path.empty() && desired_zorder == 0) {
    std::vector<uint8_t> hbuf;
    if (ReadFile(hwc_path, hbuf)) {
      auto vinfo = sf_patcher::InspectVendorBuffer(hbuf, hwc_path, std::cout, false);
      desired_zorder = vinfo.recommended_pressed_zorder;
      required_mask = vinfo.recommended_zorder_mask;
    }
  }

  std::vector<uint8_t> buf;
  if (!ReadFile(positional[0], buf)) {
    std::cerr << "ERR: impossible d'ouvrir " << positional[0] << "\n";
    return 1;
  }

  std::cout << "=== ANALYSE " << positional[0] << " ===\n";
  sf_patcher::PatchStatus status =
      sf_patcher::PatchSurfaceFlingerBuffer(buf, std::cout, desired_zorder, required_mask);
  if (status != sf_patcher::PatchStatus::kPatched) {
    return static_cast<int>(status);
  }

  std::ofstream ofs(positional[1], std::ios::binary | std::ios::trunc);
  if (!ofs) {
    std::cerr << "ERR: impossible d'ecrire " << positional[1] << "\n";
    return 1;
  }
  ofs.write(reinterpret_cast<const char*>(buf.data()),
            static_cast<std::streamsize>(buf.size()));
  return ofs ? 0 : 1;
}
