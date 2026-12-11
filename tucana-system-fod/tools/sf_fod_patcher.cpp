#include "sf_fod_patcher_lib.hpp"

#include <fstream>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
  if (argc < 3) {
    std::cerr << "Usage: " << argv[0] << " <input_elf> <output_elf>\n";
    return 2;
  }
  std::ifstream ifs(argv[1], std::ios::binary);
  if (!ifs) {
    std::cerr << "ERR: impossible d'ouvrir " << argv[1] << "\n";
    return 1;
  }
  std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());

  std::cout << "=== ANALYSE " << argv[1] << " ===\n";
  sf_patcher::PatchStatus status = sf_patcher::PatchSurfaceFlingerBuffer(buf, std::cout);
  if (status != sf_patcher::PatchStatus::kPatched) {
    return static_cast<int>(status);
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
