// Links every module and checks the build wiring. Replace with real tests per module.
#include <cstdlib>
#include <iostream>

#include "holocron/consensus/consensus.hpp"
#include "holocron/core/core.hpp"
#include "holocron/wallet/wallet.hpp"

int main() {
  if (holocron::core::kSpecVersion != "0.1.0") {
    std::cerr << "unexpected spec version\n";
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
