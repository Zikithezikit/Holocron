#pragma once
// Spec: Notation, Appendix B (domain separation tags).
// Skeleton only: no protocol logic yet.

#include <string_view>

namespace holocron::core {

// Spec version this code targets (HOLO-AG-1: everything carries a version).
inline constexpr std::string_view kSpecVersion = "0.1.0";

}  // namespace holocron::core
