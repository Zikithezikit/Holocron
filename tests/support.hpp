#pragma once
// Minimal assertion helpers for the plain test executables. No framework:
// every check prints the expression and the failing file:line.

#include <iostream>
#include <string_view>

namespace holocron::test {

[[nodiscard]] inline int& failure_count() noexcept {
  static int count = 0;
  return count;
}

inline void check(bool condition, const char* expression, const char* file, int line) {
  if (!condition) {
    std::cerr << file << ':' << line << ": check failed: " << expression << '\n';
    ++failure_count();
  }
}

inline void check_equal(std::string_view actual, std::string_view expected, const char* file,
                        int line) {
  if (actual != expected) {
    std::cerr << file << ':' << line << ": expected '" << expected << "', got '" << actual << "'\n";
    ++failure_count();
  }
}

template <class A, class B>
inline void check_values(const A& actual, const B& expected, const char* expression,
                         const char* file, int line) {
  if (!(actual == expected)) {
    std::cerr << file << ':' << line << ": check failed: " << expression << '\n';
    ++failure_count();
  }
}

inline int finish() {
  if (failure_count() == 0) {
    std::cout << "all checks passed\n";
    return 0;
  }
  std::cerr << failure_count() << " check(s) failed\n";
  return 1;
}

}  // namespace holocron::test

// NOLINTBEGIN(cppcoreguidelines-macro-usage)
#define CHECK(condition) ::holocron::test::check((condition), #condition, __FILE__, __LINE__)
#define CHECK_EQ(actual, expected) \
  ::holocron::test::check_values((actual), (expected), #actual " == " #expected, __FILE__, __LINE__)
#define CHECK_HEX(actual, expected) \
  ::holocron::test::check_equal((actual), (expected), __FILE__, __LINE__)
// NOLINTEND(cppcoreguidelines-macro-usage)
