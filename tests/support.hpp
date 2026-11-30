#pragma once
// Minimal assertion helpers for the plain test executables. No framework:
// every check prints the expression and the failing file:line.

#include <cstdio>
#include <string>
#include <string_view>

namespace holocron::test {

inline int g_failures = 0;

inline void check(bool condition, const char* expression, const char* file, int line) {
  if (!condition) {
    std::fprintf(stderr, "%s:%d: check failed: %s\n", file, line, expression);
    ++g_failures;
  }
}

inline void check_equal(std::string_view actual, std::string_view expected, const char* file,
                        int line) {
  if (actual != expected) {
    std::fprintf(stderr, "%s:%d: expected '%s', got '%s'\n", file, line,
                 std::string(expected).c_str(), std::string(actual).c_str());
    ++g_failures;
  }
}

template <class A, class B>
inline void check_values(const A& actual, const B& expected, const char* expression,
                         const char* file, int line) {
  if (!(actual == expected)) {
    std::fprintf(stderr, "%s:%d: check failed: %s\n", file, line, expression);
    ++g_failures;
  }
}

inline int finish() {
  if (g_failures == 0) {
    std::printf("all checks passed\n");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}

}  // namespace holocron::test

#define CHECK(condition) ::holocron::test::check((condition), #condition, __FILE__, __LINE__)
#define CHECK_EQ(actual, expected) \
  ::holocron::test::check_values((actual), (expected), #actual " == " #expected, __FILE__, __LINE__)
#define CHECK_HEX(actual, expected) \
  ::holocron::test::check_equal((actual), (expected), __FILE__, __LINE__)
