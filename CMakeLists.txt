cmake_minimum_required(VERSION 3.28)
project(holocron VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# No C++20 modules; scanning adds GCC-only flags that break clang-tidy.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

include(cmake/Hardening.cmake)
include(cmake/HolocronModule.cmake)

# Modules, in dependency order. Each maps to one spec area (see CLAUDE.md).
add_subdirectory(src/core)
add_subdirectory(src/crypto)
add_subdirectory(src/keys)
add_subdirectory(src/note)
add_subdirectory(src/tree)
add_subdirectory(src/tx)
add_subdirectory(src/proof)
add_subdirectory(src/consensus)
add_subdirectory(src/delivery)
add_subdirectory(src/net)
add_subdirectory(src/wallet)

add_subdirectory(apps/holocrond)
add_subdirectory(apps/holocron-wallet)

include(CTest)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
