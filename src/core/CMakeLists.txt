holocron_module(core)
target_sources(holocron_core PRIVATE src/core.cpp)
find_package(OpenSSL REQUIRED)
target_link_libraries(holocron_core PRIVATE OpenSSL::Crypto)
