holocron_module(crypto DEPS core)
find_package(OpenSSL REQUIRED)
target_link_libraries(holocron_crypto PRIVATE OpenSSL::Crypto)
target_sources(holocron_crypto PRIVATE src/crypto.cpp)
