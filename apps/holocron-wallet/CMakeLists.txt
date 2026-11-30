add_executable(holocron-wallet main.cpp)
target_link_libraries(holocron-wallet PRIVATE holocron::wallet)
holocron_harden(holocron-wallet)
