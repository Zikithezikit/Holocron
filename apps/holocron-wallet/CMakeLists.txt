add_executable(holocron-wallet main.cpp)
target_include_directories(holocron-wallet PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(holocron-wallet PRIVATE holocron::wallet)
holocron_harden(holocron-wallet)
