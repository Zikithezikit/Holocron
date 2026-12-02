add_executable(holocrond main.cpp)
target_include_directories(holocrond PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(holocrond PRIVATE holocron::consensus holocron::net)
holocron_harden(holocrond)
