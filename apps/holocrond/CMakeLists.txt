add_executable(holocrond main.cpp)
target_link_libraries(holocrond PRIVATE holocron::consensus holocron::net)
holocron_harden(holocrond)
