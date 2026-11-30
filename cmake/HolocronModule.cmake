# holocron_module(<name> [DEPS <module>...])
# Builds src/<name> as holocron::<name>. Sources are listed in the module's
# CMakeLists via target_sources; DEPS enforce the layering in CLAUDE.md.
function(holocron_module name)
  cmake_parse_arguments(ARG "" "" "DEPS" ${ARGN})
  add_library(holocron_${name} STATIC)
  add_library(holocron::${name} ALIAS holocron_${name})
  target_include_directories(holocron_${name} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
  foreach(dep IN LISTS ARG_DEPS)
    target_link_libraries(holocron_${name} PUBLIC holocron::${dep})
  endforeach()
  holocron_harden(holocron_${name})
endfunction()
