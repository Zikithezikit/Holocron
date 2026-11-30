# Warnings, hardening and sanitizers applied to every Holocron target via holocron_harden().

option(HOLOCRON_WERROR "Treat warnings as errors" ON)
option(HOLOCRON_SANITIZE "Build with ASan + UBSan" OFF)

function(holocron_harden target)
  target_compile_options(${target} PRIVATE
    -Wall -Wextra -Wpedantic
    -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast
    -Wnull-dereference -Wcast-qual -Wformat=2 -Wimplicit-fallthrough
    -Wnon-virtual-dtor -Woverloaded-virtual
    $<$<BOOL:${HOLOCRON_WERROR}>:-Werror>
    -fstack-protector-strong -fstack-clash-protection
    $<$<CXX_COMPILER_ID:GNU>:-Wuseless-cast -Wduplicated-cond -Wlogical-op>)

  # Bounds-checked operator[] and friends in libstdc++/libc++, all build types.
  target_compile_definitions(${target} PRIVATE
    _GLIBCXX_ASSERTIONS _LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE
    $<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=3>)

  target_link_options(${target} PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack)

  if(HOLOCRON_SANITIZE)
    target_compile_options(${target} PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=address,undefined)
  endif()
endfunction()
