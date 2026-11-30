# shortcut: plain assert-style tests with no framework; add GoogleTest/Catch2 once real logic lands.
function(holocron_test name)
  add_executable(${name} ${name}.cpp)
  target_link_libraries(${name} PRIVATE ${ARGN})
  holocron_harden(${name})
  add_test(NAME ${name} COMMAND ${name})
endfunction()

holocron_test(smoke_test holocron::wallet holocron::consensus)
holocron_test(core_test holocron::core)
holocron_test(crypto_test holocron::crypto)
holocron_test(keys_test holocron::keys)
