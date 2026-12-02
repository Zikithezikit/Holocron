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
holocron_test(note_test holocron::note)
holocron_test(tree_test holocron::tree)
holocron_test(tx_test holocron::tx)
holocron_test(proof_test holocron::proof)
holocron_test(consensus_test holocron::consensus)
holocron_test(delivery_test holocron::delivery)
holocron_test(net_test holocron::net)
holocron_test(wallet_test holocron::wallet)

# The binaries are thin command-line wrappers; their module logic is covered by
# the tests above. These check that both entry points build and dispatch.
add_test(NAME holocrond_help COMMAND holocrond help)
add_test(NAME holocron_wallet_help COMMAND holocron-wallet help)
