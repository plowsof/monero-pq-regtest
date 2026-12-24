# Post-quantum migration proof of concept, for regtest only.

include_directories(${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/src/crypto)

# the cake scheme of equation 8 needs libsecp256k1; without it that scheme is refused
find_path(SECP256K1_INCLUDE_DIR secp256k1.h)
find_library(SECP256K1_LIBRARY secp256k1)
if(SECP256K1_INCLUDE_DIR AND SECP256K1_LIBRARY)
  message(STATUS "PQ migration: libsecp256k1 found, the cake scheme is on")
  add_definitions(-DPQ_HAVE_SECP256K1)
  include_directories(${SECP256K1_INCLUDE_DIR})
else()
  message(STATUS "PQ migration: libsecp256k1 not found, the cake scheme is refused")
  set(SECP256K1_LIBRARY "")
endif()

monero_add_library(pq_migration
  pq_hf16_monero.cpp
  pq_migration.cpp)
target_link_libraries(pq_migration
  PUBLIC
    cryptonote_core
    mnemonics
    ringct
    cncrypto
    epee
    ${SODIUM_LIBRARY}
    ${SECP256K1_LIBRARY}
  PRIVATE
    ${EXTRA_LIBRARIES})

monero_add_executable(pq_wallet_seed
  wallet_seed.cpp)
target_link_libraries(pq_wallet_seed
  PRIVATE
    pq_migration
    cryptonote_basic
    mnemonics
    cncrypto
    epee
    ${SODIUM_LIBRARY}
    ${Boost_PROGRAM_OPTIONS_LIBRARY}
    ${Boost_THREAD_LIBRARY}
    ${CMAKE_THREAD_LIBS_INIT}
    ${EXTRA_LIBRARIES})
set_property(TARGET pq_wallet_seed PROPERTY OUTPUT_NAME "pq-wallet-seed")
install(TARGETS pq_wallet_seed DESTINATION bin)

# the rules of the turnstile: what is counted, and what is refused
monero_add_executable(pq_turnstile_test
  turnstile_test.cpp)
target_link_libraries(pq_turnstile_test
  PRIVATE
    pq_migration
    cncrypto
    epee
    ${SODIUM_LIBRARY}
    ${CMAKE_THREAD_LIBS_INIT}
    ${EXTRA_LIBRARIES})
set_property(TARGET pq_turnstile_test PROPERTY OUTPUT_NAME "pq-turnstile-test")

# CPU benchmark: standard RingCT spend against a PQ migration
monero_add_executable(pq_bench
  bench.cpp)
target_link_libraries(pq_bench
  PRIVATE
    pq_migration
    ringct
    device
    cncrypto
    epee
    ${SODIUM_LIBRARY}
    ${Boost_PROGRAM_OPTIONS_LIBRARY}
    ${Boost_THREAD_LIBRARY}
    ${CMAKE_THREAD_LIBS_INIT}
    ${EXTRA_LIBRARIES})
set_property(TARGET pq_bench PROPERTY OUTPUT_NAME "pq-bench")
install(TARGETS pq_bench DESTINATION bin)
