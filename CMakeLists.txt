cmake_minimum_required(VERSION 3.16)
project(os_final_team9 CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)  # lets VS Code find headers and flags
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

# Hardening flags from the handout (Step 4f).
add_compile_options(-Wall -Wextra -fstack-protector-strong)
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
  add_compile_definitions(_FORTIFY_SOURCE=2)
endif()

# cmake -DSANITIZE=address  or  -DSANITIZE=thread
set(SANITIZE "" CACHE STRING "address or thread")
if(SANITIZE)
  add_compile_options(-fsanitize=${SANITIZE} -fno-omit-frame-pointer)
  add_link_options(-fsanitize=${SANITIZE})
endif()

find_package(Threads REQUIRED)
# On a Mac, OpenSSL comes from Homebrew (brew install openssl@3), which CMake
# doesn't look in by default.
if(APPLE AND NOT OPENSSL_ROOT_DIR)
  execute_process(COMMAND brew --prefix openssl@3 OUTPUT_VARIABLE BREW_OPENSSL
                  OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  if(BREW_OPENSSL)
    set(OPENSSL_ROOT_DIR ${BREW_OPENSSL})
  endif()
endif()
find_package(OpenSSL REQUIRED)              # TLS
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium) # Argon2id, HMAC, random bytes

# Shared code used by both the server and the client.
add_library(common STATIC
  src/common/protocol.cpp
  src/common/net.cpp
  src/common/crypto.cpp
  src/common/transport.cpp
)
target_include_directories(common PUBLIC src ${SODIUM_INCLUDE_DIRS})
target_link_directories(common PUBLIC ${SODIUM_LIBRARY_DIRS})
target_link_libraries(common PUBLIC Threads::Threads OpenSSL::SSL OpenSSL::Crypto ${SODIUM_LIBRARIES})

# Server code as a library so tests can start a server inside the test.
add_library(server_lib STATIC
  src/server/server.cpp
  src/server/handlers.cpp
  src/server/dedup.cpp
  src/security/user_store.cpp
  src/security/login_guard.cpp

    src/server/persistence.cpp

    src/server/log_client.cpp
)
target_link_libraries(server_lib PUBLIC common)

add_library(client_lib STATIC
  src/client/rpc_client.cpp
  src/client/chat_api.cpp
)
target_link_libraries(client_lib PUBLIC common)

add_executable(chat_server src/server/main.cpp)
target_link_libraries(chat_server server_lib)

add_executable(chat_client src/client/main.cpp)
target_link_libraries(chat_client client_lib)

add_executable(echo_server src/echo/echo_server.cpp)
target_link_libraries(echo_server common)

# Attack lab (Step 4g): run it against a live server, see tests/run_attack_lab.sh
add_executable(attacker tests/attacker.cpp)
target_link_libraries(attacker common)

enable_testing()

# Throwaway self-signed TLS cert just for the tests.
set(TEST_CERT_DIR ${CMAKE_BINARY_DIR}/test_certs)
add_custom_command(
  OUTPUT ${TEST_CERT_DIR}/server.crt ${TEST_CERT_DIR}/server.key
  COMMAND ${CMAKE_SOURCE_DIR}/scripts/make_certs.sh ${TEST_CERT_DIR}
  # A second, unrelated cert: the "man in the middle" in rpc_test.
  COMMAND ${CMAKE_SOURCE_DIR}/scripts/make_certs.sh ${TEST_CERT_DIR}/other
  COMMENT "Making test TLS certificates")
add_custom_target(test_certs ALL DEPENDS ${TEST_CERT_DIR}/server.crt)

add_executable(protocol_test tests/protocol_test.cpp)
target_link_libraries(protocol_test common)
add_test(NAME protocol_test COMMAND protocol_test)

add_executable(security_test tests/security_test.cpp)
target_link_libraries(security_test server_lib)
add_test(NAME security_test COMMAND security_test)

add_executable(rpc_test tests/rpc_test.cpp)
target_link_libraries(rpc_test server_lib client_lib)
target_compile_definitions(rpc_test PRIVATE TEST_CERT_DIR="${TEST_CERT_DIR}")
add_dependencies(rpc_test test_certs)
add_test(NAME rpc_test COMMAND rpc_test)

# Step 9 benchmark (not a test, run it by hand: ./bench_rpc)
add_executable(bench_rpc tests/bench_rpc.cpp)
target_link_libraries(bench_rpc server_lib client_lib)
target_compile_definitions(bench_rpc PRIVATE TEST_CERT_DIR="${TEST_CERT_DIR}")
add_dependencies(bench_rpc test_certs)

add_test(NAME attack_lab
  COMMAND ${CMAKE_SOURCE_DIR}/tests/run_attack_lab.sh ${CMAKE_BINARY_DIR})

# Student B - Step 5

if(NOT TARGET log_server)
    add_executable(log_server
        src/logger/log_server.cpp
    )
endif()

if(NOT TARGET cache_test)
    add_executable(cache_test
        tests/cache_test.cpp
    )
    target_link_libraries(cache_test PRIVATE Threads::Threads)
    target_compile_options(cache_test PRIVATE -UNDEBUG)
    add_test(NAME cache_test COMMAND cache_test)
endif()

if(NOT TARGET bot_cache_test)
    add_executable(bot_cache_test
        tests/bot_cache_test.cpp
    )
    target_link_libraries(bot_cache_test PRIVATE Threads::Threads)
    target_compile_options(bot_cache_test PRIVATE -UNDEBUG)
    add_test(NAME bot_cache_test COMMAND bot_cache_test)
endif()

if(NOT TARGET persistence_test)
    add_executable(persistence_test
        tests/persistence_test.cpp
        src/server/persistence.cpp
    )
    target_compile_options(persistence_test PRIVATE -UNDEBUG)
    add_test(NAME persistence_test COMMAND persistence_test)
endif()

if(NOT TARGET logger_test)
    add_executable(logger_test
        tests/logger_test.cpp
        src/server/log_client.cpp
    )
    target_compile_options(logger_test PRIVATE -UNDEBUG)
endif()


# Student B - Step 6 Scheduler

add_executable(scheduler_test
    tests/scheduler_test.cpp
)

target_link_libraries(scheduler_test PRIVATE Threads::Threads)
target_compile_options(scheduler_test PRIVATE -UNDEBUG)

add_test(NAME scheduler_test COMMAND scheduler_test)

# Student B - Scheduler aging test

add_executable(aging_test
    tests/aging_test.cpp
)

target_link_libraries(aging_test PRIVATE Threads::Threads)
target_compile_options(aging_test PRIVATE -UNDEBUG)

add_test(NAME aging_test COMMAND aging_test)

# Student B - Scheduler demotion test

add_executable(demotion_test
    tests/demotion_test.cpp
)

target_link_libraries(demotion_test PRIVATE Threads::Threads)
target_compile_options(demotion_test PRIVATE -UNDEBUG)

add_test(NAME demotion_test COMMAND demotion_test)

# Student B: Vertex AI client
find_package(PkgConfig REQUIRED)
pkg_check_modules(VERTEX_CURL REQUIRED IMPORTED_TARGET libcurl)
find_package(nlohmann_json REQUIRED)
find_package(Threads REQUIRED)

add_library(vertex_client STATIC
    src/llm/vertex_client.cpp
)

target_link_libraries(vertex_client PUBLIC
    PkgConfig::VERTEX_CURL
    nlohmann_json::nlohmann_json
    Threads::Threads
)

add_executable(vertex_client_test
    tests/vertex_client_test.cpp
)

target_link_libraries(vertex_client_test PRIVATE
    vertex_client
)

add_test(NAME vertex_client_test
         COMMAND vertex_client_test)

# Student B: Token management and LLM request policies
target_sources(vertex_client PRIVATE
    src/llm/token_manager.cpp
)

add_executable(llm_policy_test
    tests/llm_policy_test.cpp
)

target_link_libraries(llm_policy_test PRIVATE
    vertex_client
)

add_test(NAME llm_policy_test
         COMMAND llm_policy_test)

# Student B: Server LLM integration
target_link_libraries(server_lib PUBLIC vertex_client)
