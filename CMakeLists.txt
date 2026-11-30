cmake_minimum_required(VERSION 3.16)
project(os_final_team9 CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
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

# Shared code used by both the server and the client.
add_library(common STATIC
  src/common/protocol.cpp
  src/common/net.cpp
)
target_include_directories(common PUBLIC src)
target_link_libraries(common PUBLIC Threads::Threads)

# Server code as a library so tests can start a server inside the test.
add_library(server_lib STATIC
  src/server/server.cpp
  src/server/handlers.cpp
  src/server/dedup.cpp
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

enable_testing()
add_executable(protocol_test tests/protocol_test.cpp)
target_link_libraries(protocol_test common)
add_test(NAME protocol_test COMMAND protocol_test)

add_executable(rpc_test tests/rpc_test.cpp)
target_link_libraries(rpc_test server_lib client_lib)
add_test(NAME rpc_test COMMAND rpc_test)
