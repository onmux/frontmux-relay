cmake_minimum_required(VERSION 3.16)
project(frontmux-relay VERSION 2.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -Werror -ffunction-sections -fdata-sections)
    if(NOT WIN32)
        add_compile_definitions(_POSIX_C_SOURCE=200809L)
    endif()
endif()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_executable(frontmux-relay
    src/core/base.c
    src/core/config.c
    src/core/menu.c
    src/net/socket.c
    src/net/scanner.c
    src/crypto/ca.c
    src/tunnel/ws_relay.c
    src/tunnel/http_relay.c
    src/proxy/proxy.c
    src/app/main.c
    third_party/cjson/cJSON.c
)

target_include_directories(frontmux-relay PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/cjson
)

target_link_libraries(frontmux-relay PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)

if(WIN32)
    target_link_libraries(frontmux-relay PRIVATE ws2_32 crypt32 bcrypt)
endif()
