# Copyright (c) 2026 Philipp Orlov
# SPDX-License-Identifier: Apache-2.0

# libsshx: the SSH protocol of a client and of a server, with no I/O of its own. The cryptography is libcrypt of libcore.
cmake_minimum_required(VERSION 3.16...3.28)
project(libsshx VERSION 0.1.0 LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SSHX_BUILD_TESTS "Build the tests of libsshx" ON)
option(SSHX_BUILD_FUZZ "Build the fuzz targets (fuzz/): libFuzzer executables, so the compiler must be Clang" OFF)
set(SSHX_SANITIZE "" CACHE STRING "Sanitizers to build with (the value of -fsanitize=), empty for none")
if(SSHX_BUILD_FUZZ AND NOT SSHX_SANITIZE)
    # The library has the coverage instrumentation of the fuzzer too.
    set(SSHX_SANITIZE "fuzzer-no-link,address,undefined")
endif()
if(SSHX_SANITIZE)
    add_compile_options(-fsanitize=${SSHX_SANITIZE} -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=${SSHX_SANITIZE})
    if(SSHX_SANITIZE MATCHES "undefined")
        add_compile_options(-fno-sanitize-recover=undefined)
    endif()
endif()
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR AND SSHX_BUILD_TESTS)
    include(CTest)
endif()

# libcore: the git submodule in deps/ by default; ignored when the including project already provides the targets.
set(SSHX_LIBCORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/deps/libcore" CACHE PATH "Source directory of libcore")
if(NOT TARGET core::crypt)
    if(NOT EXISTS "${SSHX_LIBCORE_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "${SSHX_LIBCORE_DIR} is empty. Run: git submodule update --init")
    endif()
    set(CORE_BUILD_TESTS OFF CACHE BOOL "")
    add_subdirectory("${SSHX_LIBCORE_DIR}" libcore EXCLUDE_FROM_ALL)
endif()

add_library(sshx STATIC src/agent.cpp src/auth.cpp src/channel.cpp src/config.cpp src/host_key.cpp src/key_file.cpp
                        src/known_hosts.cpp src/server_auth.cpp src/sftp.cpp src/transport.cpp src/tunnel.cpp)
if(UNIX)
    target_sources(sshx PRIVATE src/sftp_server.cpp)
endif()
add_library(sshx::sshx ALIAS sshx)
target_include_directories(sshx PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_features(sshx PUBLIC cxx_std_17)
target_link_libraries(sshx PUBLIC core::crypt core::hash PRIVATE core::base core::pass)
core_target_defaults(sshx)

# The connectors on libnet, and the tools that check the transport and the authentication with a real server.
add_library(sshx_net STATIC src/net_agent.cpp src/net_pipe.cpp src/net_transport.cpp)
add_library(sshx::net ALIAS sshx_net)
target_link_libraries(sshx_net PUBLIC sshx::sshx core::net)
core_target_defaults(sshx_net)

foreach(tool probe login exec sftp forward)
    add_executable(sshx_${tool} tools/sshx_${tool}.cpp)
    target_link_libraries(sshx_${tool} PRIVATE sshx::net core::base)
    core_target_defaults(sshx_${tool})
endforeach()

# Fuzz targets (fuzz/). Run one: fuzz_packet -max_total_time=3600 <corpus directory>
if(SSHX_BUILD_FUZZ)
    foreach(target packet kex keyfile known_hosts sftp config server)
        add_executable(fuzz_${target} fuzz/fuzz_${target}.cpp)
        target_link_libraries(fuzz_${target} PRIVATE sshx::sshx core::base)
        target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
        core_target_defaults(fuzz_${target})
    endforeach()
endif()

if(SSHX_BUILD_TESTS)
    foreach(name wire transport host_key known_hosts key_file auth channel sftp config server)
        add_executable(sshx_test_${name} tests/test_${name}.cpp)
        target_link_libraries(sshx_test_${name} PRIVATE sshx::sshx core::base)
        target_include_directories(sshx_test_${name} PRIVATE "${SSHX_LIBCORE_DIR}/libbase/tests")
        core_target_defaults(sshx_test_${name})
        add_test(NAME sshx_${name} COMMAND sshx_test_${name})
    endforeach()
endif()
