cmake_minimum_required(VERSION 3.16)
project(XMR-Miner LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 14)
enable_testing()

if(WIN32)
    set(XMR_UPSTREAM_DEFAULT ON)
else()
    set(XMR_UPSTREAM_DEFAULT OFF)
endif()
option(XMR_BUILD_UPSTREAM_BACKEND
    "Build the optimized miner backend using pinned upstream RandomX" ${XMR_UPSTREAM_DEFAULT})
option(XMR_NATIVE "GCC/Clang: compile with -march=native" ON)

if(XMR_BUILD_UPSTREAM_BACKEND)
    include(FetchContent)
    FetchContent_Declare(randomx_upstream
        GIT_REPOSITORY https://github.com/tevador/RandomX.git
        GIT_TAG 1e9d4b2df63fa6edf46b06789486e23c0fcaa55a
        GIT_SHALLOW FALSE
    )
    FetchContent_MakeAvailable(randomx_upstream)
    set(UPSTREAM_RANDOMX_DIR "${randomx_upstream_SOURCE_DIR}")
endif()

if(MSVC)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} /W3 /Gd /MP")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /W3 /Gd /MP")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} /O2 /Oi /Ob3 /arch:AVX2 /GL /fp:fast /favor:INTEL64 /GS- /GR- /GA")
    set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} /O2 /Oi /Ob3 /arch:AVX2 /GL /fp:fast /favor:INTEL64 /GS- /GR- /GA")
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN NDEBUG)
endif()

if(NOT WIN32)
    # ------------------------------------------------------------------
    # Linux / POSIX build (GCC or Clang): RandomX core, benchmark, tests.
    # The pool client (Winsock + SChannel TLS) is Windows-only for now.
    # ------------------------------------------------------------------
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Release)
    endif()
    if(XMR_NATIVE)
        set(XMR_ARCH_FLAGS "-march=native")
    else()
        set(XMR_ARCH_FLAGS "-mavx2 -maes -mbmi2 -msse4.1")
    endif()
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${XMR_ARCH_FLAGS} -fno-strict-aliasing -Wall -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${XMR_ARCH_FLAGS} -fno-strict-aliasing -Wall -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable -Wno-class-memaccess")
    set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")
    set(CMAKE_CXX_FLAGS_RELEASE "-O2 -DNDEBUG")
    find_package(Threads REQUIRED)

    add_library(rxcore STATIC
        src/common/log.c
        src/common/cpu.c
        src/common/vmem.c
        src/crypto/blake2/blake2b.c
        src/crypto/blake2/blake2_generator.c
        src/crypto/aes/aes_ni.c
        src/crypto/argon2/argon2.c
        src/crypto/keccak/keccak.c
        src/crypto/randomx/reciprocal.c
        src/crypto/randomx/aes_hash.c
        src/crypto/randomx/dataset.c
        src/crypto/randomx/dataset_cache.c
        src/crypto/randomx/superscalar.c
        src/crypto/randomx/superscalar_jit.c
        src/crypto/randomx/vm.c
        src/crypto/randomx/jit_compiler_x86.cpp
        src/crypto/randomx/jit_multi_x86.cpp
        src/crypto/randomx/msr.c
    )
    target_include_directories(rxcore PUBLIC src)
    target_link_libraries(rxcore PUBLIC Threads::Threads m)

    macro(add_rx_target NAME)
        add_executable(${NAME} ${ARGN})
        target_link_libraries(${NAME} rxcore)
    endmacro()

    add_rx_target(bench_rx tests/bench_rx.c)
    add_rx_target(test_randomx_conformance tests/test_randomx_conformance.c)
    add_rx_target(test_multilane tests/test_multilane.c)
    add_rx_target(test_pool_lanes tests/test_pool_lanes.c src/miner/pool_utils.c)
    add_rx_target(test_hash_vector tests/test_hash_vector.c)
    add_rx_target(test_blob tests/test_blob.c src/miner/blob.c)
    add_rx_target(test_json tests/test_json.c src/stratum/json.c)
    add_rx_target(test_config tests/test_config.c src/common/config.c)
    add_executable(test_dataset_cache tests/test_dataset_cache.c src/crypto/randomx/dataset_cache.c src/common/log.c)
    target_include_directories(test_dataset_cache PRIVATE src)

    add_test(NAME randomx_conformance COMMAND test_randomx_conformance)
    add_test(NAME multilane COMMAND test_multilane)
    add_test(NAME pool_lanes COMMAND test_pool_lanes)
    add_test(NAME hash_vector COMMAND test_hash_vector)
    add_test(NAME blob_helpers COMMAND test_blob)
    add_test(NAME json_parser COMMAND test_json)
    add_test(NAME config_parser COMMAND test_config)
    add_test(NAME dataset_cache COMMAND test_dataset_cache)
    set_tests_properties(randomx_conformance multilane pool_lanes hash_vector
        PROPERTIES ENVIRONMENT "RX_NO_DATASET_CACHE=1")
    return()
endif()

set(SOURCES
    src/main.c
    src/common/log.c
    src/common/cpu.c
    src/common/memory.c
    src/common/vmem.c
    src/common/config.c
    src/common/tray.c
    src/crypto/blake2/blake2b.c
    src/crypto/blake2/blake2_generator.c
    src/crypto/aes/aes_ni.c
    src/crypto/argon2/argon2.c
    src/crypto/keccak/keccak.c
    src/crypto/randomx/reciprocal.c
    src/crypto/randomx/aes_hash.c
    src/crypto/randomx/dataset.c
    src/crypto/randomx/dataset_cache.c
    src/crypto/randomx/superscalar.c
    src/crypto/randomx/superscalar_jit.c
    src/crypto/randomx/vm.c
    src/crypto/randomx/jit_compiler_x86.cpp
    src/crypto/randomx/jit_multi_x86.cpp
    src/crypto/randomx/msr.c
    src/stratum/json.c
    src/stratum/stratum.c
    src/stratum/tls.c
    src/miner/miner.c
    src/miner/pool_utils.c
    src/miner/blob.c
    src/miner/affinity.c
    src/miner/worker.c
    src/miner/watchdog.c
)

set_source_files_properties(
    src/crypto/randomx/vm.c
    src/crypto/randomx/jit_compiler_x86.cpp
    src/crypto/randomx/aes_hash.c
    src/crypto/randomx/dataset.c
    src/crypto/randomx/dataset_cache.c
    src/crypto/randomx/superscalar.c
    src/crypto/randomx/superscalar_jit.c
    src/crypto/aes/aes_ni.c
    PROPERTIES COMPILE_FLAGS "/GS-"
)

add_executable(xmr-miner ${SOURCES})
target_include_directories(xmr-miner PRIVATE src)
target_link_libraries(xmr-miner ws2_32 user32 gdi32 shell32 advapi32)
set_target_properties(xmr-miner PROPERTIES
    LINK_FLAGS "/LTCG /OPT:REF"
)

# Windowless GUI-subsystem tray executable (never spawns a console or Windows Terminal window)
add_executable(xmr-miner-tray WIN32 ${SOURCES})
target_compile_definitions(xmr-miner-tray PRIVATE XMR_TRAY_APP=1)
target_include_directories(xmr-miner-tray PRIVATE src)
target_link_libraries(xmr-miner-tray ws2_32 user32 gdi32 shell32 advapi32)
set_target_properties(xmr-miner-tray PROPERTIES
    LINK_FLAGS "/LTCG /OPT:REF /ENTRY:mainCRTStartup"
)

if(XMR_BUILD_UPSTREAM_BACKEND AND TARGET randomx)
    set(UPSTREAM_MINER_SOURCES
        src/main.c
        src/common/log.c
        src/common/cpu.c
        src/common/memory.c
        src/common/config.c
        src/common/tray.c
        src/crypto/keccak/keccak.c
        src/crypto/randomx/upstream_adapter.cpp
        src/crypto/randomx/msr.c
        src/stratum/json.c
        src/stratum/stratum.c
        src/stratum/tls.c
        src/miner/miner.c
        src/miner/pool_utils.c
        src/miner/blob.c
        src/miner/affinity.c
        src/miner/worker.c
        src/miner/watchdog.c
    )
    add_executable(xmr-miner-upstream ${UPSTREAM_MINER_SOURCES})
    target_include_directories(xmr-miner-upstream PRIVATE
        src
        "${UPSTREAM_RANDOMX_DIR}/src"
    )
    target_link_libraries(xmr-miner-upstream
        ws2_32
        user32
        gdi32
        shell32
        advapi32
        randomx
    )
    set_target_properties(xmr-miner-upstream PROPERTIES
        LINK_FLAGS "/LTCG /OPT:REF"
    )

    add_executable(test_upstream_backend
        tests/test_upstream_backend.c
        src/crypto/randomx/upstream_adapter.cpp
    )
    target_include_directories(test_upstream_backend PRIVATE
        src
        "${UPSTREAM_RANDOMX_DIR}/src"
    )
    target_link_libraries(test_upstream_backend
        randomx
    )
    set_target_properties(test_upstream_backend PROPERTIES
        LINK_FLAGS "/LTCG /OPT:REF"
    )

    add_executable(bench_mt_scaling_upstream
        tests/bench_mt_scaling.c
        src/crypto/randomx/upstream_adapter.cpp
        src/crypto/randomx/msr.c
        src/common/log.c
    )
    target_include_directories(bench_mt_scaling_upstream PRIVATE
        src
        "${UPSTREAM_RANDOMX_DIR}/src"
    )
    target_link_libraries(bench_mt_scaling_upstream
        ws2_32
        randomx
    )
    set_target_properties(bench_mt_scaling_upstream PROPERTIES
        LINK_FLAGS "/LTCG /OPT:REF"
    )
endif()

set(RANDOMX_SOURCES
    src/crypto/randomx/reciprocal.c
    src/crypto/randomx/aes_hash.c
    src/crypto/randomx/dataset.c
    src/crypto/randomx/dataset_cache.c
    src/crypto/randomx/superscalar.c
    src/crypto/randomx/superscalar_jit.c
    src/crypto/randomx/vm.c
    src/crypto/randomx/jit_compiler_x86.cpp
    src/crypto/randomx/jit_multi_x86.cpp
    src/crypto/randomx/msr.c
    src/common/vmem.c
)

set(COMMON_LIBS
    src/crypto/blake2/blake2b.c
    src/crypto/blake2/blake2_generator.c
    src/crypto/aes/aes_ni.c
    src/crypto/argon2/argon2.c
    src/crypto/keccak/keccak.c
    ${RANDOMX_SOURCES}
    src/common/log.c
    src/common/cpu.c
)

macro(add_bench_target NAME SRC EXTRA_LIBS)
    add_executable(${NAME} ${SRC} ${COMMON_LIBS})
    target_include_directories(${NAME} PRIVATE src)
    target_link_libraries(${NAME} ws2_32 ${EXTRA_LIBS})
    set_target_properties(${NAME} PROPERTIES LINK_FLAGS "/LTCG /OPT:ICF /OPT:REF")
endmacro()

add_bench_target(test_hash_vector tests/test_hash_vector.c "")
add_bench_target(test_randomx_conformance tests/test_randomx_conformance.c "")
add_bench_target(analyze_randomx_programs tests/analyze_randomx_programs.c "")
add_bench_target(profile_randomx_execution tests/profile_randomx_execution.c "")
target_compile_definitions(profile_randomx_execution PRIVATE RX_EXECUTION_PROFILE=1)
add_bench_target(bench_jit_branch_encoding tests/bench_jit_branch_encoding.c "")
add_bench_target(bench_jit_loop_nop tests/bench_jit_loop_nop.c "")
add_bench_target(bench_three_modes tests/bench_three_modes.c "")
add_bench_target(bench_unified tests/bench_unified.c "")
add_bench_target(bench_mt_scaling tests/bench_mt_scaling.c "")
add_bench_target(bench_pool_sim tests/bench_pool_sim.c "")
add_bench_target(bench_jit_timing tests/bench_jit_timing.c "")
add_bench_target(test_jit_correctness tests/test_jit_correctness.c "")
add_bench_target(test_jit_correctness2 tests/test_jit_correctness2.c "")
add_bench_target(test_share_validate tests/test_share_validate.c "")
add_bench_target(test_pool_hash tests/test_pool_hash.c "")
add_bench_target(test_pool_pipeline tests/test_pool_pipeline.c "")
target_sources(test_pool_pipeline PRIVATE src/miner/pool_utils.c)
add_bench_target(test_pool_protocol tests/test_pool_protocol.c "")
target_sources(test_pool_protocol PRIVATE src/stratum/json.c src/stratum/stratum.c src/stratum/tls.c)
add_bench_target(test_json tests/test_json.c "")
target_sources(test_json PRIVATE src/stratum/json.c)
add_bench_target(test_tls tests/test_tls.c "")
target_sources(test_tls PRIVATE src/stratum/tls.c)
add_bench_target(test_config tests/test_config.c "")
target_sources(test_config PRIVATE src/common/config.c)
add_executable(test_watchdog tests/test_watchdog.c src/miner/watchdog.c src/common/log.c)
target_include_directories(test_watchdog PRIVATE src)
target_link_libraries(test_watchdog shell32 user32)
add_executable(test_dataset_cache tests/test_dataset_cache.c src/crypto/randomx/dataset_cache.c src/common/log.c)
target_include_directories(test_dataset_cache PRIVATE src)
add_bench_target(test_blob tests/test_blob.c "")
target_sources(test_blob PRIVATE src/miner/blob.c src/crypto/keccak/keccak.c)
add_bench_target(test_multilane tests/test_multilane.c "")
add_bench_target(test_pool_lanes tests/test_pool_lanes.c "")
target_sources(test_pool_lanes PRIVATE src/miner/pool_utils.c)
add_bench_target(bench_rx tests/bench_rx.c "")
add_bench_target(bench_full tests/bench_full.c "")
add_bench_target(bench_1mh tests/bench_1mh.c "")
target_sources(bench_1mh PRIVATE src/miner/affinity.c)
add_bench_target(test_jit_csim tests/test_jit_csim.c "")
add_bench_target(sysbench_telemetry tools/sysbench_telemetry.c "")
set_target_properties(sysbench_telemetry PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded")

add_test(NAME randomx_conformance
    COMMAND test_randomx_conformance)
add_test(NAME hash_vector
    COMMAND test_hash_vector)
add_test(NAME jit_correctness
    COMMAND test_jit_correctness)
add_test(NAME jit_correctness2
    COMMAND test_jit_correctness2)
add_test(NAME jit_csim
    COMMAND test_jit_csim)
add_test(NAME pool_hash
    COMMAND test_pool_hash)
add_test(NAME share_validate
    COMMAND test_share_validate)
add_test(NAME pool_pipeline
    COMMAND test_pool_pipeline)
add_test(NAME pool_protocol
    COMMAND test_pool_protocol)
add_test(NAME json_parser
    COMMAND test_json)
add_test(NAME config_parser
    COMMAND test_config)
add_test(NAME watchdog_fsm
    COMMAND test_watchdog)
add_test(NAME dataset_cache
    COMMAND test_dataset_cache)
add_test(NAME blob_helpers
    COMMAND test_blob)
add_test(NAME multilane
    COMMAND test_multilane)
add_test(NAME pool_lanes
    COMMAND test_pool_lanes)
set_tests_properties(
    randomx_conformance hash_vector jit_correctness jit_correctness2 jit_csim
    pool_hash share_validate pool_pipeline multilane pool_lanes
    PROPERTIES ENVIRONMENT "RX_NO_DATASET_CACHE=1")
if(XMR_BUILD_UPSTREAM_BACKEND AND TARGET test_upstream_backend)
    add_test(NAME upstream_backend
        COMMAND test_upstream_backend)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tools/xmrig-win64/xmrig-6.26.0/WinRing0x64.sys")
    set(MSR_TARGETS xmr-miner bench_full bench_mt_scaling)
    if(TARGET xmr-miner-upstream)
        list(APPEND MSR_TARGETS xmr-miner-upstream bench_mt_scaling_upstream)
    endif()
    foreach(TARGET_NAME ${MSR_TARGETS})
        add_custom_command(TARGET ${TARGET_NAME} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/tools/xmrig-win64/xmrig-6.26.0/WinRing0x64.sys"
            "$<TARGET_FILE_DIR:${TARGET_NAME}>/WinRing0x64.sys")
    endforeach()
endif()
