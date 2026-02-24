cmake_minimum_required(VERSION 3.15)
project(novocipher C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Sources
set(NOVOCIPHER_SOURCES
    src/gf256.c
    src/core.c
    src/key_schedule.c
    src/encrypt.c
    src/decrypt.c
    src/modes.c
    src/padding.c
    src/constant_time.c
    src/sha256.c
)

# Main library (static)
add_library(novocipher_static STATIC ${NOVOCIPHER_SOURCES})
target_include_directories(novocipher_static PUBLIC include/)

# Shared library
add_library(novocipher SHARED ${NOVOCIPHER_SOURCES})
target_include_directories(novocipher PUBLIC include/)
if(WIN32)
    target_compile_definitions(novocipher PRIVATE NC_BUILD_DLL)
    target_compile_definitions(novocipher PUBLIC NC_DLL)
endif()

# Test runner
add_executable(test_runner
    tests/test_main.c
    tests/test_vectors.c
    tests/test_roundtrip.c
    tests/test_avalanche.c
    tests/test_modes.c
)
target_link_libraries(test_runner novocipher_static)
target_include_directories(test_runner PRIVATE include/ tests/)

# Benchmark
add_executable(bench benchmarks/bench_throughput.c)
target_link_libraries(bench novocipher_static)
target_include_directories(bench PRIVATE include/)

# Demo
add_executable(demo src/demo.c)
target_link_libraries(demo novocipher_static)
target_include_directories(demo PRIVATE include/)

enable_testing()
add_test(NAME unit_tests COMMAND test_runner)

# MSVC specific
if(MSVC)
    target_compile_options(novocipher_static PRIVATE /W4 /O2)
    target_compile_options(novocipher PRIVATE /W4 /O2)
    target_compile_options(test_runner PRIVATE /W4)
    target_compile_options(bench PRIVATE /W4 /O2)
    target_compile_options(demo PRIVATE /W4 /O2)
else()
    target_compile_options(novocipher_static PRIVATE -Wall -Wextra -O2)
    target_compile_options(novocipher PRIVATE -Wall -Wextra -O2)
    target_compile_options(test_runner PRIVATE -Wall -Wextra)
    target_compile_options(bench PRIVATE -Wall -Wextra -O2)
    target_compile_options(demo PRIVATE -Wall -Wextra -O2)
endif()

message(STATUS "NovoCipher C build configured")
message(STATUS "  Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  Compiler: ${CMAKE_C_COMPILER_ID}")
