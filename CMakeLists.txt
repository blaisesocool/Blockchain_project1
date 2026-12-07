cmake_minimum_required(VERSION 3.16)
project(Blockchain_project1 CXX)



if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra)
endif()

add_library(twofish
    feistel/sbox.cpp
    feistel/keys.cpp
    feistel/feistel.cpp
    feistel/text.cpp
)

target_include_directories(twofish PUBLIC feistel)

add_executable(feistel feistel/main.cpp)
target_link_libraries(feistel PRIVATE twofish)

add_library(des
        des/permute.cpp
        des/sbox.cpp
        des/pbox.cpp
        des/keys.cpp
)
target_include_directories(des PUBLIC des)

add_executable(des_main des/main.cpp)
target_link_libraries(des_main PRIVATE des)


add_executable(des_bench des/des_benchmark.cpp)
target_link_libraries(des_bench PRIVATE des)
target_compile_definitions(des_bench PRIVATE
    PLOT_SCRIPT="${CMAKE_SOURCE_DIR}/des/plot.py")



find_package(OpenSSL REQUIRED)
add_executable(des_bench_openssl des/des_benchmark_openssl.cpp)
target_link_libraries(des_bench_openssl PRIVATE des)
target_link_libraries(des_bench_openssl PRIVATE OpenSSL::Crypto)
target_compile_definitions(des_bench_openssl PRIVATE
    PLOT_SCRIPT="${CMAKE_SOURCE_DIR}/des/plot.py")