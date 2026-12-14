cmake_minimum_required(VERSION 3.16)
project(Blockchain_project1 CXX)


if (NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif ()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (MSVC)
    add_compile_options(/W4)
else ()
    add_compile_options(-Wall -Wextra)
endif ()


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
        des/des.cpp
        des/permute.cpp
        des/sbox.cpp
        des/pbox.cpp
        des/keys.cpp
)
target_include_directories(des PUBLIC des)

add_executable(des_main des/main.cpp)
target_link_libraries(des_main PRIVATE des)


add_executable(des_bench tests/des_benchmark.cpp)
target_link_libraries(des_bench PRIVATE des)
target_compile_definitions(des_bench PRIVATE
        PLOT_SCRIPT="${CMAKE_SOURCE_DIR}/des/plot.py")


include(CTest)
if (BUILD_TESTING)
    add_executable(feistel_tests tests/feistel_tests.cpp)
    target_link_libraries(feistel_tests PRIVATE twofish)
    add_test(NAME feistel_correctness COMMAND feistel_tests)
endif ()

option(BUILD_RSA "Build the RSA example (requires GMP)" ON)
if (BUILD_RSA)
    # RSA needs the GMP big-integer library (brew install gmp)
    find_path(GMP_INCLUDE_DIR gmpxx.h HINTS /opt/homebrew/include /usr/local/include)
    find_library(GMP_LIB gmp HINTS /opt/homebrew/lib /usr/local/lib)
    find_library(GMPXX_LIB gmpxx HINTS /opt/homebrew/lib /usr/local/lib)

    add_library(rsa_lib
            RSA/rsa.cpp
            RSA/signature.cpp
            RSA/files.cpp
    )
    target_compile_features(rsa_lib PUBLIC cxx_std_11)
    target_include_directories(rsa_lib PUBLIC RSA ${GMP_INCLUDE_DIR})
    target_link_libraries(rsa_lib PUBLIC ${GMPXX_LIB} ${GMP_LIB})

    add_executable(rsa RSA/main.cpp)
    target_link_libraries(rsa PRIVATE rsa_lib)

    # Performance analysis (assignment point 6), plot with RSA/plot_rsa.py
    add_executable(rsa_bench RSA/benchmark.cpp)
    target_link_libraries(rsa_bench PRIVATE rsa_lib)

    # Own modPow vs. GMP mpz_powm (supplement to point 6), plot with RSA/plots/plot_modpow.py
    add_executable(rsa_modpow RSA/modpow_bench.cpp)
    target_link_libraries(rsa_modpow PRIVATE rsa_lib)

    # Cryptanalysis (assignment point 9), plot with RSA/plots/plot_crack.py
    add_executable(rsa_crack RSA/crack.cpp)
    target_link_libraries(rsa_crack PRIVATE rsa_lib)

    # Comparison RSA vs DES (assignment point 7), plot with RSA/plots/plot_compare.py.
    # The DES files are compiled in directly (not the des library), because this
    # program may have to be x86_64 like GMP (see below).
    add_executable(rsa_vs_des RSA/compare_des.cpp
        des/des.cpp des/permute.cpp des/sbox.cpp des/pbox.cpp des/keys.cpp)
    target_include_directories(rsa_vs_des PRIVATE des)
    target_link_libraries(rsa_vs_des PRIVATE rsa_lib)

    # Educational trial-division attack against locally generated toy RSA keys.
    add_executable(rsa_factor_attack RSA/cryptoanalyze.cpp)
    target_link_libraries(rsa_factor_attack PRIVATE rsa_lib)

    # Compare the educational RSA implementation with the DES block cipher.
    add_executable(rsa_des_comparison RSA/des_comparison.cpp)
    target_link_libraries(rsa_des_comparison PRIVATE rsa_lib des)

    # Homebrew in /usr/local is the Intel one, so its GMP is x86_64 only.
    # Build rsa for x86_64 too (runs through Rosetta on Apple Silicon).
    if (APPLE AND GMP_LIB MATCHES "^/usr/local/")
        set_target_properties(rsa_lib rsa rsa_bench rsa_factor_attack
                PROPERTIES OSX_ARCHITECTURES x86_64)
        set_target_properties(rsa_lib rsa rsa_bench rsa_crack rsa_vs_des rsa_modpow PROPERTIES OSX_ARCHITECTURES x86_64)
    endif ()
endif ()

# ECC only needs the standard C++ library.
add_library(ecc_math ECC/ecc.cpp)
target_compile_features(ecc_math PUBLIC cxx_std_11)
target_include_directories(ecc_math PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/ECC)

add_executable(ecc ECC/main.cpp)
target_link_libraries(ecc PRIVATE ecc_math)

include(CTest)
if (BUILD_TESTING)
    add_executable(ecc_tests ECC/tests.cpp)
    target_link_libraries(ecc_tests PRIVATE ecc_math)
    add_test(NAME ecc_tests COMMAND ecc_tests)
endif ()


find_package(OpenSSL REQUIRED)
if (BUILD_RSA)
    target_link_libraries(rsa_des_comparison PRIVATE OpenSSL::Crypto)
endif ()
add_executable(des_bench_openssl tests/des_benchmark_openssl.cpp)
target_link_libraries(des_bench_openssl PRIVATE des OpenSSL::Crypto)
target_compile_definitions(des_bench_openssl PRIVATE
        PLOT_SCRIPT="${CMAKE_SOURCE_DIR}/des/plot.py")