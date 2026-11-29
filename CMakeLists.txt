cmake_minimum_required(VERSION 3.16)
project(Blockchain_project1 CXX)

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
    des/des.cpp
)
target_include_directories(des PUBLIC des)

add_executable(des_main des/main.cpp)
target_link_libraries(des_main PRIVATE des)


include(CTest)
if(BUILD_TESTING)
    add_executable(feistel_tests tests/feistel_tests.cpp)
    target_link_libraries(feistel_tests PRIVATE twofish)
    add_test(NAME feistel_correctness COMMAND feistel_tests)
endif()
