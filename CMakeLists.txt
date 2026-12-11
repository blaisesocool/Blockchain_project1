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

add_executable(test_sha512
    sha/test_sha512.cpp
    sha/sha.cpp
    sha/words.cpp
)

add_executable(sha512_puzzle
    sha/puzzle.cpp
    sha/sha.cpp
    sha/words.cpp
)
