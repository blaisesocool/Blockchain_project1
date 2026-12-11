// Build from the repository root:
// c++ -std=c++23 -Wall -Wextra -Isha sha/test_sha512.cpp sha/sha.cpp sha/words.cpp -o test_sha512

#include "sha.h"

#include <array>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string to_hex(const H& hash)
{
    std::ostringstream result;
    result << std::hex << std::setfill('0');
    for (uint64_t word : {hash.a, hash.b, hash.c, hash.d,
                          hash.e, hash.f, hash.g, hash.h}) {
        result << std::setw(16) << word;
    }
    return result.str();
}

bool check(const std::string& name, const std::vector<uint8_t>& message,
           const std::string& expected)
{
    const std::string actual = to_hex(digest(message));
    if (actual == expected) {
        std::cout << "PASS " << name << "\n  hash: " << actual << '\n';
        return true;
    }

    std::cerr << "FAIL " << name << "\n  expected: " << expected
              << "\n  actual:   " << actual << '\n';
    return false;
}

std::vector<uint8_t> sequence(std::size_t length)
{
    std::vector<uint8_t> message(length);
    for (std::size_t i = 0; i < length; ++i) {
        message[i] = static_cast<uint8_t>(i % 256);
    }
    return message;
}

} // namespace

int main()
{
    bool passed = true;
    passed &= check(
        "empty message", {},
        "cf83e1357eefb8bdf1542850d66d8007"
        "d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f"
        "63b931bd47417a81a538327af927da3e");
    passed &= check(
        "abc", {'a', 'b', 'c'},
        "ddaf35a193617aba"
        "cc417349ae204131"
        "12e6fa4e89a97ea2"
        "0a9eeee64b55d39a"
        "2192992a274fc1a8"
        "36ba3c23a3feebbd"
        "454d4423643ce80e"
        "2a9ac94fa54ca49f");

    passed &= check(
        "111-byte message (one padding block)", sequence(111),
        "a1a111449b198d9b1f538bad7f3fc102"
        "2b3a5b1a5e90a0bc860de8512746cbc3"
        "1599e6c834de3a3235327af0b51ff57b"
        "f7acf1974a73014d9c3953812edc7c8d");
    passed &= check(
        "112-byte message (two padding blocks)", sequence(112),
        "c5fbd731d19d2ae1180f001be72c2c1a"
        "aba1d7b094b3748880e24593b8e117a7"
        "50e11c1bd867cc2f96dace8c8b74abd2"
        "d5c4f236be444e77d30d1916174070b9");
    passed &= check(
        "128-byte message", sequence(128),
        "1dffd5e3adb71d45d2245939665521ae"
        "001a317a03720a45732ba1900ca3b835"
        "1fc5c9b4ca513eba6f80bc7b1d1fdad4"
        "abd13491cb824d61b08d8c0e1561b3f7");
    passed &= check(
        "129-byte message", sequence(129),
        "1d9da57fbbdab09afb3506ab2d223d06"
        "109d65c1c8ad197f50138f714bc4c3f2"
        "fe5787922639c680acad1c651f955990"
        "425954ce2cba0c5cc83f2667d878eb0f");
    passed &= check(
        "240-byte message (multiple message blocks)", sequence(240),
        "6c48466c9f6c07e4ab762c696b7eeb35"
        "cfe236fca73683e5fab873ac3489b4d2"
        "eb3d7afcce7e8165dbbf37aded3b5b0c"
        "889c0b7e0f1790a8330d8677429d91a5");

    return passed ? 0 : 1;
}
