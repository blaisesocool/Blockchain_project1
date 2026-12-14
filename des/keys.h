#pragma once
#include <tuple>

namespace keys
{
    using namespace std;

    array<uint64_t, 16> generate_all_subkeys(uint64_t key);

    tuple<uint32_t, uint32_t> prepare_key(uint64_t key);

    tuple<uint32_t, uint32_t, uint64_t> generate_subkey(uint32_t left, uint32_t right, int round);
}
