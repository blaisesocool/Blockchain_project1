#include "keys.h"

#include <array>
#include <tuple>
#include <algorithm>

#include "helper.h"

namespace keys
{
    using namespace std;

    namespace detail
    {
        constexpr array PC1 = {
            57, 49, 41, 33, 25, 17, 9,
            1, 58, 50, 42, 34, 26, 18,
            10, 2, 59, 51, 43, 35, 27,
            19, 11, 3, 60, 52, 44, 36,
            63, 55, 47, 39, 31, 23, 15,
            7, 62, 54, 46, 38, 30, 22,
            14, 6, 61, 53, 45, 37, 29,
            21, 13, 5, 28, 20, 12, 4
        };

        constexpr std::array PC2 = {
            14, 17, 11, 24, 1, 5,
            3, 28, 15, 6, 21, 10,
            23, 19, 12, 4, 26, 8,
            16, 7, 27, 20, 13, 2,
            41, 52, 31, 37, 47, 55,
            30, 40, 51, 45, 33, 48,
            44, 49, 39, 56, 34, 53,
            46, 42, 50, 36, 29, 32
        };

        constexpr array ONE_BIT{
            1, 2, 9, 16
        };

        constexpr uint64_t MASK28 = 0x0FFFFFFF;

        static uint64_t key_56_bit(uint64_t key)
        {
            return helper::permute(key, PC1, 64);
        }


        static tuple<uint32_t, uint32_t> split_key(uint64_t key)
        {
            uint32_t Left = (key >> 28) & MASK28;
            uint32_t Right = key & MASK28;

            return {Left, Right};
        }


    }


    tuple<uint32_t, uint32_t, uint64_t> generate_subkey(uint32_t left, uint32_t right, int round)
    {
        int amount = ranges::contains(detail::ONE_BIT, round) ? 1 : 2;
        left = helper::rotate(left, amount, helper::Direction::LEFT, 28);
        right = helper::rotate(right, amount, helper::Direction::LEFT, 28);

        uint64_t temp = (static_cast<uint64_t>(left) << 28) | right;

        return {left, right, helper::permute(temp, detail::PC2, 56)};
    }

    tuple<uint32_t, uint32_t> prepare_key(uint64_t key)
    {
        uint64_t permuted_key = detail::key_56_bit(key);
        return detail::split_key(permuted_key);
    }

    std::array<uint64_t, 16> generate_all_subkeys(uint64_t key)
    {
        std::array<uint64_t, 16> subkeys;
        auto [left_key, right_key] = prepare_key(key);

        for (int round = 1; round <= 16; round++)
            std::tie(left_key, right_key, subkeys[round - 1]) =
                generate_subkey(left_key, right_key, round);

        return subkeys;
    }
}
