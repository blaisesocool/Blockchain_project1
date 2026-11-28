#include "permute.h"
#include "helper.h"
#include <array>


namespace permute
{
    namespace detail
    {

        using namespace std;

        constexpr array INITIAL_TABLE = {
            58, 50, 42, 34, 26, 18, 10, 2,
            60, 52, 44, 36, 28, 20, 12, 4,
            62, 54, 46, 38, 30, 22, 14, 6,
            64, 56, 48, 40, 32, 24, 16, 8,
            57, 49, 41, 33, 25, 17,  9, 1,
            59, 51, 43, 35, 27, 19, 11, 3,
            61, 53, 45, 37, 29, 21, 13, 5,
            63, 55, 47, 39, 31, 23, 15, 7
        };

        constexpr array EXPANSION_TABLE = {
            32,  1,  2,  3,  4,  5,
             4,  5,  6,  7,  8,  9,
             8,  9, 10, 11, 12, 13,
            12, 13, 14, 15, 16, 17,
            16, 17, 18, 19, 20, 21,
            20, 21, 22, 23, 24, 25,
            24, 25, 26, 27, 28, 29,
            28, 29, 30, 31, 32,  1
        };

        constexpr array PERMUTE_TABLE = {
            16,  7, 20, 21, 29, 12, 28, 17,
             1, 15, 23, 26,  5, 18, 31, 10,
             2,  8, 24, 14, 32, 27,  3,  9,
            19, 13, 30,  6, 22, 11,  4, 25
        };

    }

    uint64_t initial_permute(uint64_t x)
    {
        return helper::permute(x, detail::INITIAL_TABLE, 64);
    }

    uint64_t expand_permute(uint32_t x)
    {
        return helper::permute(x, detail::EXPANSION_TABLE, 32);
    }

    uint32_t transpose(uint32_t x)
    {
        return helper::permute(x, detail::PERMUTE_TABLE, 32);
    }
}
