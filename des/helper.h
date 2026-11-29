#pragma once
#include <array>
#include <cstddef>


namespace helper
{
    using namespace std;


    enum class Direction
    {
        LEFT,
        RIGHT
    };

    template <size_t N>
    uint64_t permute(uint64_t x, const array<int, N>& table, size_t input_bits)
    {
        uint64_t result = 0;

        for (size_t i = 0; i < N; i++)
        {
            size_t output_pos = N - 1 - i;
            size_t input_pos = input_bits - table[i];

            uint64_t t = (x >> input_pos) & 1ULL;
            if (t) result |= t << output_pos;
        }

        return result;
    }


    template <typename T>
    constexpr T rotate(T x, int amount, Direction direction,
                       int width = std::numeric_limits<T>::digits)
    {
        static_assert(std::is_unsigned<T>::value, "rotate needs an unsigned type");

        // Mask that keeps only the lowest `width` bits.
        const T mask = (width == std::numeric_limits<T>::digits)
                           ? static_cast<T>(~T(0))
                           : static_cast<T>((T(1) << width) - 1);

        x = static_cast<T>(x & mask);

        amount %= width;
        if (amount == 0) return x; // also avoids shifting by `width` (undefined)

        // A right rotation by n is a left rotation by (width - n).
        if (direction == Direction::RIGHT) amount = width - amount;

        return static_cast<T>(((x << amount) | (x >> (width - amount))) & mask);
    }
}
