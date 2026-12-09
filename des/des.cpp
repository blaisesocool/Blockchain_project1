#include "des.h"

#include <array>

#include "permute.h"
#include "sbox.h"
#include "pbox.h"
#include "keys.h"

#include <tuple>


namespace des
{
    using namespace std;


    namespace detail
    {
        uint32_t round_function(uint32_t right, uint64_t subkey)
        {
            uint64_t tmp = permute::expand_permute(right);
            tmp = tmp ^ subkey;
            tmp = sbox::substitute(tmp);
            tmp = pbox::transpose(tmp);
            return tmp;
        }
    }

    tuple<uint32_t, uint32_t> feistel_round(uint32_t left, uint32_t right, uint64_t subkey)
    {
        uint32_t output_left = right, output_right = 0;

        output_right = detail::round_function(right, subkey);
        output_right ^= left;

        return {output_left, output_right};
    }

    uint64_t process_block(uint64_t x, const array<uint64_t, 16> subkeys, bool decrypt)
    {

        uint64_t initial_permute = permute::initial_permute(x);
        uint32_t left = initial_permute >> 32;
        uint32_t right = static_cast<uint32_t>(initial_permute);

        for (int round = 0; round < 16; round++)
        {
            uint64_t subkey = decrypt ? subkeys[15 - round] : subkeys[round];
            std::tie(left, right) = feistel_round(left, right, subkey);
        }

        uint64_t result = (static_cast<uint64_t>(right) << 32) | left;
        return permute::reverse_initial_permute(result);
    }

    uint64_t encrypt_block(uint64_t x, const array<uint64_t, 16> subkeys) { return process_block(x, subkeys, false); }
    uint64_t decrypt_block(uint64_t x, const array<uint64_t, 16> subkeys) { return process_block(x, subkeys, true); }
}