#include <random>
#include <cstdlib>
#include <string>
#include <tuple>
#include "des.h"
#include "pbox.h"
#include "permute.h"
#include "sbox.h"
#include "keys.h"

static int failures = 0;

static void check(const char* name, bool ok)
{
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++failures;
}

static void known_answer(const char* name, uint64_t key, uint64_t pt, uint64_t expected)
{
    auto sk = keys::generate_all_subkeys(key);
    uint64_t ct = des::encrypt_block(pt, sk);
    bool ok = (ct == expected) && (des::decrypt_block(ct, sk) == pt);
    check(name, ok);
    if (ct != expected)
        std::printf("       got %016llX, expected %016llX\n",
                    (unsigned long long)ct, (unsigned long long)expected);
}

int main()
{
    auto hex = [](const char* n, uint64_t v) { std::printf("%-12s %llX\n", n, (unsigned long long)v); };

    uint64_t ip = permute::initial_permute(0x0123456789ABCDEFULL);
    hex("IP",        ip);                                  // expect CC00CCFFF0AAF0AA
    hex("IP^-1(IP)", permute::reverse_initial_permute(ip));// expect 123456789ABCDEF
    hex("E(R0)",     permute::expand_permute(0xF0AAF0AA)); // expect 7A15557A1555

    auto [c, d] = keys::prepare_key(0x133457799BBCDFF1ULL);
    hex("C0",        c);                                   // expect 0xF0CCAAF
    hex("D0",        d);                                   // expect 0x556678F
    uint64_t k1; std::tie(c, d, k1) = keys::generate_subkey(c, d, 1);
    hex("K1",        k1);                                  // expect 1B02EFFC7072

    hex("S(E^K1)",   sbox::substitute(0x7A15557A1555ULL ^ 0x1B02EFFC7072ULL)); // expect 5C82B597
    hex("P(S)",      pbox::transpose(0x5C82B597));         // expect 234AA9BB

    // 1. Known-answer tests
    known_answer("worked example",       0x133457799BBCDFF1ULL, 0x0123456789ABCDEFULL, 0x85E813540F0AB405ULL);
    known_answer("FIPS 81 'Now is t'",   0x0123456789ABCDEFULL, 0x4E6F772069732074ULL, 0x3FA40E8A984D4815ULL);
    known_answer("NBS single-bit",       0x0101010101010101ULL, 0x8000000000000000ULL, 0x95F8A5E5DD31D900ULL);
    known_answer("Schneier vector",      0x0E329232EA6D0D73ULL, 0x8787878787878787ULL, 0x0000000000000000ULL);

    // 2. Parity bits must be ignored
    {
        uint64_t key = 0x133457799BBCDFF1ULL, pt = 0x0123456789ABCDEFULL;
        auto sk  = keys::generate_all_subkeys(key);
        auto sk2 = keys::generate_all_subkeys(key ^ 0x0101010101010101ULL);
        check("parity bits ignored", des::encrypt_block(pt, sk) == des::encrypt_block(pt, sk2));
    }

    // 3. Round trip on random data
    {
        std::mt19937_64 rng(12345);
        bool ok = true;
        for (int i = 0; i < 10000 && ok; ++i)
        {
            uint64_t key = rng(), pt = rng();
            auto sk = keys::generate_all_subkeys(key);
            ok = des::decrypt_block(des::encrypt_block(pt, sk), sk) == pt;
        }
        check("round trip x10000", ok);
    }

    // 4. Complement property: E(~k, ~p) == ~E(k, p)
    {
        std::mt19937_64 rng(777);
        bool ok = true;
        for (int i = 0; i < 1000 && ok; ++i)
        {
            uint64_t key = rng(), pt = rng();
            auto sk  = keys::generate_all_subkeys(key);
            auto skc = keys::generate_all_subkeys(~key);
            ok = des::encrypt_block(~pt, skc) == ~des::encrypt_block(pt, sk);
        }
        check("complement property", ok);
    }

    // 5. Weak key: encrypting twice gives back the plaintext
    {
        uint64_t pt = 0xDEADBEEFCAFEBABEULL;
        auto sk = keys::generate_all_subkeys(0x0101010101010101ULL);
        check("weak key self-inverse", des::encrypt_block(des::encrypt_block(pt, sk), sk) == pt);
    }

    // 6. Avalanche on a 1-bit plaintext change
    {
        auto sk = keys::generate_all_subkeys(0x133457799BBCDFF1ULL);
        uint64_t a = des::encrypt_block(0, sk), b = des::encrypt_block(1, sk);
        int diff = __builtin_popcountll(a ^ b);
        std::printf("       avalanche: %d of 64 bits differ\n", diff);
        check("avalanche (20..44 bits)", diff >= 20 && diff <= 44);
    }


    // ----- Edge cases -----

    // 7. Extreme values: key and plaintext all zeros / all ones
    known_answer("all zeros",            0x0000000000000000ULL, 0x0000000000000000ULL, 0x8CA64DE9C1B123A7ULL);
    known_answer("all ones",             0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0x7359B2163E4EDC58ULL);

    // 8. The 4 weak keys: all 16 subkeys are the same, so encrypting twice gives back the plaintext
    {
        const uint64_t weak[4] = {
            0x0101010101010101ULL, 0xFEFEFEFEFEFEFEFEULL,
            0xE0E0E0E0F1F1F1F1ULL, 0x1F1F1F1F0E0E0E0EULL
        };
        uint64_t pt = 0x0123456789ABCDEFULL;
        bool ok = true;
        for (int i = 0; i < 4; i++)
        {
            auto sk = keys::generate_all_subkeys(weak[i]);
            for (int r = 1; r < 16; r++)
                if (sk[r] != sk[0]) ok = false;

            if (des::encrypt_block(des::encrypt_block(pt, sk), sk) != pt) ok = false;
        }
        check("4 weak keys: equal subkeys, E(E(p)) = p", ok);
    }

    // 9. The 6 semi-weak key pairs (k1, k2): encrypting with k1 and then with k2 gives back the plaintext
    {
        const uint64_t semi_weak[6][2] = {
            {0x01FE01FE01FE01FEULL, 0xFE01FE01FE01FE01ULL},
            {0x1FE01FE00EF10EF1ULL, 0xE01FE01FF10EF10EULL},
            {0x01E001E001F101F1ULL, 0xE001E001F101F101ULL},
            {0x1FFE1FFE0EFE0EFEULL, 0xFE1FFE1FFE0EFE0EULL},
            {0x011F011F010E010EULL, 0x1F011F010E010E01ULL},
            {0xE0FEE0FEF1FEF1FEULL, 0xFEE0FEE0FEF1FEF1ULL}
        };
        uint64_t pt = 0x0123456789ABCDEFULL;
        bool ok = true;
        for (int i = 0; i < 6; i++)
        {
            auto sk1 = keys::generate_all_subkeys(semi_weak[i][0]);
            auto sk2 = keys::generate_all_subkeys(semi_weak[i][1]);
            if (des::encrypt_block(des::encrypt_block(pt, sk1), sk2) != pt) ok = false;
            if (des::encrypt_block(des::encrypt_block(pt, sk2), sk1) != pt) ok = false;
        }
        check("6 semi-weak key pairs: E_k2(E_k1(p)) = p", ok);
    }

    // 10. Avalanche for every single plaintext bit: flip bit i, count changed cipher bits
    {
        uint64_t pt = 0x0123456789ABCDEFULL;
        auto sk = keys::generate_all_subkeys(0x133457799BBCDFF1ULL);
        uint64_t c = des::encrypt_block(pt, sk);
        int min = 64, max = 0, sum = 0;
        for (int i = 0; i < 64; i++)
        {
            uint64_t c2 = des::encrypt_block(pt ^ (1ULL << i), sk);
            int diff = __builtin_popcountll(c ^ c2);
            if (diff < min) min = diff;
            if (diff > max) max = diff;
            sum += diff;
        }
        std::printf("       plaintext avalanche (64 flips): min %d, max %d, average %.1f of 64 bits\n",
                    min, max, sum / 64.0);
        check("plaintext avalanche (average 28..36)", sum / 64.0 >= 28 && sum / 64.0 <= 36);
    }

    // 11. Avalanche for every key bit (the 8 parity bits are skipped, they change nothing)
    {
        uint64_t key = 0x133457799BBCDFF1ULL, pt = 0x0123456789ABCDEFULL;
        uint64_t c = des::encrypt_block(pt, keys::generate_all_subkeys(key));
        int min = 64, max = 0, sum = 0, count = 0;
        for (int i = 0; i < 64; i++)
        {
            if (i % 8 == 0) continue;   // bit 0, 8, 16, ... (lowest bit of each byte) = parity bit
            uint64_t c2 = des::encrypt_block(pt, keys::generate_all_subkeys(key ^ (1ULL << i)));
            int diff = __builtin_popcountll(c ^ c2);
            if (diff < min) min = diff;
            if (diff > max) max = diff;
            sum += diff;
            count++;
        }
        std::printf("       key avalanche (%d flips): min %d, max %d, average %.1f of 64 bits\n",
                    count, min, max, (double)sum / count);
        check("key avalanche (average 28..36)", (double)sum / count >= 28 && (double)sum / count <= 36);
    }

    std::printf("\n%s (%d failure%s)\n", failures ? "SOME TESTS FAILED" : "ALL TESTS PASSED",
                failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}