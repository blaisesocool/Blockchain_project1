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

    std::printf("\n%s (%d failure%s)\n", failures ? "SOME TESTS FAILED" : "ALL TESTS PASSED",
                failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}