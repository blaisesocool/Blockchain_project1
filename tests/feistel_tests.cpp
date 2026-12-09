#include "feistel.hpp"
#include "text.hpp"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

// Local to the tests: byte-wise comparison of two buffers.
static bool bytes_equal(const helper::Bytes& a, const helper::Bytes& b)
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

int main()
{
    try
    {
        std::mt19937 random(42);

        std::string binary;
        for (int i = 0; i < 256; ++i) binary += static_cast<char>(i);

        std::vector<std::string> messages = {
            "", "A", "abc", "Hello, Twofish!",
            std::string(15, 'A'), std::string(16, 'A'), std::string(17, 'A'),
            "ABCDABCDABCDABCDABCDABCDABCDABCD",
            std::string("A\0B\0C", 5), binary, std::string(1000, 'Z')
        };
        messages.push_back(std::string(257, '\0'));
        for (char& byte : messages.back()) byte = static_cast<char>(random() % 256);

        int passed = 0;

        // ---- 1. Round trip, wrong key, block alignment ----
        for (size_t key_size : {16u, 24u, 32u})
        {
            for (int key_number = 0; key_number < 5; ++key_number)
            {
                helper::Bytes key(key_size);
                for (auto& byte : key) byte = static_cast<uint8_t>(random() % 256);

                for (const auto& message : messages)
                {
                    const auto cipher = encrypt_text(message, key);
                    const auto recovered = decrypt_text(cipher, key);
                    if (recovered != message)
                    {
                        std::printf("FAIL: %zu-bit key #%d, %zu-byte message\n",
                                    key_size * 8, key_number + 1, message.size());
                        return 1;
                    }
                    if (!cipher.empty() && cipher.size() % helper::BLOCK_BYTES != 0)
                    {
                        std::printf("FAIL: ciphertext length is not block aligned\n");
                        return 1;
                    }

                    helper::Bytes wrong_key = key;
                    wrong_key[0] ^= 0xFF;
                    try
                    {
                        const auto wrong_recovered = decrypt_text(cipher, wrong_key);
                        if (!message.empty() && wrong_recovered == message)
                        {
                            std::printf("FAIL: wrong key decrypted the plaintext\n");
                            return 1;
                        }
                    }
                    catch (const std::runtime_error&)
                    {
                    }
                    ++passed;
                }
            }
            std::printf("PASS: %zu-bit keys, 5 random keys x %zu messages\n",
                        key_size * 8, messages.size());
        }

        // ---- 2. Extra correctness tests: varied lengths, contents, fresh random keys ----
        {
            auto random_key = [&](size_t size) {
                helper::Bytes k(size);
                for (auto& b : k) b = static_cast<uint8_t>(random() % 256);
                return k;
            };
            auto random_message = [&](size_t len) {
                std::string m(len, '\0');
                for (char& c : m) c = static_cast<char>(random() % 256);
                return m;
            };
            auto roundtrip = [&](const std::string& m, const helper::Bytes& key, const char* what) {
                if (decrypt_text(encrypt_text(m, key), key) != m)
                {
                    std::printf("FAIL: %s (%zu-bit key, %zu-byte message)\n",
                                what, key.size() * 8, m.size());
                    return false;
                }
                ++passed;
                return true;
            };

            // Fixed edge cases: all zeros, all 0xFF, whitespace, UTF-8, repeating patterns
            const std::vector<std::string> extra = {
                std::string(64, '\0'),
                std::string(48, '\xFF'),
                " \t\r\n\r\n  \t",
                "h\xC3\xA9llo w\xC3\xB6rld, \xE4\xBD\xA0\xE5\xA5\xBD",
                "ABABABABABABABABABABABABABABABABAB",
                "0123456789",
                "The quick brown fox jumps over the lazy dog",
            };

            for (size_t key_size : {16u, 24u, 32u})
            {
                for (const auto& m : extra)
                    if (!roundtrip(m, random_key(key_size), "fixed edge case")) return 1;

                // Every length 0..70 (all residues mod 16, several blocks), fresh key each time
                for (size_t len = 0; len <= 70; ++len)
                    if (!roundtrip(random_message(len), random_key(key_size), "every length 0..70")) return 1;

                // Random lengths up to 5000 with random bytes
                for (int i = 0; i < 100; ++i)
                    if (!roundtrip(random_message(random() % 5001), random_key(key_size), "random length")) return 1;

                std::printf("PASS: %zu-bit keys, extra tests (lengths 0..70, 100 random lengths, edge cases)\n",
                            key_size * 8);
            }
        }

        // ---- 3. Properties of this construction (ECB + PKCS#7, deterministic) ----
        {
            auto expect = [](bool cond, const char* what, size_t key_bits, size_t len) {
                if (!cond)
                    std::printf("FAIL: %s (%zu-bit key, %zu-byte message)\n", what, key_bits, len);
                return cond;
            };

            for (size_t key_size : {16u, 24u, 32u})
            {
                helper::Bytes key(key_size);
                for (auto& b : key) b = static_cast<uint8_t>(random() % 256);
                helper::Bytes other = key;
                other.back() ^= 0x01;                      // key differing in a single bit

                for (size_t len = 0; len <= 70; ++len)
                {
                    std::string m(len, '\0');
                    for (char& c : m) c = static_cast<char>(random() % 256);

                    const auto c1 = encrypt_text(m, key);
                    const size_t bits = key_size * 8;

                    // Padding always adds 1..16 bytes, so a multiple of 16 gets a whole extra block
                    if (!expect(c1.size() == (len / 16 + 1) * 16, "ciphertext length", bits, len)) return 1;
                    // No IV, so same key + same plaintext = same ciphertext
                    if (!expect(encrypt_text(m, key) == c1, "deterministic", bits, len)) return 1;
                    // A one-bit key change must change the ciphertext
                    if (!expect(encrypt_text(m, other) != c1, "key sensitivity", bits, len)) return 1;
                    // Flipping a bit in the last block must never give back the original
                    auto tampered = c1;
                    tampered.back() ^= 0x01;
                    try
                    {
                        if (!expect(decrypt_text(tampered, key) != m, "tamper detected", bits, len)) return 1;
                    }
                    catch (const std::runtime_error&) {}   // bad padding is also an acceptable outcome
                    ++passed;
                }

                // Ciphertext must be a non-zero multiple of 16, anything else is rejected
                for (size_t bad : {0u, 1u, 15u, 17u, 31u})
                {
                    bool threw = false;
                    try { decrypt_text(helper::Bytes(bad, 0), key); }
                    catch (const std::invalid_argument&) { threw = true; }
                    if (!expect(threw, "invalid ciphertext length rejected", key_size * 8, bad)) return 1;
                }
                std::printf("PASS: %zu-bit keys, construction properties\n", key_size * 8);
            }
        }

        // ---- 4. Published Twofish test vectors (all-zero key, all-zero block) ----
        // Source: Twofish submission, Appendix A.2, I=1 for each key size.
        // https://www.schneier.com/wp-content/uploads/2016/02/paper-twofish-paper.pdf
        const helper::Bytes expected[] = {
            {0x9F, 0x58, 0x9F, 0x5C, 0xF6, 0x12, 0x2C, 0x32, 0xB6, 0xBF, 0xEC, 0x2F, 0x2A, 0xE8, 0xC3, 0x5A},
            {0xEF, 0xA7, 0x1F, 0x78, 0x89, 0x65, 0xBD, 0x44, 0x53, 0xF8, 0x60, 0x17, 0x8F, 0xC1, 0x91, 0x01},
            {0x57, 0xFF, 0x73, 0x9D, 0x4D, 0xC9, 0x2C, 0x1B, 0xD7, 0xFC, 0x01, 0x70, 0x0C, 0xC8, 0x21, 0x6F}
        };
        for (size_t i = 0; i < 3; ++i)
        {
            const auto ks = twofish::expand_key(helper::Bytes(16 + 8 * i, 0));
            helper::Bytes plain(16, 0), cipher(16), recovered(16);
            twofish::encrypt_block(ks, plain.data(), cipher.data());
            twofish::decrypt_block(ks, expected[i].data(), recovered.data());
            if (!bytes_equal(cipher, expected[i]) || !bytes_equal(recovered, plain))
            {
                std::printf("FAIL: %zu-bit published test vector\n", (16 + 8 * i) * 8);
                return 1;
            }
        }
        std::printf("All %d message tests and 3 published test vectors passed.\n", passed);
        return 0;
    }
    catch (const std::exception& error)
    {
        std::printf("FAIL: %s\n", error.what());
        return 1;
    }
}