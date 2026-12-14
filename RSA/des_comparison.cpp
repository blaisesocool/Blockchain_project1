#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "rsa.h"
#include "../des/des.h"
#include "../des/keys.h"

namespace {
using Clock = std::chrono::steady_clock;
constexpr uint64_t DES_KEY = 0x133457799BBCDFF1ULL;
constexpr size_t MESSAGE_BLOCK_BYTES = 100;

struct PkeyDeleter {
    void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct PkeyContextDeleter {
    void operator()(EVP_PKEY_CTX* context) const { EVP_PKEY_CTX_free(context); }
};
struct MdContextDeleter {
    void operator()(EVP_MD_CTX* context) const { EVP_MD_CTX_free(context); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, PkeyContextDeleter>;
using MdContext = std::unique_ptr<EVP_MD_CTX, MdContextDeleter>;

[[noreturn]] void openssl_error(const char* operation) {
    std::fprintf(stderr, "%s failed\n", operation);
    ERR_print_errors_fp(stderr);
    std::exit(1);
}

Pkey generate_library_key() {
    PkeyContext context(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    if (!context || EVP_PKEY_keygen_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), 2048) <= 0)
        openssl_error("OpenSSL RSA key setup");

    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen(context.get(), &raw_key) <= 0)
        openssl_error("OpenSSL RSA key generation");
    return Pkey(raw_key);
}

PkeyContext make_oaep_context(EVP_PKEY* key, bool encrypt) {
    PkeyContext context(EVP_PKEY_CTX_new(key, nullptr));
    if (!context)
        openssl_error("OpenSSL RSA context creation");
    const int initialized =
        encrypt ? EVP_PKEY_encrypt_init(context.get())
                : EVP_PKEY_decrypt_init(context.get());
    if (initialized <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(context.get(), EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(context.get(), EVP_sha256()) <= 0)
        openssl_error("OpenSSL RSA-OAEP setup");
    return context;
}

std::vector<unsigned char> library_encrypt_sample(EVP_PKEY* key,
                                                   const unsigned char* input,
                                                   size_t input_size) {
    auto context = make_oaep_context(key, true);
    std::vector<unsigned char> output(static_cast<size_t>(EVP_PKEY_get_size(key)));
    size_t output_size = output.size();
    if (EVP_PKEY_encrypt(context.get(), output.data(), &output_size,
                         input, input_size) <= 0)
        openssl_error("OpenSSL RSA encryption");
    output.resize(output_size);
    return output;
}

bool library_decrypt_sample(EVP_PKEY* key,
                            const std::vector<unsigned char>& ciphertext,
                            const unsigned char* expected, size_t expected_size) {
    auto context = make_oaep_context(key, false);
    std::vector<unsigned char> output(static_cast<size_t>(EVP_PKEY_get_size(key)));
    size_t output_size = output.size();
    if (EVP_PKEY_decrypt(context.get(), output.data(), &output_size,
                         ciphertext.data(), ciphertext.size()) <= 0)
        openssl_error("OpenSSL RSA decryption");
    return output_size == expected_size &&
           std::equal(output.begin(), output.begin() + output_size, expected);
}

void library_sign_and_verify(EVP_PKEY* key, const unsigned char* message,
                             size_t message_size) {
    MdContext signing(EVP_MD_CTX_new());
    EVP_PKEY_CTX* signing_key_context = nullptr;
    if (!signing ||
        EVP_DigestSignInit(signing.get(), &signing_key_context, EVP_sha256(),
                           nullptr, key) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(signing_key_context,
                                     RSA_PKCS1_PSS_PADDING) <= 0)
        openssl_error("OpenSSL RSA-PSS signing setup");

    size_t signature_size = 0;
    if (EVP_DigestSign(signing.get(), nullptr, &signature_size,
                       message, message_size) <= 0)
        openssl_error("OpenSSL RSA-PSS signature sizing");
    std::vector<unsigned char> signature(signature_size);
    if (EVP_DigestSign(signing.get(), signature.data(), &signature_size,
                       message, message_size) <= 0)
        openssl_error("OpenSSL RSA-PSS signing");
    signature.resize(signature_size);

    MdContext verification(EVP_MD_CTX_new());
    EVP_PKEY_CTX* verification_key_context = nullptr;
    if (!verification ||
        EVP_DigestVerifyInit(verification.get(), &verification_key_context,
                             EVP_sha256(), nullptr, key) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(verification_key_context,
                                     RSA_PKCS1_PSS_PADDING) <= 0)
        openssl_error("OpenSSL RSA-PSS verification setup");
    const int result = EVP_DigestVerify(verification.get(), signature.data(),
                                        signature.size(), message, message_size);
    if (result != 1)
        openssl_error("OpenSSL RSA-PSS verification");
    std::printf("OpenSSL RSA-PSS sign/verify: OK (%zu-byte signature)\n",
                signature.size());
}

std::string make_message(size_t size) {
    std::string message(size, 'A');
    for (size_t i = 0; i < size; ++i)
        message[i] = static_cast<char>('!' + (i % 90));
    return message;
}

size_t encrypt_library_message(const std::string& message, EVP_PKEY* key) {
    auto context = make_oaep_context(key, true);
    const size_t ciphertext_block_bytes =
        static_cast<size_t>(EVP_PKEY_get_size(key));
    std::vector<unsigned char> output(ciphertext_block_bytes);
    size_t ciphertext_bytes = 0;
    for (size_t offset = 0; offset < message.size();
         offset += MESSAGE_BLOCK_BYTES) {
        const size_t input_size =
            std::min(MESSAGE_BLOCK_BYTES, message.size() - offset);
        size_t output_size = output.size();
        if (EVP_PKEY_encrypt(
                context.get(), output.data(), &output_size,
                reinterpret_cast<const unsigned char*>(message.data() + offset),
                input_size) <= 0)
            openssl_error("OpenSSL RSA encryption");
        ciphertext_bytes += output_size;
    }
    return ciphertext_bytes;
}

std::vector<uint64_t> encrypt_des(const std::string& message,
                                 const std::array<uint64_t, 16>& subkeys) {
    std::vector<uint64_t> cipher;
    cipher.reserve((message.size() + 7) / 8);
    for (size_t offset = 0; offset < message.size(); offset += 8) {
        uint64_t block = 0;
        for (size_t i = 0; i < 8; ++i) {
            block <<= 8;
            if (offset + i < message.size())
                block |= static_cast<unsigned char>(message[offset + i]);
        }
        cipher.push_back(des::encrypt_block(block, subkeys));
    }
    return cipher;
}

std::string decrypt_des(const std::vector<uint64_t>& cipher, size_t message_size,
                        const std::array<uint64_t, 16>& subkeys) {
    std::string message;
    message.reserve(cipher.size() * 8);
    for (uint64_t block : cipher) {
        const uint64_t plain = des::decrypt_block(block, subkeys);
        for (int shift = 56; shift >= 0; shift -= 8)
            message.push_back(static_cast<char>((plain >> shift) & 0xff));
    }
    message.resize(message_size);
    return message;
}

double median(std::vector<double> samples) {
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2];
}

double elapsed_seconds(Clock::time_point start) {
    return std::chrono::duration<double>(Clock::now() - start).count();
}
}

int main(int argc, char** argv) {
    const std::string csv_path = argc > 1 ? argv[1] : "rsa_des_comparison.csv";
    const int trials = argc > 2 ? std::max(1, std::atoi(argv[2])) : 3;

    rsa::seedRandom(12345);
    rsa::PublicKey custom_public_key;
    rsa::PrivateKey custom_private_key;
    rsa::generateKeys(1024, custom_public_key, custom_private_key);
    const size_t custom_block_bytes =
        (mpz_sizeinbase(custom_public_key.n.get_mpz_t(), 2) + 7) / 8;
    Pkey library_key = generate_library_key();
    constexpr size_t max_oaep_plaintext =
        256 - 2 * 32 - 2;  // 2048-bit RSA with SHA-256 OAEP
    if (MESSAGE_BLOCK_BYTES > max_oaep_plaintext) {
        std::fprintf(stderr, "RSA plaintext chunk exceeds the OAEP limit\n");
        return 1;
    }
    const auto des_subkeys = keys::generate_all_subkeys(DES_KEY);

    std::ofstream csv(csv_path);
    if (!csv) {
        std::fprintf(stderr, "cannot open %s for writing\n", csv_path.c_str());
        return 1;
    }
    csv << "exp,message_bytes,custom_rsa_blocks,custom_rsa_median_seconds,"
           "custom_rsa_ciphertext_bytes,custom_rsa_expansion,"
           "openssl_rsa_blocks,openssl_rsa_median_seconds,"
           "openssl_rsa_ciphertext_bytes,openssl_rsa_expansion,"
           "des_blocks,des_median_seconds,des_ciphertext_bytes,"
           "des_expansion\n";

    std::printf("Custom RSA (1024-bit, 100-byte chunks), OpenSSL RSA "
                "(2048-bit, OAEP-SHA256, 100-byte chunks), DES; medians of "
                "%d encryption trial(s)\n", trials);
    std::printf("%4s %12s %12s %12s %12s %12s %12s %12s\n",
                "exp", "message B", "custom ms", "custom ct B",
                "OpenSSL ms", "OpenSSL ct B", "DES ms", "DES ct B");

    for (int exponent = 10; exponent <= 26; ++exponent) {
        const size_t message_size = size_t(1) << exponent;
        const std::string message = make_message(message_size);
        std::vector<double> custom_times;
        std::vector<double> library_times;
        std::vector<double> des_times;
        size_t custom_blocks = 0;
        size_t library_ciphertext_bytes = 0;
        size_t des_ciphertext_bytes = 0;
        std::vector<mpz_class> custom_cipher;
        std::vector<uint64_t> des_cipher;

        for (int trial = 0; trial < trials; ++trial) {
            auto start = Clock::now();
            custom_cipher = rsa::encryptText(message, custom_public_key);
            custom_times.push_back(elapsed_seconds(start));
            custom_blocks = custom_cipher.size();

            start = Clock::now();
            library_ciphertext_bytes =
                encrypt_library_message(message, library_key.get());
            library_times.push_back(elapsed_seconds(start));

            start = Clock::now();
            des_cipher = encrypt_des(message, des_subkeys);
            des_times.push_back(elapsed_seconds(start));
            des_ciphertext_bytes = des_cipher.size() * sizeof(uint64_t);
        }

        const double custom_seconds = median(custom_times);
        const double library_seconds = median(library_times);
        const double des_seconds = median(des_times);
        const size_t custom_ciphertext_bytes = custom_blocks * custom_block_bytes;
        const size_t library_blocks =
            (message_size + MESSAGE_BLOCK_BYTES - 1) / MESSAGE_BLOCK_BYTES;
        const std::string sample = message.substr(0, MESSAGE_BLOCK_BYTES);
        const auto custom_sample_cipher =
            rsa::encryptText(sample, custom_public_key);
        const bool custom_ok =
            rsa::decryptText(custom_sample_cipher, custom_private_key) == sample;
        const auto library_sample = library_encrypt_sample(
            library_key.get(),
            reinterpret_cast<const unsigned char*>(sample.data()), sample.size());
        const bool library_ok = library_decrypt_sample(
            library_key.get(), library_sample,
            reinterpret_cast<const unsigned char*>(sample.data()), sample.size());
        const auto des_sample_cipher = encrypt_des(sample, des_subkeys);
        const bool des_ok = decrypt_des(
            des_sample_cipher, sample.size(), des_subkeys) == sample;

        std::printf("%4d %12zu %12.3f %12zu %12.3f %12zu %12.3f %12zu\n",
                    exponent, message_size, custom_seconds * 1000,
                    custom_ciphertext_bytes, library_seconds * 1000,
                    library_ciphertext_bytes, des_seconds * 1000,
                    des_ciphertext_bytes);
        csv << exponent << ',' << message_size << ',' << custom_blocks << ','
            << custom_seconds << ',' << custom_ciphertext_bytes << ','
            << static_cast<double>(custom_ciphertext_bytes) / message_size
            << ',' << library_blocks << ',' << library_seconds << ','
            << library_ciphertext_bytes << ','
            << static_cast<double>(library_ciphertext_bytes) / message_size
            << ',' << des_cipher.size() << ',' << des_seconds << ','
            << des_ciphertext_bytes << ','
            << static_cast<double>(des_ciphertext_bytes) / message_size << '\n';

        if (!custom_ok || !library_ok || !des_ok) {
            std::fprintf(stderr, "round-trip verification failed at 2^%d bytes\n",
                         exponent);
            return 1;
        }
    }
    library_sign_and_verify(library_key.get(),
                            reinterpret_cast<const unsigned char*>(
                                "OpenSSL RSA signing demo"),
                            sizeof("OpenSSL RSA signing demo") - 1);
    std::printf("\nWrote %s\n", csv_path.c_str());
    std::puts("Ciphertext sizes are binary bytes: RSA stores one full modulus "
              "block per 100-byte plaintext chunk; DES stores one 8-byte "
              "block per 8 plaintext bytes. OpenSSL uses 2048-bit RSA-OAEP "
              "with SHA-256; the custom implementation is unpadded RSA and "
              "is educational only. Times compare these implementations.");
    return 0;
}
