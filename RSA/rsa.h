#pragma once
#include <string>
#include <vector>
#include <gmpxx.h>

// RSA following lecture 04 (Public-Key Cryptography and RSA).
//
// mpz_class (from the GMP library) is used for big integers. It works like
// a normal int, but can hold numbers with thousands of bits.

namespace rsa
{
    using namespace std;

    struct PublicKey  { mpz_class e, n; };      // PU = {e, n}
    struct PrivateKey { mpz_class d, n; };      // PR = {d, n}

    // Text is cut into blocks of 100 characters (a 1024-bit n holds 128 bytes)
    const int BLOCK_SIZE = 100;

    void seedRandom(unsigned long seed);

    // Key generation from two primes p, q and a chosen e (lecture slide 20)
    void makeKeys(mpz_class p, mpz_class q, mpz_class e, PublicKey& pub, PrivateKey& priv);

    mpz_class randomPrime(int bits);

    // Generate a key pair where n has `bits` bits
    void generateKeys(int bits, PublicKey& pub, PrivateKey& priv);

    mpz_class encrypt(mpz_class M, PublicKey pub);     // C = M^e mod n
    mpz_class decrypt(mpz_class C, PrivateKey priv);   // M = C^d mod n

    // Text <-> numbers (base 256)
    vector<mpz_class> textToNumbers(string text);
    string numberToText(mpz_class M);

    vector<mpz_class> encryptText(string text, PublicKey pub);
    string decryptText(vector<mpz_class> blocks, PrivateKey priv);
}
