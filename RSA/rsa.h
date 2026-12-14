#pragma once
#include <string>
#include <vector>
#include <gmpxx.h>

// RSA following lecture 04 (Public-Key Cryptography and RSA).
//
// mpz_class (from the GMP library) is used for big integers. It works like
// a normal int, but can hold numbers with thousands of bits. Only the type and its
// arithmetic operators are used; modular exponentiation, the modular inverse, gcd and
// the primality test are implemented by hand in rsa.cpp.

namespace rsa
{
    using namespace std;

    struct PublicKey  { mpz_class e, n; };      // PU = {e, n}
    struct PrivateKey { mpz_class d, n; };      // PR = {d, n}

    // Text is cut into blocks of 100 characters (a 1024-bit n holds 128 bytes)
    const int BLOCK_SIZE = 100;

    // Rounds of the Miller-Rabin test: error probability at most 4^-20 per number
    const int MILLER_RABIN_ROUNDS = 20;

    void seedRandom(unsigned long seed);

    // Own implementations of the number theory RSA needs
    mpz_class modPow(mpz_class base, mpz_class exp, const mpz_class& mod);   // base^exp mod m (square-and-multiply)
    mpz_class gcd(mpz_class a, mpz_class b);                               // Euclidean algorithm
    mpz_class modInverse(mpz_class a, mpz_class m);                        // a^-1 mod m (extended Euclid), 0 if none
    bool isProbablePrime(const mpz_class& n, int rounds);                  // Miller-Rabin
    mpz_class nextPrime(mpz_class x);                                      // smallest prime > x
    size_t bitLength(mpz_class x);                                         // number of bits of x (0 for x = 0)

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
