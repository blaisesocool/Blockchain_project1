#pragma once
#include <string>
#include <vector>
#include <gmpxx.h>


namespace rsa
{
    using namespace std;

    struct PublicKey  { mpz_class e, n; };      // PU = {e, n}
    struct PrivateKey { mpz_class d, n; };      // PR = {d, n}

    const int BLOCK_SIZE = 100;

    const int MILLER_RABIN_ROUNDS = 20;

    void seedRandom(unsigned long seed);

    mpz_class modPow(mpz_class base, mpz_class exp, const mpz_class& mod);
    mpz_class gcd(mpz_class a, mpz_class b);
    mpz_class modInverse(mpz_class a, mpz_class m);
    bool isProbablePrime(const mpz_class& n, int rounds);
    mpz_class nextPrime(mpz_class x);
    size_t bitLength(mpz_class x);

    void makeKeys(mpz_class p, mpz_class q, mpz_class e, PublicKey& pub, PrivateKey& priv);

    mpz_class randomPrime(int bits);

    void generateKeys(int bits, PublicKey& pub, PrivateKey& priv);

    mpz_class encrypt(mpz_class M, PublicKey pub);
    mpz_class decrypt(mpz_class C, PrivateKey priv);

    vector<mpz_class> textToNumbers(string text);
    string numberToText(mpz_class M);

    vector<mpz_class> encryptText(string text, PublicKey pub);
    string decryptText(vector<mpz_class> blocks, PrivateKey priv);
}
