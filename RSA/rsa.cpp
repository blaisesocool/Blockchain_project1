#include "rsa.h"


namespace rsa
{
    using namespace std;

    gmp_randclass rng(gmp_randinit_default);   // random number generator

    void seedRandom(unsigned long seed) {
        rng.seed(seed);
    }

    void makeKeys(mpz_class p, mpz_class q, mpz_class e, PublicKey& pub, PrivateKey& priv) {
        mpz_class n = p * q;                     // step 2: n = p * q
        mpz_class phi = (p - 1) * (q - 1);       // step 3: phi(n) = (p-1)(q-1)

        mpz_class d;                             // step 5: d * e = 1 (mod phi)
        mpz_invert(d.get_mpz_t(), e.get_mpz_t(), phi.get_mpz_t());

        pub.e = e;   pub.n = n;
        priv.d = d;  priv.n = n;
    }

    // Random prime with the given number of bits
    mpz_class randomPrime(int bits) {
        mpz_class x = rng.get_z_bits(bits);
        mpz_setbit(x.get_mpz_t(), bits - 1);     // make sure it really has `bits` bits
        mpz_class p;
        mpz_nextprime(p.get_mpz_t(), x.get_mpz_t());
        return p;
    }

    void generateKeys(int bits, PublicKey& pub, PrivateKey& priv) {
        mpz_class e = 65537;                     // step 4: common choice for e
        mpz_class p, q, phi;
        do {
            p = randomPrime(bits / 2);           // step 1: two large primes
            q = randomPrime(bits / 2);
            phi = (p - 1) * (q - 1);
        } while (p == q || gcd(e, phi) != 1);    // e must be relatively prime to phi(n)

        makeKeys(p, q, e, pub, priv);
    }

    // C = M^e mod n  (mpz_powm = modular exponentiation from GMP)
    mpz_class encrypt(mpz_class M, PublicKey pub) {
        mpz_class C;
        mpz_powm(C.get_mpz_t(), M.get_mpz_t(), pub.e.get_mpz_t(), pub.n.get_mpz_t());
        return C;
    }

    // M = C^d mod n
    mpz_class decrypt(mpz_class C, PrivateKey priv) {
        mpz_class M;
        mpz_powm(M.get_mpz_t(), C.get_mpz_t(), priv.d.get_mpz_t(), priv.n.get_mpz_t());
        return M;
    }

    // ---------- text messages ----------
    // RSA encrypts numbers M with 0 <= M < n, so text has to become numbers.
    // Each character is one byte (0-255), so a piece of text is read as a
    // number in base 256. A 1024-bit n holds 128 bytes, so we cut the text
    // into blocks of 100 characters to stay safely below n.

    // Cut the text into blocks and turn every block into a number (base 256)
    vector<mpz_class> textToNumbers(string text) {
        vector<mpz_class> numbers;
        for (size_t i = 0; i < text.size(); i += BLOCK_SIZE) {
            string part = text.substr(i, BLOCK_SIZE);
            mpz_class M = 0;
            for (unsigned char c : part) {
                M = M * 256 + c;
            }
            numbers.push_back(M);
        }
        return numbers;
    }

    // Turn one number back into text (the opposite of textToNumbers)
    string numberToText(mpz_class M) {
        string part;
        while (M > 0) {
            char c = (char)mpz_class(M % 256).get_ui();
            part = c + part;
            M = M / 256;
        }
        return part;
    }

    vector<mpz_class> encryptText(string text, PublicKey pub) {
        vector<mpz_class> blocks;
        for (mpz_class M : textToNumbers(text)) {
            blocks.push_back(encrypt(M, pub));
        }
        return blocks;
    }

    string decryptText(vector<mpz_class> blocks, PrivateKey priv) {
        string text;
        for (mpz_class C : blocks) {
            text += numberToText(decrypt(C, priv));
        }
        return text;
    }
}
