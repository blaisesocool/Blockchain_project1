#include "rsa.h"


namespace rsa
{
    using namespace std;

    gmp_randclass rng(gmp_randinit_default);   // random number generator

    void seedRandom(unsigned long seed) {
        rng.seed(seed);
    }

    // ---------- number theory, implemented by hand ----------
    // GMP is only used for the big-integer type mpz_class and its + - * / % << operators.
    // The algorithms RSA needs (modular exponentiation, modular inverse, gcd, primality
    // test) are written here ourselves instead of calling mpz_powm, mpz_invert, mpz_gcd
    // or mpz_nextprime.

    // Square-and-multiply (right-to-left binary method): go through the bits of exp from
    // the lowest to the highest. base runs through base^1, base^2, base^4, ... and is
    // multiplied into the result whenever the current bit of exp is 1.
    // About log2(exp) squarings and at most as many multiplications, each reduced mod m
    // so the numbers never get bigger than m^2.
    mpz_class modPow(mpz_class base, mpz_class exp, const mpz_class& mod) {
        if (mod == 1) return 0;
        mpz_class result = 1;
        base = base % mod;
        while (exp > 0) {
            if (exp % 2 == 1) {
                result = (result * base) % mod;
            }
            base = (base * base) % mod;
            exp >>= 1;
        }
        return result;
    }

    // Euclidean algorithm: gcd(a, b) = gcd(b, a mod b)
    mpz_class gcd(mpz_class a, mpz_class b) {
        while (b != 0) {
            mpz_class r = a % b;
            a = b;
            b = r;
        }
        return a;
    }

    // Extended Euclidean algorithm: finds x with a * x = 1 (mod m).
    // Invariant: old_r = old_s * a (mod m) and r = s * a (mod m). When the remainder
    // reaches 0, old_r is gcd(a, m); if that is 1, old_s is the inverse of a.
    // Returns 0 if a has no inverse mod m (gcd(a, m) != 1).
    mpz_class modInverse(mpz_class a, mpz_class m) {
        mpz_class old_r = a % m, r = m;
        mpz_class old_s = 1,     s = 0;
        while (r != 0) {
            mpz_class quotient = old_r / r;
            mpz_class tmp;
            tmp = old_r - quotient * r;  old_r = r;  r = tmp;
            tmp = old_s - quotient * s;  old_s = s;  s = tmp;
        }
        if (old_r != 1) return 0;
        if (old_s < 0) old_s += m;               // bring the result into 0 .. m-1
        return old_s;
    }

    // Small primes below 1000 (sieve of Eratosthenes), used for a quick trial division
    // before the expensive Miller-Rabin test, and as Miller-Rabin bases.
    static vector<unsigned long> smallPrimes() {
        static vector<unsigned long> primes;
        if (primes.empty()) {
            const unsigned long LIMIT = 1000;
            vector<bool> composite(LIMIT, false);
            for (unsigned long i = 2; i < LIMIT; i++) {
                if (composite[i]) continue;
                primes.push_back(i);
                for (unsigned long j = i * i; j < LIMIT; j += i) composite[j] = true;
            }
        }
        return primes;
    }

    // Miller-Rabin primality test.
    // Write n - 1 = 2^s * r with r odd. For a prime n and any base a, the sequence
    // a^r, a^2r, a^4r, ..., a^(2^s * r) = a^(n-1) mod n either starts with 1 or reaches
    // n-1 before it reaches 1 (Fermat + the only square roots of 1 mod a prime are +-1).
    // If this fails for some base a, n is definitely composite. A composite n passes
    // one round with probability at most 1/4, so `rounds` rounds give an error
    // probability of at most 4^-rounds.
    // The bases are the first `rounds` primes (2, 3, 5, ...). Fixed bases make the test
    // deterministic (same answer every run) and for n < 3.3 * 10^24 the first 13 primes
    // are even proven to be enough.
    bool isProbablePrime(const mpz_class& n, int rounds) {
        if (n < 2) return false;

        // trial division by small primes: decides small n and filters out most candidates
        for (unsigned long p : smallPrimes()) {
            if (n == p) return true;
            if (n % p == 0) return false;
        }

        mpz_class nMinus1 = n - 1;
        mpz_class r = nMinus1;
        int s = 0;
        while (r % 2 == 0) {
            r /= 2;
            s++;
        }

        vector<unsigned long> primes = smallPrimes();
        for (int i = 0; i < rounds; i++) {
            mpz_class a = primes[i];
            mpz_class x = modPow(a, r, n);
            if (x == 1 || x == nMinus1) continue;

            bool composite = true;
            for (int j = 1; j < s; j++) {
                x = (x * x) % n;
                if (x == nMinus1) {
                    composite = false;
                    break;
                }
            }
            if (composite) return false;         // a is a witness: n is not prime
        }
        return true;
    }

    // Number of bits of x: how often x can be halved until it is 0
    size_t bitLength(mpz_class x) {
        size_t bits = 0;
        while (x > 0) {
            x >>= 1;
            bits++;
        }
        return bits;
    }

    // Smallest prime that is bigger than x
    mpz_class nextPrime(mpz_class x) {
        if (x < 2) return 2;
        mpz_class candidate = x + 1;
        if (candidate % 2 == 0 && candidate != 2) candidate += 1;   // only odd numbers can be prime
        while (!isProbablePrime(candidate, MILLER_RABIN_ROUNDS)) {
            candidate += 2;
        }
        return candidate;
    }

    void makeKeys(mpz_class p, mpz_class q, mpz_class e, PublicKey& pub, PrivateKey& priv) {
        mpz_class n = p * q;                     // step 2: n = p * q
        mpz_class phi = (p - 1) * (q - 1);       // step 3: phi(n) = (p-1)(q-1)

        mpz_class d = modInverse(e, phi);        // step 5: d * e = 1 (mod phi)

        pub.e = e;   pub.n = n;
        priv.d = d;  priv.n = n;
    }

    // Random prime with the given number of bits
    mpz_class randomPrime(int bits) {
        mpz_class x = rng.get_z_bits(bits);
        // Set the top two bits. Then x >= 1.5 * 2^(bits-1), so p * q >= 2.25 * 2^(2*bits-2)
        // > 2^(2*bits-1) and n really has 2*bits bits. With only the top bit set,
        // n would have one bit less in about 39 % of the cases.
        // For tiny primes (2 bits, used by the cryptanalysis) only the top bit is set,
        // otherwise x would always be 3 and p == q.
        if (bits > 2) x = x | (mpz_class(3) << (bits - 2));
        else          x = x | (mpz_class(1) << (bits - 1));
        return nextPrime(x);
    }

    void generateKeys(int bits, PublicKey& pub, PrivateKey& priv) {
        mpz_class e = 65537;                     // step 4: common choice for e
        mpz_class p, q, phi;
        do {
            p = randomPrime(bits / 2);           // step 1: two large primes
            q = randomPrime((bits + 1) / 2);
            phi = (p - 1) * (q - 1);
        } while (p == q || rsa::gcd(e, phi) != 1);   // e must be relatively prime to phi(n)

        makeKeys(p, q, e, pub, priv);
    }

    // C = M^e mod n  (modPow = our square-and-multiply)
    mpz_class encrypt(mpz_class M, PublicKey pub) {
        return modPow(M, pub.e, pub.n);
    }

    // M = C^d mod n
    mpz_class decrypt(mpz_class C, PrivateKey priv) {
        return modPow(C, priv.d, priv.n);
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
