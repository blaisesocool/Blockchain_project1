#include "rsa.h"


namespace rsa
{
    using namespace std;

    gmp_randclass rng(gmp_randinit_default);

    void seedRandom(unsigned long seed)
    {
        rng.seed(seed);
    }

    mpz_class modPow(mpz_class base, mpz_class exp, const mpz_class& mod)
    {
        if (mod == 1) return 0;
        mpz_class result = 1;
        base = base % mod;
        while (exp > 0)
        {
            if (exp % 2 == 1)
            {
                result = (result * base) % mod;
            }
            base = (base * base) % mod;
            exp >>= 1;
        }
        return result;
    }


    mpz_class gcd(mpz_class a, mpz_class b)
    {
        while (b != 0)
        {
            mpz_class r = a % b;
            a = b;
            b = r;
        }
        return a;
    }


    mpz_class modInverse(mpz_class a, mpz_class m)
    {
        mpz_class old_r = a % m, r = m;
        mpz_class old_s = 1, s = 0;
        while (r != 0)
        {
            mpz_class quotient = old_r / r;
            mpz_class tmp;
            tmp = old_r - quotient * r;
            old_r = r;
            r = tmp;
            tmp = old_s - quotient * s;
            old_s = s;
            s = tmp;
        }
        if (old_r != 1) return 0;
        if (old_s < 0) old_s += m;
        return old_s;
    }


    static vector<unsigned long> smallPrimes()
    {
        static vector<unsigned long> primes;
        if (primes.empty())
        {
            const unsigned long LIMIT = 1000;
            vector<bool> composite(LIMIT, false);
            for (unsigned long i = 2; i < LIMIT; i++)
            {
                if (composite[i]) continue;
                primes.push_back(i);
                for (unsigned long j = i * i; j < LIMIT; j += i) composite[j] = true;
            }
        }
        return primes;
    }


    bool isProbablePrime(const mpz_class& n, int rounds)
    {
        if (n < 2) return false;


        for (unsigned long p : smallPrimes())
        {
            if (n == p) return true;
            if (n % p == 0) return false;
        }

        mpz_class nMinus1 = n - 1;
        mpz_class r = nMinus1;
        int s = 0;
        while (r % 2 == 0)
        {
            r /= 2;
            s++;
        }

        vector<unsigned long> primes = smallPrimes();
        for (int i = 0; i < rounds; i++)
        {
            mpz_class a = primes[i];
            mpz_class x = modPow(a, r, n);
            if (x == 1 || x == nMinus1) continue;

            bool composite = true;
            for (int j = 1; j < s; j++)
            {
                x = (x * x) % n;
                if (x == nMinus1)
                {
                    composite = false;
                    break;
                }
            }
            if (composite) return false;
        }
        return true;
    }


    size_t bitLength(mpz_class x)
    {
        size_t bits = 0;
        while (x > 0)
        {
            x >>= 1;
            bits++;
        }
        return bits;
    }


    mpz_class nextPrime(mpz_class x)
    {
        if (x < 2) return 2;
        mpz_class candidate = x + 1;
        if (candidate % 2 == 0 && candidate != 2) candidate += 1;
        while (!isProbablePrime(candidate, MILLER_RABIN_ROUNDS))
        {
            candidate += 2;
        }
        return candidate;
    }

    void makeKeys(mpz_class p, mpz_class q, mpz_class e, PublicKey& pub, PrivateKey& priv)
    {
        mpz_class n = p * q;
        mpz_class phi = (p - 1) * (q - 1);

        mpz_class d = modInverse(e, phi);

        pub.e = e;
        pub.n = n;
        priv.d = d;
        priv.n = n;
    }


    mpz_class randomPrime(int bits)
    {
        mpz_class x = rng.get_z_bits(bits);


        if (bits > 2) x = x | (mpz_class(3) << (bits - 2));
        else x = x | (mpz_class(1) << (bits - 1));
        return nextPrime(x);
    }

    void generateKeys(int bits, PublicKey& pub, PrivateKey& priv)
    {
        mpz_class e = 65537;
        mpz_class p, q, phi;
        do
        {
            p = randomPrime(bits / 2);
            q = randomPrime((bits + 1) / 2);
            phi = (p - 1) * (q - 1);
        }
        while (p == q || rsa::gcd(e, phi) != 1);

        makeKeys(p, q, e, pub, priv);
    }

    mpz_class encrypt(mpz_class M, PublicKey pub)
    {
        return modPow(M, pub.e, pub.n);
    }


    mpz_class decrypt(mpz_class C, PrivateKey priv)
    {
        return modPow(C, priv.d, priv.n);
    }

    vector<mpz_class> textToNumbers(string text)
    {
        vector<mpz_class> numbers;
        for (size_t i = 0; i < text.size(); i += BLOCK_SIZE)
        {
            string part = text.substr(i, BLOCK_SIZE);
            mpz_class M = 0;
            for (unsigned char c : part)
            {
                M = M * 256 + c;
            }
            numbers.push_back(M);
        }
        return numbers;
    }


    string numberToText(mpz_class M)
    {
        string part;
        while (M > 0)
        {
            char c = (char)mpz_class(M % 256).get_ui();
            part = c + part;
            M = M / 256;
        }
        return part;
    }

    vector<mpz_class> encryptText(string text, PublicKey pub)
    {
        vector<mpz_class> blocks;
        for (mpz_class M : textToNumbers(text))
        {
            blocks.push_back(encrypt(M, pub));
        }
        return blocks;
    }

    string decryptText(vector<mpz_class> blocks, PrivateKey priv)
    {
        string text;
        for (mpz_class C : blocks)
        {
            text += numberToText(decrypt(C, priv));
        }
        return text;
    }
}
