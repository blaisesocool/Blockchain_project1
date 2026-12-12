// Our modular exponentiation vs. GMP's mpz_powm (supplement to assignment point 6).
//
// rsa::modPow is a plain square-and-multiply (right-to-left binary method, see rsa.cpp).
// GMP's mpz_powm is the optimised library version (Montgomery reduction and sliding
// windows). Here both compute exactly the same RSA operations so that the cost of
// writing modPow ourselves can be measured:
//   - encryption  C = M^e mod n   with e = 65537 (17 bits -> very cheap)
//   - decryption  M = C^d mod n   with d about as big as n (expensive)
// for several key sizes. mpz_powm is used ONLY here, as the reference for the
// comparison; the RSA implementation itself does not use it.
//
// Usage: ./rsa_modpow [output.csv] [repetitions]
//   Defaults: RSA/csv/rsa_modpow.csv (run from the project root), 200. Plot with RSA/plots/plot_modpow.py.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#include "rsa.h"

using namespace std;
using rsa::PublicKey;
using rsa::PrivateKey;
using Clock = chrono::steady_clock;

mpz_class gmpPowm(const mpz_class& base, const mpz_class& exp, const mpz_class& mod) {
    mpz_class r;
    mpz_powm(r.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return r;
}

// Median time in microseconds of `reps` runs of f(base, exp, mod).
// The result of every run is compared with `expected`.
template <typename F>
double medianMicros(F f, const mpz_class& base, const mpz_class& exp, const mpz_class& mod,
                    int reps, const mpz_class& expected, bool& ok) {
    vector<double> times;
    for (int i = 0; i < reps; i++) {
        auto start = Clock::now();
        mpz_class r = f(base, exp, mod);
        times.push_back(chrono::duration<double, micro>(Clock::now() - start).count());
        if (r != expected) ok = false;
    }
    sort(times.begin(), times.end());
    return times[times.size() / 2];
}

int main(int argc, char* argv[]) {
    string csvPath = argc > 1 ? argv[1] : "RSA/csv/rsa_modpow.csv";
    int reps = argc > 2 ? max(1, atoi(argv[2])) : 200;

    rsa::seedRandom(777);                       // same keys and messages in every run
    gmp_randclass rng(gmp_randinit_default);
    rng.seed(778);

    ofstream csv(csvPath);
    if (!csv) {
        fprintf(stderr, "cannot open %s for writing\n", csvPath.c_str());
        return 1;
    }
    csv << "key_bits,d_bits,reps,enc_own_us,enc_gmp_us,enc_ratio,"
           "dec_own_us,dec_gmp_us,dec_ratio,correct\n";

    printf("Square-and-multiply (own modPow) vs. GMP mpz_powm, median of %d runs\n\n", reps);
    printf("%8s %7s | %12s %12s %7s | %12s %12s %7s | %4s\n",
           "key bits", "d bits", "enc own us", "enc GMP us", "ratio",
           "dec own us", "dec GMP us", "ratio", "ok");

    bool allOk = true;
    for (int bits : {512, 1024, 2048, 4096}) {
        PublicKey pub;
        PrivateKey priv;
        rsa::generateKeys(bits, pub, priv);

        mpz_class M = rng.get_z_range(pub.n);   // random message 0 <= M < n
        mpz_class C = gmpPowm(M, pub.e, pub.n);

        bool ok = rsa::modPow(C, priv.d, priv.n) == M;   // round trip with our code
        int r = bits >= 4096 ? max(1, reps / 10) : reps;   // 4096-bit decryption is slow

        double encOwn = medianMicros(rsa::modPow, M, pub.e, pub.n, r, C, ok);
        double encGmp = medianMicros(gmpPowm,     M, pub.e, pub.n, r, C, ok);
        double decOwn = medianMicros(rsa::modPow, C, priv.d, priv.n, r, M, ok);
        double decGmp = medianMicros(gmpPowm,     C, priv.d, priv.n, r, M, ok);
        allOk = allOk && ok;

        size_t dBits = rsa::bitLength(priv.d);
        printf("%8d %7zu | %12.2f %12.2f %7.2f | %12.2f %12.2f %7.2f | %4s\n",
               bits, dBits, encOwn, encGmp, encOwn / encGmp,
               decOwn, decGmp, decOwn / decGmp, ok ? "yes" : "NO");
        fflush(stdout);

        csv << bits << ',' << dBits << ',' << r << ','
            << encOwn << ',' << encGmp << ',' << encOwn / encGmp << ','
            << decOwn << ',' << decGmp << ',' << decOwn / decGmp << ','
            << (ok ? 1 : 0) << '\n';
    }

    printf("\nwrote %s\n", csvPath.c_str());
    if (!allOk) {
        printf("ERROR: own modPow and mpz_powm gave different results\n");
        return 1;
    }
    return 0;
}
