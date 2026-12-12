// Cryptanalysis of RSA (assignment point 9).
//
// Goal: find the private key d from the public key {e, n} only.
//
// Attack: factor n with trial division (brute force).
//   1. try every odd number i = 3, 5, 7, ... up to sqrt(n) until i divides n
//      -> then p = i and q = n / p
//   2. phi(n) = (p-1)(q-1)
//   3. d = e^-1 mod phi(n)       (same as in key generation, lecture slide 20)
//
// We do this for key sizes 2^2, 2^3, 2^4, ... bits (plus a few sizes in between
// for a nicer graph) and measure the time. Trial division needs about p/2 tries,
// and p has about bits/2 bits, so the time grows like 2^(bits/2): every 2 extra
// bits of key double the time. For the big keys (128 bit and more) we do not run
// the attack, we only estimate the time from the measured speed.
//
// Usage: ./rsa_crack [output.csv] [max_bits] [keys_per_size]
//   Defaults: RSA/csv/rsa_crack.csv (run from the project root), 64, 5. Plot with RSA/plots/plot_crack.py.

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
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

// The divisions of the attack are done with normal C++ integers instead of mpz_class:
// a key of up to 128 bits fits into an unsigned __int128 (GCC/Clang extension), and
// the keys we really attack (up to 64 bits) even into a 64-bit integer. This is much
// faster than big-integer division and needs no GMP function.
typedef unsigned __int128 u128;

// mpz_class -> u128 (n must be smaller than 2^128)
u128 toU128(const mpz_class& n) {
    mpz_class mask64 = (mpz_class(1) << 64) - 1;
    u128 high = mpz_class(n >> 64).get_ui();
    u128 low  = mpz_class(n & mask64).get_ui();
    return (high << 64) | low;
}

// Integer square root (floor) with Newton's method: x_new = (x + n / x) / 2.
// Starting above sqrt(n), x goes down until it does not change any more.
u128 isqrt(u128 n) {
    if (n < 2) return n;
    u128 x = n;
    u128 y = x / 2 + 1;              // = (x + n/x) / 2 for x = n, written so it cannot overflow
    while (y < x) {
        x = y;
        y = (x + n / x) / 2;
    }
    return x;
}

// Trial division in the integer type T (uint64_t or u128).
// Returns the smallest factor of n, or 0 if there is none up to sqrt(n).
template <typename T>
T smallestFactor(T n, unsigned long& tries) {
    T limit = (T)isqrt(n);
    tries++;
    if (n % 2 == 0) return 2;
    for (T i = 3; i <= limit; i += 2) {
        tries++;
        if (n % i == 0) return i;
    }
    return 0;
}

// Brute force: find the smallest factor p of n by trying all odd numbers.
// Returns false if no factor was found (n is prime or too big for this attack).
// `tries` counts how many divisions were needed.
bool trialDivision(mpz_class n, mpz_class& p, mpz_class& q, unsigned long& tries) {
    tries = 0;
    if (n >= (mpz_class(1) << 128)) return false;           // n > 128 bits, way too big anyway

    u128 n128 = toU128(n);
    u128 factor;
    if (n128 <= UINT64_MAX) {
        factor = smallestFactor<uint64_t>((uint64_t)n128, tries);   // fast path, keys <= 64 bits
    } else {
        factor = smallestFactor<u128>(n128, tries);
    }
    if (factor == 0) return false;

    // u128 -> mpz_class (the factor is at most 64 bits, because it is <= sqrt(n) < 2^64)
    p = (unsigned long)factor;
    q = n / p;
    return true;
}

// The whole attack: public key in, private key out
bool crack(PublicKey pub, PrivateKey& cracked, unsigned long& tries) {
    mpz_class p, q;
    if (!trialDivision(pub.n, p, q, tries)) return false;

    mpz_class phi = (p - 1) * (q - 1);
    mpz_class d = rsa::modInverse(pub.e, phi);   // our extended Euclid, 0 if no inverse
    if (d == 0) return false;

    cracked.d = d;
    cracked.n = pub.n;
    return true;
}

double secondsSince(Clock::time_point start) {
    return chrono::duration<double>(Clock::now() - start).count();
}

// Print a time in a unit a human can read (for the estimates)
string niceTime(double s) {
    char buf[64];
    double year = 365.25 * 24 * 3600;
    if (s < 1e-3)            snprintf(buf, sizeof buf, "%.1f us", s * 1e6);
    else if (s < 1)          snprintf(buf, sizeof buf, "%.1f ms", s * 1e3);
    else if (s < 3600)       snprintf(buf, sizeof buf, "%.1f s", s);
    else if (s < 24 * 3600)  snprintf(buf, sizeof buf, "%.1f hours", s / 3600);
    else if (s < year)       snprintf(buf, sizeof buf, "%.1f days", s / 24 / 3600);
    else                     snprintf(buf, sizeof buf, "%.2e years", s / year);
    return buf;
}

int main(int argc, char* argv[]) {
    string csvPath = argc > 1 ? argv[1] : "RSA/csv/rsa_crack.csv";
    int maxBits = argc > 2 ? atoi(argv[2]) : 64;
    int keysPerSize = argc > 3 ? max(1, atoi(argv[3])) : 5;

    rsa::seedRandom(2024);   // fixed seed -> same keys in every run

    // 2^2 ... 2^6 bits as asked in the assignment, plus sizes in between for the graph
    vector<int> sizes;
    for (int b = 4; b <= maxBits; b += 4) sizes.push_back(b);

    ofstream csv(csvPath);
    if (!csv) {
        printf("cannot open %s\n", csvPath.c_str());
        return 1;
    }
    csv << "bits,n_bits,keys,median_s,min_s,max_s,median_tries,ns_per_try,all_correct\n";

    printf("Brute force (trial division) on RSA keys, %d keys per size\n\n", keysPerSize);
    printf("%5s %6s %14s %14s %14s %16s %10s %8s\n",
           "bits", "n bits", "median", "min", "max", "tries (median)", "ns/try", "correct");

    double nsPerTry = 0;   // speed of the last (largest) run, used for the estimates

    for (int bits : sizes) {
        vector<double> times;
        vector<unsigned long> triesList;
        bool allCorrect = true;
        size_t nBits = 0;

        for (int k = 0; k < keysPerSize; k++) {
            PublicKey pub;
            PrivateKey priv;
            rsa::generateKeys(bits, pub, priv);
            nBits = max(nBits, rsa::bitLength(pub.n));

            PrivateKey cracked;
            unsigned long tries = 0;
            auto start = Clock::now();
            bool found = crack(pub, cracked, tries);
            times.push_back(secondsSince(start));
            triesList.push_back(tries);

            // Check: the cracked key must decrypt a message that was encrypted with the public key
            mpz_class M = (pub.n - 1) / 2;
            bool ok = found && cracked.d == priv.d &&
                      rsa::decrypt(rsa::encrypt(M, pub), cracked) == M;
            allCorrect = allCorrect && ok;
        }

        sort(times.begin(), times.end());
        sort(triesList.begin(), triesList.end());
        double median = times[times.size() / 2];
        unsigned long medianTries = triesList[triesList.size() / 2];
        nsPerTry = median * 1e9 / medianTries;

        printf("%5d %6zu %14s %14s %14s %16lu %10.2f %8s\n",
               bits, nBits, niceTime(median).c_str(), niceTime(times.front()).c_str(),
               niceTime(times.back()).c_str(), medianTries, nsPerTry, allCorrect ? "yes" : "NO");
        fflush(stdout);

        csv << bits << ',' << nBits << ',' << keysPerSize << ',' << median << ','
            << times.front() << ',' << times.back() << ',' << medianTries << ','
            << nsPerTry << ',' << (allCorrect ? 1 : 0) << '\n';
    }

    // Estimate for bigger keys: p has bits/2 bits, so we need about 2^(bits/2) / 2 tries
    // (only odd numbers) in the worst case, at the speed measured above.
    printf("\nEstimated time for bigger keys (%.2f ns per try, worst case 2^(bits/2)/2 tries):\n",
           nsPerTry);
    for (int bits : {128, 256, 512, 1024}) {
        double tries = pow(2.0, bits / 2) / 2;
        printf("%5d bits: %s\n", bits, niceTime(tries * nsPerTry / 1e9).c_str());
    }

    printf("\nwrote %s\n", csvPath.c_str());
    return 0;
}
