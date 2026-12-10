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
//   Defaults: rsa_crack.csv, 64, 5. Plot with RSA/plot_crack.py.

#include <algorithm>
#include <chrono>
#include <cmath>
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

// Brute force: find the smallest factor p of n by trying all odd numbers.
// Returns false if no factor was found (n is prime or too big for this attack).
// `tries` counts how many divisions were needed.
bool trialDivision(mpz_class n, mpz_class& p, mpz_class& q, unsigned long& tries) {
    tries = 0;

    mpz_class root;
    mpz_sqrt(root.get_mpz_t(), n.get_mpz_t());
    if (!mpz_fits_ulong_p(root.get_mpz_t())) return false;   // n > 128 bits, way too big anyway
    unsigned long limit = root.get_ui();

    tries++;
    if (mpz_divisible_ui_p(n.get_mpz_t(), 2)) {
        p = 2;
        q = n / 2;
        return true;
    }
    for (unsigned long i = 3; i <= limit; i += 2) {
        tries++;
        if (mpz_divisible_ui_p(n.get_mpz_t(), i)) {
            p = i;
            q = n / p;
            return true;
        }
    }
    return false;
}

// The whole attack: public key in, private key out
bool crack(PublicKey pub, PrivateKey& cracked, unsigned long& tries) {
    mpz_class p, q;
    if (!trialDivision(pub.n, p, q, tries)) return false;

    mpz_class phi = (p - 1) * (q - 1);
    mpz_class d;
    if (mpz_invert(d.get_mpz_t(), pub.e.get_mpz_t(), phi.get_mpz_t()) == 0) return false;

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
    string csvPath = argc > 1 ? argv[1] : "rsa_crack.csv";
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
            nBits = max(nBits, mpz_sizeinbase(pub.n.get_mpz_t(), 2));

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
