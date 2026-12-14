// RSA performance analysis (assignment point 6).
//
// For a fixed 1024-bit key and plaintext sizes 2^10 B ... 2^22 B we measure:
//   - the time needed for encryption (rsa::encryptText: text -> blocks -> C = M^e mod n)
//   - the size of the ciphertext
//       * binary size : every block is a number < n, so it needs 128 bytes (1024 bits)
//       * file size   : the decimal text format written by files::saveCipher
//   - the time needed for decryption, which also checks that D(E(M)) == M
//
// Usage: ./rsa_bench [output.csv] [trials]
//   Results go to RSA/csv/rsa_benchmark.csv by default (run from the project root); plot them with RSA/plots/plot_rsa.py.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#include "rsa.h"

using namespace std;
using rsa::PublicKey;
using rsa::PrivateKey;
using Clock = chrono::steady_clock;

// Random printable ASCII text. Printable characters are used on purpose: numberToText
// drops leading zero bytes of a block, so arbitrary binary data with a 0x00 byte at the
// start of a block would not survive a round trip (a limitation of the text encoding).
string randomText(size_t size, mt19937& gen) {
    uniform_int_distribution<int> dist(32, 126);
    string s(size, ' ');
    for (char& c : s) c = (char)dist(gen);
    return s;
}

double secondsSince(Clock::time_point start) {
    return chrono::duration<double>(Clock::now() - start).count();
}

int main(int argc, char* argv[]) {
    string csvPath = argc > 1 ? argv[1] : "RSA/csv/rsa_benchmark.csv";
    int trials = argc > 2 ? max(1, atoi(argv[2])) : 5;

    // Fixed seeds so that the key and the messages are the same in every run
    rsa::seedRandom(12345);
    mt19937 gen(42);

    PublicKey pub;
    PrivateKey priv;
    rsa::generateKeys(1024, pub, priv);
    size_t nBits = rsa::bitLength(pub.n);
    size_t blockBytes = (nBits + 7) / 8;                    // 128 bytes per ciphertext block

    ofstream csv(csvPath);
    if (!csv) {
        fprintf(stderr, "cannot open %s for writing\n", csvPath.c_str());
        return 1;
    }
    csv << "exp,plain_bytes,blocks,trials,enc_median_s,enc_min_s,enc_max_s,"
           "enc_MBps,us_per_block,cipher_bytes_binary,cipher_bytes_file,"
           "expansion_binary,expansion_file,dec_s,correct\n";

    printf("RSA benchmark: n has %zu bits, e = %s, plaintext block = %d B, %d trial(s)\n\n",
           nBits, pub.e.get_str().c_str(), rsa::BLOCK_SIZE, trials);
    printf("%4s %10s %7s %12s %10s %10s %12s %12s %7s %10s %4s\n",
           "exp", "plain B", "blocks", "enc (s)", "MB/s", "us/block",
           "cipher bin", "cipher file", "x bin", "dec (s)", "ok");

    // Warm-up, so the first measurement is not slowed down by cold caches
    rsa::encryptText(randomText(1024, gen), pub);

    bool allCorrect = true;
    for (int exp = 10; exp <= 22; exp++) {
        size_t size = size_t(1) << exp;
        string msg = randomText(size, gen);

        // Encryption: several trials, keep the median
        vector<double> times;
        vector<mpz_class> cipher;
        for (int t = 0; t < trials; t++) {
            auto start = Clock::now();
            cipher = rsa::encryptText(msg, pub);
            times.push_back(secondsSince(start));
        }
        sort(times.begin(), times.end());
        double median = times[times.size() / 2];
        if (times.size() % 2 == 0) {
            median = (times[times.size() / 2 - 1] + times[times.size() / 2]) / 2.0;
        }

        // Ciphertext size
        size_t blocks = cipher.size();
        size_t binBytes = blocks * blockBytes;
        size_t fileBytes = 0;                                // decimal digits + '\n' per block
        for (mpz_class& C : cipher) fileBytes += C.get_str().size() + 1;   // exactly what saveCipher writes

        // Decryption once, to check correctness and compare with encryption time
        auto start = Clock::now();
        string decrypted = rsa::decryptText(cipher, priv);
        double decTime = secondsSince(start);
        bool ok = decrypted == msg;
        allCorrect = allCorrect && ok;

        double mbps = size / 1e6 / median;
        double usBlock = median * 1e6 / blocks;
        double xBin = (double)binBytes / size;
        double xFile = (double)fileBytes / size;

        printf("%4d %10zu %7zu %12.6f %10.3f %10.2f %12zu %12zu %7.3f %10.4f %4s\n",
               exp, size, blocks, median, mbps, usBlock, binBytes, fileBytes, xBin, decTime,
               ok ? "yes" : "NO");
        fflush(stdout);

        csv << exp << ',' << size << ',' << blocks << ',' << trials << ','
            << median << ',' << times.front() << ',' << times.back() << ','
            << mbps << ',' << usBlock << ',' << binBytes << ',' << fileBytes << ','
            << xBin << ',' << xFile << ',' << decTime << ',' << (ok ? 1 : 0) << '\n';
    }

    printf("\nwrote %s\n", csvPath.c_str());
    if (!allCorrect) {
        printf("ERROR: some decryptions did not match the plaintext\n");
        return 1;
    }
    return 0;
}
