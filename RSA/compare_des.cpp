// Comparison of our RSA with our DES (assignment point 7).
//
// Both ciphers encrypt exactly the same messages (random text, 2^10 B ... 2^22 B)
// on the same machine in the same program, so the numbers can be compared directly.
// For every size we measure:
//   - the encryption time (median of several runs)
//   - the decryption time (one run, also checks that D(E(M)) == M)
//   - the size of the ciphertext
//
// How the two ciphers are used:
//   DES: ECB mode like des/des_file.cpp. The text is padded with spaces to a multiple
//        of 8 bytes, every 8-byte block is encrypted on its own -> ciphertext is
//        (almost) as big as the plaintext.
//   RSA: rsa::encryptText from RSA/rsa.cpp. The text is cut into 100-byte blocks and
//        every block becomes C = M^e mod n with a 1024-bit n -> 128 bytes per block.
//
// Note: GMP from Homebrew in /usr/local is x86_64 only, so this program (and the DES
// code in it) runs through Rosetta on Apple Silicon. Both ciphers run under the same
// conditions, so the comparison is still fair.
//
// Usage: ./rsa_vs_des [output.csv] [trials]
//   Defaults: RSA/csv/rsa_vs_des.csv (run from the project root), 3. Plot with RSA/plots/plot_compare.py.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#include "des.h"
#include "keys.h"
#include "rsa.h"

using namespace std;
using Clock = chrono::steady_clock;

double secondsSince(Clock::time_point start) {
    return chrono::duration<double>(Clock::now() - start).count();
}

// Random printable text (same idea as RSA/benchmark.cpp)
string randomText(size_t size, mt19937& gen) {
    uniform_int_distribution<int> dist(32, 126);
    string s(size, ' ');
    for (char& c : s) c = (char)dist(gen);
    return s;
}

// ---------- DES on text (ECB, like des/des_file.cpp) ----------

vector<uint64_t> desEncryptText(string text, const array<uint64_t, 16>& subkeys) {
    while (text.size() % 8 != 0) text += ' ';       // pad with spaces

    vector<uint64_t> blocks;
    for (size_t i = 0; i < text.size(); i += 8) {
        uint64_t block = 0;
        for (int j = 0; j < 8; j++) {
            block = (block << 8) | (unsigned char)text[i + j];
        }
        blocks.push_back(des::encrypt_block(block, subkeys));
    }
    return blocks;
}

// `length` = original text length, so we know how much padding to cut off
// (the text itself could end with spaces, so we can't just remove all spaces at the end)
string desDecryptText(const vector<uint64_t>& blocks, const array<uint64_t, 16>& subkeys, size_t length) {
    string text;
    for (uint64_t c : blocks) {
        uint64_t block = des::decrypt_block(c, subkeys);
        for (int j = 7; j >= 0; j--) {
            text += (char)((block >> (8 * j)) & 0xFF);
        }
    }
    text.resize(length);                            // remove the padding
    return text;
}

int main(int argc, char* argv[]) {
    string csvPath = argc > 1 ? argv[1] : "RSA/csv/rsa_vs_des.csv";
    int trials = argc > 2 ? max(1, atoi(argv[2])) : 3;

    // DES: same key as des/des_file.cpp and tests/des_benchmark.cpp
    const uint64_t desKey = 0x133457799BBCDFF1ULL;
    auto subkeys = keys::generate_all_subkeys(desKey);

    // RSA: one fixed 1024-bit key (same seed as RSA/benchmark.cpp)
    rsa::seedRandom(12345);
    rsa::PublicKey pub;
    rsa::PrivateKey priv;
    rsa::generateKeys(1024, pub, priv);

    mt19937 gen(42);

    ofstream csv(csvPath);
    if (!csv) {
        printf("cannot open %s\n", csvPath.c_str());
        return 1;
    }
    csv << "exp,plain_bytes,des_enc_s,des_dec_s,des_cipher_bytes,"
           "rsa_enc_s,rsa_dec_s,rsa_cipher_bytes,rsa_enc_vs_des,rsa_dec_vs_des,correct\n";

    printf("DES (ECB, 8-byte blocks) vs RSA (1024 bit, e = 65537, 100-byte blocks), %d trial(s)\n\n",
           trials);
    printf("%4s %9s | %10s %10s %10s | %10s %10s %10s | %8s %8s %4s\n",
           "exp", "plain B", "DES enc s", "DES dec s", "DES ciph", "RSA enc s", "RSA dec s",
           "RSA ciph", "enc R/D", "dec R/D", "ok");

    bool allCorrect = true;
    for (int exp = 10; exp <= 22; exp++) {
        size_t size = size_t(1) << exp;
        string msg = randomText(size, gen);

        // ----- encryption, several trials, keep the median -----
        vector<double> desTimes, rsaTimes;
        vector<uint64_t> desCipher;
        vector<mpz_class> rsaCipher;
        for (int t = 0; t < trials; t++) {
            auto start = Clock::now();
            desCipher = desEncryptText(msg, subkeys);
            desTimes.push_back(secondsSince(start));

            start = Clock::now();
            rsaCipher = rsa::encryptText(msg, pub);
            rsaTimes.push_back(secondsSince(start));
        }
        sort(desTimes.begin(), desTimes.end());
        sort(rsaTimes.begin(), rsaTimes.end());
        double desEnc = desTimes[desTimes.size() / 2];
        double rsaEnc = rsaTimes[rsaTimes.size() / 2];

        // ----- decryption, once (slow for RSA), also checks correctness -----
        auto start = Clock::now();
        string desPlain = desDecryptText(desCipher, subkeys, msg.size());
        double desDec = secondsSince(start);

        start = Clock::now();
        string rsaPlain = rsa::decryptText(rsaCipher, priv);
        double rsaDec = secondsSince(start);

        bool ok = desPlain == msg && rsaPlain == msg;
        allCorrect = allCorrect && ok;

        // ----- ciphertext size -----
        size_t desBytes = desCipher.size() * 8;      // 8 bytes per DES block
        size_t rsaBytes = rsaCipher.size() * 128;    // every RSA block is a number < n (1024 bit)

        printf("%4d %9zu | %10.5f %10.5f %10zu | %10.5f %10.5f %10zu | %8.2f %8.1f %4s\n",
               exp, size, desEnc, desDec, desBytes, rsaEnc, rsaDec, rsaBytes,
               rsaEnc / desEnc, rsaDec / desDec, ok ? "yes" : "NO");
        fflush(stdout);

        csv << exp << ',' << size << ',' << desEnc << ',' << desDec << ',' << desBytes << ','
            << rsaEnc << ',' << rsaDec << ',' << rsaBytes << ','
            << rsaEnc / desEnc << ',' << rsaDec / desDec << ',' << (ok ? 1 : 0) << '\n';
    }

    printf("\nwrote %s\n", csvPath.c_str());
    if (!allCorrect) {
        printf("ERROR: some decryptions did not match the plaintext\n");
        return 1;
    }
    return 0;
}
