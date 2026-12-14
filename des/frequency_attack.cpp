// Letter frequency attack (task 6).
//  1) Caesar: count the letters in caesar_cipher.txt, try all 26 keys and take the one
//     whose letter frequencies look most like English -> finds k and the plaintext.
//  2) des: the same attack on des_cipher.bin -> no key gives English-like
//     frequencies, so the attack does not work.
//  3) des: count all 256 byte values and all 8-byte blocks of des_cipher.bin
//     (uniform bytes? repeated blocks because of ECB?)
// Writes frequencies.csv, chi_squared.csv and byte_frequencies.csv for the plots (des/frequency_plot.py).
// Usage: des/bin/frequency_attack   (run from the project folder, after des/bin/caesar and des/bin/des_file)

#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <cmath>
#include <cstdint>
#include <sstream>
#include <string>

using namespace std;

// Letter frequencies in English text in percent (A ... Z)
const double ENGLISH[26] = {
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025, 2.406,
    6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074
};

string readFile(string filename) {
    ifstream in(filename, ios::binary);
    if (!in) {
        cout << "Cannot open " << filename << endl;
        return "";
    }
    stringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

// Count how often each letter A-Z appears (upper and lower case together), returns the number of letters
int letterCounts(string text, int count[26]) {
    int total = 0;
    for (int i = 0; i < 26; i++) count[i] = 0;
    for (char c : text) {
        if (c >= 'A' && c <= 'Z') { count[c - 'A']++; total++; }
        if (c >= 'a' && c <= 'z') { count[c - 'a']++; total++; }
    }
    return total;
}

// Same counting as letterCounts, but in percent
void letterFrequencies(string text, double freq[26]) {
    int count[26];
    int total = letterCounts(text, count);
    for (int i = 0; i < 26; i++) {
        freq[i] = (total > 0) ? 100.0 * count[i] / total : 0;
    }
}

// Same as in caesar.cpp: shift every letter back by k
string caesarDecrypt(string text, int k) {
    k = ((-k % 26) + 26) % 26;
    string result = text;
    for (size_t i = 0; i < text.size(); i++) {
        char c = text[i];
        if (c >= 'A' && c <= 'Z') result[i] = (c - 'A' + k) % 26 + 'A';
        if (c >= 'a' && c <= 'z') result[i] = (c - 'a' + k) % 26 + 'a';
    }
    return result;
}

// Chi-squared: how far are the frequencies from English? Small = looks like English.
// If the real key is k, then cipher letter (i + k) is plain letter i.
double chiSquared(double cipherFreq[26], int k) {
    double chi = 0;
    for (int i = 0; i < 26; i++) {
        double observed = cipherFreq[(i + k) % 26];
        double expected = ENGLISH[i];
        chi += (observed - expected) * (observed - expected) / expected;
    }
    return chi;
}

// Count how often each of the 256 byte values appears (not only letters)
int byteCounts(string data, int count[256]) {
    for (int i = 0; i < 256; i++) count[i] = 0;
    for (char c : data) {
        count[(unsigned char)c]++;
    }
    return data.size();
}

// Chi-squared against a uniform distribution, on counts:
// sum of (count - expected)^2 / expected, with expected = total / size
double chiSquaredUniform(int count[], int size, int total) {
    double expected = (double)total / size;
    double chi = 0;
    for (int i = 0; i < size; i++) {
        chi += (count[i] - expected) * (count[i] - expected) / expected;
    }
    return chi;
}

// Shannon entropy in bits per symbol: -sum p * log2(p) over the values with p > 0
double entropy(int count[], int size, int total) {
    double h = 0;
    for (int i = 0; i < size; i++) {
        if (count[i] > 0) {
            double p = (double)count[i] / total;
            h -= p * log2(p);
        }
    }
    return h;
}

// Position of the most / least frequent value
int mostFrequent(int count[], int size) {
    int best = 0;
    for (int i = 1; i < size; i++)
        if (count[i] > count[best]) best = i;
    return best;
}

int leastFrequent(int count[], int size) {
    int best = 0;
    for (int i = 1; i < size; i++)
        if (count[i] < count[best]) best = i;
    return best;
}

int main()
{
    // ---------- 1) Caesar ----------
    string cipher = readFile("des/data/caesar_cipher.txt");
    if (cipher == "") return 1;

    double caesarFreq[26];
    letterFrequencies(cipher, caesarFreq);

    // try all 26 keys, keep the one with the smallest chi-squared
    double caesarChi[26];
    int bestK = 0;
    for (int k = 0; k < 26; k++) {
        caesarChi[k] = chiSquared(caesarFreq, k);
        if (caesarChi[k] < caesarChi[bestK]) bestK = k;
    }

    string plain = caesarDecrypt(cipher, bestK);
    cout << "=== Caesar ===" << endl;
    cout << "Found key k = " << bestK << endl;
    cout << "Decrypted text: " << plain.substr(0, 200) << endl;

    // ---------- 2) des: the same attack ----------
    string des = readFile("des/data/des_cipher.bin");
    if (des == "") return 1;

    double desFreq[26];
    letterFrequencies(des, desFreq);

    double desChi[26];
    int desK = 0;
    for (int k = 0; k < 26; k++) {
        desChi[k] = chiSquared(desFreq, k);
        if (desChi[k] < desChi[desK]) desK = k;
    }

    // ---------- 3) des: all 256 byte values ----------
    int byteCount[256];
    int nBytes = byteCounts(des, byteCount);
    int topByte = mostFrequent(byteCount, 256);
    int minByte = leastFrequent(byteCount, 256);
    double desChiUniform = chiSquaredUniform(byteCount, 256, nBytes);
    double desEntropy = entropy(byteCount, 256, nBytes);
    int usedValues = 0;
    for (int i = 0; i < 256; i++)
        if (byteCount[i] > 0) usedValues++;

    cout << endl << "=== DES: byte values of des_cipher.bin (" << nBytes << " bytes) ===" << endl;
    cout << fixed << setprecision(3);
    cout << "Most frequent byte:  0x" << hex << uppercase << setw(2) << setfill('0') << topByte
         << dec << setfill(' ') << "  " << 100.0 * byteCount[topByte] / nBytes << " %" << endl;
    cout << "Least frequent byte: 0x" << hex << uppercase << setw(2) << setfill('0') << minByte
         << dec << setfill(' ') << "  " << 100.0 * byteCount[minByte] / nBytes << " %" << endl;
    cout << "Expected if uniform: 1/256 = " << 100.0 / 256 << " %" << endl;
    cout << setprecision(1) << "Chi-squared vs. uniform: " << desChiUniform << endl;
    cout << setprecision(4) << "Entropy: " << desEntropy << " bits per byte (max 8)" << endl;
    cout << "Values that appear: " << usedValues << " of 256" << endl;

    // ---------- 4) Caesar: the same numbers over the 26 letters ----------
    int letterCount[26];
    int nLetters = letterCounts(cipher, letterCount);
    int topLetter = mostFrequent(letterCount, 26);
    double caesarChiUniform = chiSquaredUniform(letterCount, 26, nLetters);
    double caesarEntropy = entropy(letterCount, 26, nLetters);
    int usedLetters = 0;
    for (int i = 0; i < 26; i++)
        if (letterCount[i] > 0) usedLetters++;

    cout << endl << "=== Caesar: letters of caesar_cipher.txt (" << nLetters << " letters) ===" << endl;
    cout << setprecision(2) << "Most frequent letter: " << (char)('A' + topLetter) << "  "
         << 100.0 * letterCount[topLetter] / nLetters << " %" << endl;
    cout << setprecision(1) << "Chi-squared vs. uniform: " << caesarChiUniform << endl;
    cout << setprecision(4) << "Entropy: " << caesarEntropy << " bits per letter (max log2(26) = "
         << log2(26.0) << ")" << endl;

    // ---------- 5) des: 8-byte blocks (ECB: equal plaintext blocks give equal cipher blocks) ----------
    map<uint64_t, int> blockCount;
    int nBlocks = des.size() / 8;
    for (int i = 0; i < nBlocks; i++) {
        // 8 bytes -> one 64-bit number, first byte = highest byte (like in des_file.cpp)
        uint64_t block = 0;
        for (int j = 0; j < 8; j++) {
            block = (block << 8) | (unsigned char)des[8 * i + j];
        }
        blockCount[block]++;
    }

    int differentBlocks = blockCount.size();
    uint64_t topBlock = 0;
    int topBlockCount = 0;
    for (auto entry : blockCount) {
        if (entry.second > topBlockCount) {
            topBlock = entry.first;
            topBlockCount = entry.second;
        }
    }

    cout << endl << "=== DES: 8-byte blocks of des_cipher.bin ===" << endl;
    cout << "Total blocks:     " << nBlocks << endl;
    cout << "Different blocks: " << differentBlocks << endl;
    cout << "Repeated blocks:  " << nBlocks - differentBlocks << endl;
    cout << "Most common block: " << hex << uppercase << setw(16) << setfill('0') << topBlock
         << dec << setfill(' ') << " (" << topBlockCount << " times)" << endl;

    // ---------- results for the plots (frequency_plot.py) ----------
    ofstream freqFile("des/data/frequencies.csv");
    freqFile << "letter,english,caesar,des" << endl;
    for (int i = 0; i < 26; i++) {
        freqFile << (char)('A' + i) << "," << ENGLISH[i] << ","
                 << caesarFreq[i] << "," << desFreq[i] << endl;
    }

    ofstream chiFile("des/data/chi_squared.csv");
    chiFile << "k,caesar,des" << endl;
    for (int k = 0; k < 26; k++) {
        chiFile << k << "," << caesarChi[k] << "," << desChi[k] << endl;
    }

    ofstream byteFile("des/data/byte_frequencies.csv");
    byteFile << "byte,des" << endl;
    for (int i = 0; i < 256; i++) {
        byteFile << i << "," << 100.0 * byteCount[i] / nBytes << endl;
    }

    // ---------- summary table ----------
    cout.precision(2);
    cout << fixed << endl;
    cout << "|                        | Caesar            | des                  |" << endl;
    cout << "|------------------------|-------------------|----------------------|" << endl;
    cout << "| Best key k             | " << setw(2) << bestK << " (correct)      | "
         << setw(2) << desK << " (meaningless)     |" << endl;
    cout << "| Chi-squared at best k  | " << setw(17) << left << caesarChi[bestK] << " | "
         << setw(20) << desChi[desK] << " |" << right << endl;
    cout << "| Text after the attack  | readable          | unreadable           |" << endl;

    // new rows: the Caesar column is over the 26 letters, the DES column over the 256 byte values
    stringstream caesarTop, desTop;
    caesarTop << fixed << setprecision(2) << (char)('A' + topLetter) << " " << 100.0 * letterCount[topLetter] / nLetters << " %";
    desTop << fixed << setprecision(3) << "0x" << hex << uppercase << topByte << dec << " "
           << 100.0 * byteCount[topByte] / nBytes << " %";
    cout << "| Most frequent symbol   | " << setw(17) << left << caesarTop.str() << " | "
         << setw(20) << desTop.str() << " |" << right << endl;
    cout << setprecision(1);
    cout << "| Chi-squared vs uniform | " << setw(17) << left << caesarChiUniform << " | "
         << setw(20) << desChiUniform << " |" << right << endl;
    cout << setprecision(4);
    cout << "| Entropy (bits/symbol)  | " << setw(17) << left << caesarEntropy << " | "
         << setw(20) << desEntropy << " |" << right << endl;
    cout << "| Values that appear     | " << setw(17) << left << (to_string(usedLetters) + " of 26") << " | "
         << setw(20) << (to_string(usedValues) + " of 256") << " |" << right << endl;
    cout << "| Blocks total/different | " << setw(17) << left << "-" << " | "
         << setw(20) << (to_string(nBlocks) + " / " + to_string(differentBlocks)) << " |" << right << endl;
    cout << endl << "Saved frequencies.csv, chi_squared.csv and byte_frequencies.csv in des/data" << endl;

    return 0;
}
