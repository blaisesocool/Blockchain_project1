// Letter frequency attack (task 6).
//  1) Caesar: count the letters in caesar_cipher.txt, try all 26 keys and take the one
//     whose letter frequencies look most like English -> finds k and the plaintext.
//  2) DES: the same attack on des_cipher.bin -> no key gives English-like
//     frequencies, so the attack does not work.
// Writes frequencies.csv and chi_squared.csv for the plots (DES/frequency_plot.py).
// Usage: ./frequency_attack   (run from the project folder, after ./caesar and ./des_file)

#include <fstream>
#include <iomanip>
#include <iostream>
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

// Count how often each letter A-Z appears (upper and lower case together), in percent
void letterFrequencies(string text, double freq[26]) {
    int count[26] = {0};
    int total = 0;
    for (char c : text) {
        if (c >= 'A' && c <= 'Z') { count[c - 'A']++; total++; }
        if (c >= 'a' && c <= 'z') { count[c - 'a']++; total++; }
    }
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

int main()
{
    // ---------- 1) Caesar ----------
    string cipher = readFile("caesar_cipher.txt");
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

    // ---------- 2) DES: the same attack ----------
    string des = readFile("des_cipher.bin");
    if (des == "") return 1;

    double desFreq[26];
    letterFrequencies(des, desFreq);

    double desChi[26];
    int desK = 0;
    for (int k = 0; k < 26; k++) {
        desChi[k] = chiSquared(desFreq, k);
        if (desChi[k] < desChi[desK]) desK = k;
    }

    // ---------- results for the plots (frequency_plot.py) ----------
    ofstream freqFile("frequencies.csv");
    freqFile << "letter,english,caesar,des" << endl;
    for (int i = 0; i < 26; i++) {
        freqFile << (char)('A' + i) << "," << ENGLISH[i] << ","
                 << caesarFreq[i] << "," << desFreq[i] << endl;
    }

    ofstream chiFile("chi_squared.csv");
    chiFile << "k,caesar,des" << endl;
    for (int k = 0; k < 26; k++) {
        chiFile << k << "," << caesarChi[k] << "," << desChi[k] << endl;
    }

    // ---------- summary table ----------
    cout.precision(2);
    cout << fixed << endl;
    cout << "|                        | Caesar            | DES                  |" << endl;
    cout << "|------------------------|-------------------|----------------------|" << endl;
    cout << "| Best key k             | " << setw(2) << bestK << " (correct)      | "
         << setw(2) << desK << " (meaningless)     |" << endl;
    cout << "| Chi-squared at best k  | " << setw(17) << left << caesarChi[bestK] << " | "
         << setw(20) << desChi[desK] << " |" << right << endl;
    cout << "| Text after the attack  | readable          | unreadable           |" << endl;
    cout << endl << "Saved frequencies.csv and chi_squared.csv" << endl;

    return 0;
}
