// Encrypts a text file with the Caesar cipher (k = 4) for the frequency analysis (task 6).
// Usage: des/bin/caesar                              (uses the files below)
//        des/bin/caesar <input.txt> <output.txt>     (other files)

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

using namespace std;

const int K = 4;

// Shift every letter k places forward in the alphabet (Z wraps around to A).
// Everything that is not a letter (spaces, dots, numbers, ...) stays the same.
string caesarEncrypt(string text, int k) {
    k = ((k % 26) + 26) % 26;           // so that negative k (for decrypting) also works
    string result = text;
    for (size_t i = 0; i < text.size(); i++) {
        char c = text[i];
        if (c >= 'A' && c <= 'Z') {
            result[i] = (c - 'A' + k) % 26 + 'A';
        } else if (c >= 'a' && c <= 'z') {
            result[i] = (c - 'a' + k) % 26 + 'a';
        }
    }
    return result;
}

// Decrypting is the same as shifting back by k
string caesarDecrypt(string text, int k) {
    return caesarEncrypt(text, -k);
}

int main(int argc, char** argv)
{
    // default: the English text in des/data (run from the project folder)
    string inputFile  = "des/data/The Free Rangers - Altsheler (bereinigt).txt";
    string outputFile = "des/data/caesar_cipher.txt";

    if (argc == 3) {
        inputFile  = argv[1];
        outputFile = argv[2];
    }

    // read the whole text file into a string
    ifstream in(inputFile, ios::binary);
    if (!in) {
        cout << "Cannot open " << inputFile << endl;
        return 1;
    }
    stringstream buffer;
    buffer << in.rdbuf();
    string text = buffer.str();

    string cipher = caesarEncrypt(text, K);

    ofstream out(outputFile, ios::binary);
    if (!out) {
        cout << "Cannot open " << outputFile << endl;
        return 1;
    }
    out << cipher;

    cout << "Encrypted " << text.size() << " bytes with k = " << K << " -> " << outputFile << endl;
    cout << "Plain:  " << text.substr(0, 60) << endl;
    cout << "Cipher: " << cipher.substr(0, 60) << endl;
    cout << "Decrypt check: " << (caesarDecrypt(cipher, K) == text ? "OK" : "ERROR") << endl;
    return 0;
}
