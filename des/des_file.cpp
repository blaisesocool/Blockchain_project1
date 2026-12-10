// Encrypts a text file with our des (ECB mode) for the frequency analysis (task 6).
// Usage: des/bin/des_file                           (uses the files below)
//        des/bin/des_file <input.txt> <output.bin>  (other files)

#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <sstream>

#include "des.h"
#include "keys.h"

using namespace std;

int main(int argc, char** argv)
{
    // default: the English text in des/data (run from the project folder)
    string inputFile  = "des/data/The Free Rangers - Altsheler (bereinigt).txt";
    string outputFile = "des/data/des_cipher.bin";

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

    // des works on 8-byte blocks, so pad with spaces until the length is a multiple of 8
    while (text.size() % 8 != 0) {
        text += ' ';
    }

    ofstream out(outputFile, ios::binary);
    if (!out) {
        cout << "Cannot open " << outputFile << endl;
        return 1;
    }

    const uint64_t key = 0x133457799BBCDFF1ULL;     // same key as in des_benchmark.cpp
    auto subkeys = keys::generate_all_subkeys(key);  // key schedule only once for the whole file

    for (size_t i = 0; i < text.size(); i += 8) {
        // put 8 characters into one 64-bit number (first character = highest byte)
        uint64_t block = 0;
        for (int j = 0; j < 8; j++) {
            block = (block << 8) | (unsigned char)text[i + j];
        }

        uint64_t cipher = des::encrypt_block(block, subkeys);

        // write the 8 cipher bytes, highest byte first
        for (int j = 7; j >= 0; j--) {
            out.put((char)((cipher >> (8 * j)) & 0xFF));
        }
    }

    cout << "Encrypted " << text.size() / 8 << " blocks (" << text.size()
         << " bytes) -> " << outputFile << endl;
    return 0;
}
