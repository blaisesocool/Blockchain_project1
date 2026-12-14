#include "files.h"

#include <fstream>


namespace files
{
    using namespace std;

    void saveKeys(PublicKey pub, PrivateKey priv) {
        ofstream pubFile(PUBLIC_KEY_FILE);
        pubFile << pub.e << endl << pub.n << endl;

        ofstream privFile(PRIVATE_KEY_FILE);
        privFile << priv.d << endl << priv.n << endl;
    }

    bool loadPublicKey(string filename, PublicKey& pub) {
        ifstream file(filename);
        if (!file) return false;
        file >> pub.e >> pub.n;
        return true;
    }

    bool loadPrivateKey(string filename, PrivateKey& priv) {
        ifstream file(filename);
        if (!file) return false;
        file >> priv.d >> priv.n;
        return true;
    }

    void saveCipher(string filename, vector<mpz_class> blocks) {
        ofstream file(filename);
        for (mpz_class C : blocks) {
            file << C << endl;
        }
    }

    vector<mpz_class> loadCipher(string filename) {
        vector<mpz_class> blocks;
        ifstream file(filename);
        mpz_class C;
        while (file >> C) {
            blocks.push_back(C);
        }
        return blocks;
    }
}
