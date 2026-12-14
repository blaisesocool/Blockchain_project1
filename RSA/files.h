#pragma once
#include <string>
#include <vector>
#include "rsa.h"

// Saving and loading keys and ciphertexts (assignment point 3).
// All numbers are written in decimal, one number per line.
//   RSA/keys/public_key.txt  : e, n   (this one goes on Moodle)
//   RSA/keys/private_key.txt : d, n   (keep this secret!)
//   cipher file     : one encrypted block per line

namespace files
{
    using namespace std;
    using rsa::PublicKey;
    using rsa::PrivateKey;

    const string PUBLIC_KEY_FILE  = "RSA/keys/public_key.txt";
    const string PRIVATE_KEY_FILE = "RSA/keys/private_key.txt";

    void saveKeys(PublicKey pub, PrivateKey priv);

    // Return false if the file cannot be opened
    bool loadPublicKey(string filename, PublicKey& pub);
    bool loadPrivateKey(string filename, PrivateKey& priv);

    void saveCipher(string filename, vector<mpz_class> blocks);
    vector<mpz_class> loadCipher(string filename);
}
