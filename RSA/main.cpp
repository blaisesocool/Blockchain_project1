// Usage:
//   ./rsa_program                          run the tests (lecture example + 1024-bit key)
//   ./rsa_program genkeys                  make a new 1024-bit key pair and save it
//   ./rsa_program encrypt <pubkey> "text"  encrypt text with someone's public key -> cipher.txt
//   ./rsa_program decrypt <cipherfile>     decrypt a received file with my private key
//   ./rsa_program sign <pubkey> "text"     sign with my key + encrypt for the owner of pubkey -> signed.txt
//   ./rsa_program verify <pubkey> <file>   decrypt + check the signature of the owner of pubkey

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <ctime>

#include "rsa.h"
#include "signature.h"
#include "files.h"

using namespace std;
using rsa::PublicKey;
using rsa::PrivateKey;


// ---------- tests (assignment points 1, 2, 4, 5) ----------

void runTests() {
    // 1) Example from the lecture: p = 17, q = 11, e = 7  ->  n = 187, d = 23
    PublicKey pub;
    PrivateKey priv;
    rsa::makeKeys(17, 11, 7, pub, priv);
    cout << "Lecture example: n = " << pub.n << ", e = " << pub.e << ", d = " << priv.d << endl;

    mpz_class M = 88;
    mpz_class C = rsa::encrypt(M, pub);
    cout << "M = " << M << " -> C = " << C << " -> M = " << rsa::decrypt(C, priv) << endl << endl;

    // 2) 1024-bit keys with text messages (a new random key, not the saved one)
    rsa::generateKeys(1024, pub, priv);
    cout << "1024-bit key:" << endl;
    cout << "n = " << pub.n << endl;
    cout << "e = " << pub.e << endl;
    cout << "d = " << priv.d << endl << endl;

    vector<string> messages = {
        "Hello RSA!",
        "Cryptography & Blockchain - INSA Lyon",
        string(250, 'x') + " (a message longer than one block)",
    };

    for (string msg : messages) {
        vector<mpz_class> cipher = rsa::encryptText(msg, pub);
        string decrypted = rsa::decryptText(cipher, priv);
        cout << "\"" << msg.substr(0, 40) << (msg.size() > 40 ? "..." : "") << "\""
             << " -> " << cipher.size() << " block(s) -> "
             << (decrypted == msg ? "decrypted correctly" : "ERROR") << endl;
    }

    // 4) Sign + encrypt: Alice sends a message to Bob
    PublicKey alicePub, bobPub, evePub;
    PrivateKey alicePriv, bobPriv, evePriv;
    rsa::generateKeys(1024, alicePub, alicePriv);
    rsa::generateKeys(1024, bobPub, bobPriv);
    rsa::generateKeys(1024, evePub, evePriv);

    string msg = string(150, 'y') + " signed by Alice";
    vector<mpz_class> signedCipher = signature::signAndEncrypt(msg, alicePriv, bobPub);
    string received;

    bool ok = signature::decryptAndVerify(signedCipher, bobPriv, alicePub, received);
    cout << endl << "Alice -> Bob, check with Alice's key: "
         << (ok && received == msg ? "signature OK, text correct" : "ERROR") << endl;

    ok = signature::decryptAndVerify(signedCipher, bobPriv, evePub, received);
    cout << "Alice -> Bob, check with Eve's key:   "
         << (ok ? "ERROR (should fail)" : "signature INVALID (correct)") << endl;

    signedCipher[1] = signedCipher[1] + 1;              // attacker changes the ciphertext
    ok = signature::decryptAndVerify(signedCipher, bobPriv, alicePub, received);
    cout << "Changed ciphertext:                  "
         << (ok ? "ERROR (should fail)" : "signature INVALID (correct)") << endl;
}

int main(int argc, char* argv[]) {
    rsa::seedRandom(time(NULL));

    string mode = "test";
    if (argc > 1) mode = argv[1];

    if (mode == "test") {
        runTests();
    }
    else if (mode == "genkeys") {
        // don't lose a key that is already published by accident
        ifstream existing(files::PRIVATE_KEY_FILE);
        if (existing) {
            cout << files::PRIVATE_KEY_FILE << " already exists. Overwrite it? (y/n) ";
            char answer;
            cin >> answer;
            if (answer != 'y') return 0;
        }

        PublicKey pub;
        PrivateKey priv;
        rsa::generateKeys(1024, pub, priv);
        files::saveKeys(pub, priv);
        cout << "Saved " << files::PUBLIC_KEY_FILE << " and " << files::PRIVATE_KEY_FILE << endl;
    }
    else if (mode == "encrypt" && argc == 4) {
        PublicKey pub;
        if (!files::loadPublicKey(argv[2], pub)) {
            cout << "Cannot read public key " << argv[2] << endl;
            return 1;
        }
        vector<mpz_class> cipher = rsa::encryptText(argv[3], pub);
        files::saveCipher("RSA/keys/cipher.txt", cipher);
        cout << "Encrypted " << cipher.size() << " block(s) -> RSA/keys/cipher.txt" << endl;
    }
    else if (mode == "decrypt" && argc == 3) {
        PrivateKey priv;
        if (!files::loadPrivateKey(files::PRIVATE_KEY_FILE, priv)) {
            cout << "Cannot read " << files::PRIVATE_KEY_FILE << " (run 'genkeys' first)" << endl;
            return 1;
        }
        vector<mpz_class> cipher = files::loadCipher(argv[2]);
        cout << rsa::decryptText(cipher, priv) << endl;
    }
    else if (mode == "sign" && argc == 4) {
        PrivateKey myPriv;
        PublicKey receiverPub;
        if (!files::loadPrivateKey(files::PRIVATE_KEY_FILE, myPriv)) {
            cout << "Cannot read " << files::PRIVATE_KEY_FILE << " (run 'genkeys' first)" << endl;
            return 1;
        }
        if (!files::loadPublicKey(argv[2], receiverPub)) {
            cout << "Cannot read public key " << argv[2] << endl;
            return 1;
        }
        vector<mpz_class> cipher = signature::signAndEncrypt(argv[3], myPriv, receiverPub);
        files::saveCipher("RSA/keys/signed.txt", cipher);
        cout << "Signed and encrypted " << cipher.size() / 2 << " block(s) -> RSA/keys/signed.txt" << endl;
    }
    else if (mode == "verify" && argc == 4) {
        PrivateKey myPriv;
        PublicKey senderPub;
        if (!files::loadPrivateKey(files::PRIVATE_KEY_FILE, myPriv)) {
            cout << "Cannot read " << files::PRIVATE_KEY_FILE << " (run 'genkeys' first)" << endl;
            return 1;
        }
        if (!files::loadPublicKey(argv[2], senderPub)) {
            cout << "Cannot read public key " << argv[2] << endl;
            return 1;
        }
        string text;
        if (signature::decryptAndVerify(files::loadCipher(argv[3]), myPriv, senderPub, text)) {
            cout << "Signature OK, message is from the owner of " << argv[2] << ":" << endl;
            cout << text << endl;
        } else {
            cout << "Signature INVALID: not from the owner of " << argv[2] << ", or changed" << endl;
        }
    }
    else {
        cout << "Usage:" << endl;
        cout << "  " << argv[0] << "                          run tests" << endl;
        cout << "  " << argv[0] << " genkeys                  make and save a new key pair" << endl;
        cout << "  " << argv[0] << " encrypt <pubkey> \"text\"  encrypt -> cipher.txt" << endl;
        cout << "  " << argv[0] << " decrypt <cipherfile>     decrypt with my private key" << endl;
        cout << "  " << argv[0] << " sign <pubkey> \"text\"     sign + encrypt for the owner of pubkey -> signed.txt" << endl;
        cout << "  " << argv[0] << " verify <pubkey> <file>   decrypt + check it was signed by the owner of pubkey" << endl;
    }
    return 0;
}
