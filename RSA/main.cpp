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


// ---------- edge cases ----------

int passed = 0, failed = 0;

void check(string name, bool ok) {
    cout << (ok ? "  [PASS] " : "  [FAIL] ") << name << endl;
    if (ok) passed++; else failed++;
}

bool roundTrip(string msg, PublicKey pub, PrivateKey priv) {
    return rsa::decryptText(rsa::encryptText(msg, pub), priv) == msg;
}

void runEdgeCases() {
    cout << endl << "Edge cases:" << endl;

    // number theory helpers
    check("modPow: exponent 0 gives 1",          rsa::modPow(5, 0, 7) == 1);
    check("modPow: modulus 1 gives 0",           rsa::modPow(5, 3, 1) == 0);
    check("modPow: base 0 gives 0",              rsa::modPow(0, 5, 7) == 0);
    check("modPow: base bigger than modulus",    rsa::modPow(12, 2, 7) == 4);   // 12 = 5 mod 7, 25 mod 7 = 4
    check("gcd with 0",                          rsa::gcd(0, 5) == 5 && rsa::gcd(5, 0) == 5);
    check("gcd of coprime numbers is 1",         rsa::gcd(17, 160) == 1);
    check("modInverse: lecture 7^-1 mod 160 = 23", rsa::modInverse(7, 160) == 23);
    check("modInverse: no inverse gives 0",      rsa::modInverse(6, 9) == 0);
    check("modInverse of 1 is 1",                rsa::modInverse(1, 160) == 1);
    check("bitLength of 0, 1, 255, 256",
          rsa::bitLength(0) == 0 && rsa::bitLength(1) == 1 &&
          rsa::bitLength(255) == 8 && rsa::bitLength(256) == 9);

    // primality test
    check("0 and 1 are not prime",               !rsa::isProbablePrime(0, 20) && !rsa::isProbablePrime(1, 20));
    check("2 and 3 are prime",                   rsa::isProbablePrime(2, 20) && rsa::isProbablePrime(3, 20));
    check("4 and 1001 are not prime",            !rsa::isProbablePrime(4, 20) && !rsa::isProbablePrime(1001, 20));
    check("Carmichael number 561 is not prime",  !rsa::isProbablePrime(561, 20));
    check("1009 is prime (above the sieve limit, needs Miller-Rabin)", rsa::isProbablePrime(1009, 20));
    check("1009 * 1013 is not prime (no small factor)", !rsa::isProbablePrime(1009 * 1013, 20));
    check("1009^2 is not prime",                 !rsa::isProbablePrime(1009 * 1009, 20));
    mpz_class m127 = (mpz_class(1) << 127) - 1;
    check("Mersenne 2^127 - 1 is prime",         rsa::isProbablePrime(m127, 20));
    check("Fermat F7 = 2^128 + 1 is not prime",  !rsa::isProbablePrime((mpz_class(1) << 128) + 1, 20));
    check("nextPrime of 0, 2, 13, 1000",
          rsa::nextPrime(0) == 2 && rsa::nextPrime(2) == 3 &&
          rsa::nextPrime(13) == 17 && rsa::nextPrime(1000) == 1009);

    // lecture key: every possible message 0 .. n-1 must survive
    PublicKey pub;
    PrivateKey priv;
    rsa::makeKeys(17, 11, 7, pub, priv);
    bool all = true;
    for (int M = 0; M < 187; M++) {
        if (rsa::decrypt(rsa::encrypt(M, pub), priv) != M) all = false;
    }
    check("lecture key: all M = 0 .. 186 decrypt correctly", all);

    // 1024-bit key
    rsa::generateKeys(1024, pub, priv);
    check("n has exactly 1024 bits",             rsa::bitLength(pub.n) == 1024);
    check("M = 0 and M = 1 (fixed points of RSA)",
          rsa::encrypt(0, pub) == 0 && rsa::encrypt(1, pub) == 1);
    check("M = n - 1 (largest possible message)",
          rsa::decrypt(rsa::encrypt(pub.n - 1, pub), priv) == pub.n - 1);
    mpz_class maxBlock = (mpz_class(1) << (8 * rsa::BLOCK_SIZE)) - 1;    // 100 bytes 0xFF
    check("largest block value 256^100 - 1",
          rsa::decrypt(rsa::encrypt(maxBlock, pub), priv) == maxBlock);

    // text messages and block boundaries
    check("empty text gives 0 blocks",           rsa::encryptText("", pub).empty() && roundTrip("", pub, priv));
    check("1 character",                         roundTrip("a", pub, priv));
    check("99 characters (1 block)",             roundTrip(string(99, 'a'), pub, priv));
    check("100 characters (exactly 1 block)",
          rsa::encryptText(string(100, 'a'), pub).size() == 1 && roundTrip(string(100, 'a'), pub, priv));
    check("101 characters (2 blocks)",
          rsa::encryptText(string(101, 'a'), pub).size() == 2 && roundTrip(string(101, 'a'), pub, priv));
    check("200 characters (exactly 2 blocks)",   roundTrip(string(200, 'a'), pub, priv));
    check("block of 100 x 0xFF bytes",           roundTrip(string(100, '\xFF'), pub, priv));
    check("UTF-8 umlauts and euro sign",         roundTrip("Grüße aus Lyon: äöüß €", pub, priv));
    check("newlines and tabs",                   roundTrip("line 1\nline 2\ttab\r\n", pub, priv));
    string allBytes;
    for (int b = 1; b < 256; b++) allBytes += (char)b;
    check("all byte values 1 .. 255",            roundTrip(allBytes, pub, priv));
    check("zero byte inside a block",            roundTrip(string("a\0b", 3), pub, priv));
    check("same message gives same ciphertext (textbook RSA, no padding)",
          rsa::encryptText("abc", pub) == rsa::encryptText("abc", pub));
    check("decrypting with the wrong private key fails", [&] {
        PublicKey otherPub;
        PrivateKey otherPriv;
        rsa::generateKeys(1024, otherPub, otherPriv);
        return rsa::decryptText(rsa::encryptText("secret", pub), otherPriv) != "secret";
    }());

    // known limitation: numberToText drops zero bytes at the start of a block
    bool lead1 = roundTrip(string("\0abc", 4), pub, priv);
    bool lead2 = roundTrip(string(100, 'a') + string("\0b", 2), pub, priv);
    cout << "  [INFO] zero byte at the start of a block: "
         << (lead1 && lead2 ? "survives" : "is lost (known limitation of the base-256 encoding)") << endl;

    // signatures
    PublicKey alicePub, bobPub;
    PrivateKey alicePriv, bobPriv;
    rsa::generateKeys(1024, alicePub, alicePriv);
    rsa::generateKeys(1024, bobPub, bobPriv);
    string text;

    vector<mpz_class> s = signature::signAndEncrypt("", alicePriv, bobPub);
    check("sign empty message",
          s.empty() && signature::decryptAndVerify(s, bobPriv, alicePub, text) && text.empty());

    s = signature::signAndEncrypt(string(100, '\xFF'), alicePriv, bobPub);
    check("sign largest block (100 x 0xFF)",
          signature::decryptAndVerify(s, bobPriv, alicePub, text) && text == string(100, '\xFF'));

    s = signature::signAndEncrypt("hello", alicePriv, bobPub);
    check("both directions work (in one of them n_sender > n_receiver)", [&] {
        vector<mpz_class> back = signature::signAndEncrypt("hello", bobPriv, alicePub);
        string t1, t2;
        return signature::decryptAndVerify(s, bobPriv, alicePub, t1) && t1 == "hello" &&
               signature::decryptAndVerify(back, alicePriv, bobPub, t2) && t2 == "hello";
    }());

    vector<mpz_class> odd = s;
    odd.pop_back();
    check("odd number of blocks is rejected",    !signature::decryptAndVerify(odd, bobPriv, alicePub, text));

    vector<mpz_class> swapped = s;
    swap(swapped[0], swapped[1]);
    check("swapped high/low halves are rejected", !signature::decryptAndVerify(swapped, bobPriv, alicePub, text));

    vector<mpz_class> changed = s;
    changed[0] = changed[0] + 1;
    check("changed first block is rejected",     !signature::decryptAndVerify(changed, bobPriv, alicePub, text));

    check("wrong receiver (Alice decrypts what was meant for Bob) is rejected",
          !signature::decryptAndVerify(s, alicePriv, alicePub, text));

    cout << endl << "Edge cases: " << passed << " passed, " << failed << " failed" << endl;
}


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

    runEdgeCases();
}

int main(int argc, char* argv[]) {
    rsa::seedRandom(time(NULL));

    string mode = "test";
    if (argc > 1) mode = argv[1];

    if (mode == "test") {
        runTests();
        return failed > 0 ? 1 : 0;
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
