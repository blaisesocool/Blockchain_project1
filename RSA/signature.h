#pragma once
#include <string>
#include <vector>
#include "rsa.h"

// Sign + encrypt (assignment point 4, lecture slide 10).
// A sends to B (confidentiality and authentication):
//   A:  Z = E(PUb, E(PRa, M))     first sign with A's private key, then encrypt for B
//   B:  M = D(PUa, D(PRb, Z))     first decrypt with B's private key, then check with A's public key

namespace signature
{
    using namespace std;
    using rsa::PublicKey;
    using rsa::PrivateKey;

    mpz_class sign(mpz_class M, PrivateKey priv);     // S = M^d mod n
    mpz_class unsign(mpz_class S, PublicKey pub);     // M = S^e mod n

    vector<mpz_class> signAndEncrypt(string text, PrivateKey myPriv, PublicKey receiverPub);

    // Returns false if the signature is wrong (not from that sender, or changed)
    bool decryptAndVerify(vector<mpz_class> blocks, PrivateKey myPriv, PublicKey senderPub, string& text);
}
