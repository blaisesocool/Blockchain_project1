#include "signature.h"


namespace signature
{
    using namespace std;

    // Signing is the same math as decrypting, just with the private key: S = M^d mod n.
    //
    // Problem: S can be as big as n_A, and n_A may be bigger than n_B. Then S is too
    // big to be encrypted with B's key. So every S is cut into two halves of 512 bits.
    // Each half is < 2^512, which is always smaller than a 1024-bit n_B.

    mpz_class HALF = mpz_class(1) << 512;       // 2^512

    // S = M^d mod n  (with my private key)
    mpz_class sign(mpz_class M, PrivateKey priv) {
        mpz_class S;
        mpz_powm(S.get_mpz_t(), M.get_mpz_t(), priv.d.get_mpz_t(), priv.n.get_mpz_t());
        return S;
    }

    // M = S^e mod n  (with the sender's public key)
    mpz_class unsign(mpz_class S, PublicKey pub) {
        mpz_class M;
        mpz_powm(M.get_mpz_t(), S.get_mpz_t(), pub.e.get_mpz_t(), pub.n.get_mpz_t());
        return M;
    }

    vector<mpz_class> signAndEncrypt(string text, PrivateKey myPriv, PublicKey receiverPub) {
        vector<mpz_class> blocks;
        for (mpz_class M : rsa::textToNumbers(text)) {
            mpz_class S = sign(M, myPriv);
            mpz_class high = S / HALF;               // S = high * 2^512 + low
            mpz_class low  = S % HALF;
            blocks.push_back(rsa::encrypt(high, receiverPub));
            blocks.push_back(rsa::encrypt(low, receiverPub));
        }
        return blocks;
    }

    // Check: a real block has at most 100 bytes, so M < 256^100. With a wrong key
    // or a changed message, M is a random big number and almost surely too large.
    bool decryptAndVerify(vector<mpz_class> blocks, PrivateKey myPriv, PublicKey senderPub, string& text) {
        mpz_class maxBlock;
        mpz_ui_pow_ui(maxBlock.get_mpz_t(), 256, rsa::BLOCK_SIZE);   // 256^100

        if (blocks.size() % 2 != 0) return false;                    // always pairs (high, low)

        text = "";
        for (size_t i = 0; i < blocks.size(); i += 2) {
            mpz_class high = rsa::decrypt(blocks[i], myPriv);
            mpz_class low  = rsa::decrypt(blocks[i + 1], myPriv);
            mpz_class S = high * HALF + low;
            mpz_class M = unsign(S, senderPub);
            if (M >= maxBlock) return false;
            text += rsa::numberToText(M);
        }
        return true;
    }
}
