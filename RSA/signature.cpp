#include "signature.h"


namespace signature
{
    using namespace std;
    mpz_class HALF = mpz_class(1) << 512;


    mpz_class sign(mpz_class M, PrivateKey priv) {
        return rsa::modPow(M, priv.d, priv.n);
    }


    mpz_class unsign(mpz_class S, PublicKey pub) {
        return rsa::modPow(S, pub.e, pub.n);
    }

    vector<mpz_class> signAndEncrypt(string text, PrivateKey myPriv, PublicKey receiverPub) {
        vector<mpz_class> blocks;
        for (mpz_class M : rsa::textToNumbers(text)) {
            mpz_class S = sign(M, myPriv);
            mpz_class high = S / HALF;
            mpz_class low  = S % HALF;
            blocks.push_back(rsa::encrypt(high, receiverPub));
            blocks.push_back(rsa::encrypt(low, receiverPub));
        }
        return blocks;
    }



    bool decryptAndVerify(vector<mpz_class> blocks, PrivateKey myPriv, PublicKey senderPub, string& text) {
        mpz_class maxBlock = mpz_class(1) << (8 * rsa::BLOCK_SIZE);

        if (blocks.size() % 2 != 0) return false;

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
