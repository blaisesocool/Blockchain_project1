"""Decrypt a received message and verify its signature (assignment points 3 and 4).

The other student encrypted with textbook RSA (UTF-8 text -> big-endian integer m,
c = m^e mod n with OUR public key) and signed the plaintext with
RSASSA-PKCS1-v1_5 / SHA-256 using THEIR private key. That is a different signature
scheme than our own signature.cpp (which signs the raw block), so it is checked here.

Verification (RFC 8017, section 8.2.2):
    v  = S^e mod n_sender, written as k bytes (k = byte length of n_sender)
    EM = 00 01 FF ... FF 00 || DigestInfo(SHA-256) || SHA-256(message)
    the signature is valid if v == EM

Files of one sender (same format as RSA/files.cpp, decimal numbers, one per line):
    RSA/keys/received/<name>/cipher.txt       ciphertext block(s)
    RSA/keys/received/<name>/signature.txt    signature S
    RSA/keys/received/<name>/public_key.txt   e, n of the sender

Usage (from the project root):
    python3 RSA/verify_received.py [folder]          default folder: RSA/keys/received/xingran
The decrypted text is also written to <folder>/message.txt.
"""

import hashlib
import os
import sys

PRIVATE_KEY_FILE = "RSA/keys/private_key.txt"

# DER encoding of the DigestInfo header for SHA-256 (RFC 8017, section 9.2, note 1)
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def read_numbers(filename):
    with open(filename) as f:
        return [int(x) for x in f.read().split()]


def decrypt(blocks, d, n):
    """Textbook RSA, like rsa::decryptText: every block m = c^d mod n -> big-endian bytes."""
    data = b""
    for c in blocks:
        m = pow(c, d, n)
        data += m.to_bytes((m.bit_length() + 7) // 8, "big")
    return data


def verify_pkcs1_v15_sha256(message, signature, e, n):
    k = (n.bit_length() + 7) // 8
    if signature >= n:
        return False
    v = pow(signature, e, n).to_bytes(k, "big")
    t = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return v == expected


def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else "RSA/keys/received/xingran"

    d, n_mine = read_numbers(PRIVATE_KEY_FILE)
    blocks = read_numbers(os.path.join(folder, "cipher.txt"))
    (signature,) = read_numbers(os.path.join(folder, "signature.txt"))
    e_sender, n_sender = read_numbers(os.path.join(folder, "public_key.txt"))

    message = decrypt(blocks, d, n_mine)
    print("Decrypted message:")
    print(message.decode("utf-8", errors="replace"))

    with open(os.path.join(folder, "message.txt"), "wb") as f:
        f.write(message + b"\n")

    ok = verify_pkcs1_v15_sha256(message, signature, e_sender, n_sender)
    print()
    print("SHA-256 of the message:", hashlib.sha256(message).hexdigest())
    print("Signature:", "VALID (PKCS#1 v1.5 / SHA-256, made with the sender's private key)"
          if ok else "INVALID")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
