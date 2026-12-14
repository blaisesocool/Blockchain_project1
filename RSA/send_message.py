"""Encrypt and sign a message for another student (assignment point 4).

Same format as the message we received (see verify_received.py), so the receiver
can check it the same way:
    encryption : textbook RSA with THEIR public key, UTF-8 text -> big-endian integer m,
                 c = m^e mod n  (the same math as rsa::encrypt in rsa.cpp)
    signature  : RSASSA-PKCS1-v1_5 / SHA-256 with OUR private key,
                 S = EM^d mod n with EM = 00 01 FF ... FF 00 || DigestInfo || SHA-256(m)

The message must fit into one block (less than 128 bytes for a 1024-bit key).

Usage (from the project root):
    python3 RSA/send_message.py <name> "text"
Reads  RSA/keys/received/<name>/public_key.txt   (the receiver's key)
Writes RSA/keys/sent/<name>/message.txt, cipher.txt, signature.txt
and prints a text that can be sent to the receiver.
"""

import hashlib
import os
import sys

PRIVATE_KEY_FILE = "RSA/keys/private_key.txt"
PUBLIC_KEY_FILE = "RSA/keys/public_key.txt"
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def read_numbers(filename):
    with open(filename) as f:
        return [int(x) for x in f.read().split()]


def sign_pkcs1_v15_sha256(message, d, n):
    k = (n.bit_length() + 7) // 8
    t = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), d, n)


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 1
    name, text = sys.argv[1], sys.argv[2]

    d, n_mine = read_numbers(PRIVATE_KEY_FILE)
    e_mine, _ = read_numbers(PUBLIC_KEY_FILE)
    e_recv, n_recv = read_numbers(os.path.join("RSA/keys/received", name, "public_key.txt"))

    message = text.encode("utf-8")
    m = int.from_bytes(message, "big")
    if m >= n_recv:
        print("Message too long for one block (%d bytes)" % len(message))
        return 1

    c = pow(m, e_recv, n_recv)
    s = sign_pkcs1_v15_sha256(message, d, n_mine)

    # self-check: our own public key must verify the signature
    assert pow(s, e_mine, n_mine) % (1 << 256) == int.from_bytes(hashlib.sha256(message).digest(), "big")

    folder = os.path.join("RSA/keys/sent", name)
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "message.txt"), "wb") as f:
        f.write(message + b"\n")
    with open(os.path.join(folder, "cipher.txt"), "w") as f:
        f.write("%d\n" % c)
    with open(os.path.join(folder, "signature.txt"), "w") as f:
        f.write("%d\n" % s)

    print("Encrypted message (textbook RSA with your public key: UTF-8 text -> big-endian integer m, c = m^e mod n):")
    print(c)
    print()
    print("Signature (RSASSA-PKCS1-v1_5 / SHA-256, made with my private key):")
    print(s)
    print()
    print("My public key (e, n) = (%d, %d)" % (e_mine, n_mine))
    print()
    print("Please decrypt the message with your private key, then verify the signature with my public key: "
          "compute v = S^e mod n (my n); hex(v) must end with the SHA-256 of the plaintext. Thanks!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
