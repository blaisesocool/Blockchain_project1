import hashlib
import os
import sys

PRIVATE_KEY_FILE = "RSA/keys/private_key.txt"


SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def read_numbers(filename):
    with open(filename) as f:
        return [int(x) for x in f.read().split()]


def decrypt(blocks, d, n):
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
