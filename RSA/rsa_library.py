"""RSA with an existing library (assignment point 8).

We use the 'cryptography' library (pip install cryptography) to
generate keys, encrypt, decrypt, sign and verify messages.

Usage: python3 RSA/rsa_library.py

Differences to our own implementation (RSA/rsa.cpp):
  - Encryption uses OAEP padding instead of "textbook" RSA (C = M^e mod n).
    OAEP adds random bytes, so the same message gives a different ciphertext
    every time. Our implementation always gives the same ciphertext.
  - Signing uses PSS padding and hashes the message with SHA-256 first,
    so we sign the hash and not the message itself.
  - Because of the padding, one 1024-bit block can only hold
    128 - 2*32 - 2 = 62 bytes (OAEP with SHA-256), not 128 bytes.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_BITS = 1024

# OAEP with SHA-256: 128 - 2*32 - 2 = 62 bytes of plaintext per block
BLOCK_SIZE = KEY_BITS // 8 - 2 * 32 - 2

oaep = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)

pss = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


# ---------- encryption / decryption ----------

def encrypt_text(text, public_key):
    """Cut the text into blocks and encrypt every block (like encryptText in rsa.cpp)."""
    data = text.encode("utf-8")
    blocks = []
    for i in range(0, len(data), BLOCK_SIZE):
        blocks.append(public_key.encrypt(data[i:i + BLOCK_SIZE], oaep))
    return blocks


def decrypt_text(blocks, private_key):
    data = b""
    for block in blocks:
        data += private_key.decrypt(block, oaep)
    return data.decode("utf-8")


# ---------- signature ----------

def sign(text, private_key):
    return private_key.sign(text.encode("utf-8"), pss, hashes.SHA256())


def verify(text, sig, public_key):
    """True if the signature belongs to the text and the owner of public_key."""
    try:
        public_key.verify(sig, text.encode("utf-8"), pss, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ---------- tests ----------

def main():
    # 1) Key generation
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    public_key = private_key.public_key()

    numbers = private_key.private_numbers()
    print(f"{KEY_BITS}-bit key:")
    print("n =", numbers.public_numbers.n)
    print("e =", numbers.public_numbers.e)
    print("d =", numbers.d)
    print()

    # 2) Encrypt + decrypt
    messages = [
        "Hello RSA!",
        "Cryptography & Blockchain - INSA Lyon",
        "x" * 250 + " (a message longer than one block)",
    ]
    for msg in messages:
        cipher = encrypt_text(msg, public_key)
        decrypted = decrypt_text(cipher, private_key)
        short = msg[:40] + ("..." if len(msg) > 40 else "")
        result = "decrypted correctly" if decrypted == msg else "ERROR"
        print(f'"{short}" -> {len(cipher)} block(s) -> {result}')

    # OAEP is randomized: same message, different ciphertext
    c1 = public_key.encrypt(b"same message", oaep)
    c2 = public_key.encrypt(b"same message", oaep)
    print()
    print("Same message encrypted twice gives different ciphertexts:", c1 != c2)

    # 3) Sign + verify
    eve_key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)

    msg = "This message is from Alice"
    sig = sign(msg, private_key)
    print()
    print("Signature length:", len(sig), "bytes")
    print("Check with the right key:  ",
          "signature OK" if verify(msg, sig, public_key) else "ERROR")
    print("Check with Eve's key:      ",
          "ERROR (should fail)" if verify(msg, sig, eve_key.public_key()) else "signature INVALID (correct)")
    print("Check with changed message:",
          "ERROR (should fail)" if verify(msg + "!", sig, public_key) else "signature INVALID (correct)")

    # 4) Sign + encrypt (like signature.cpp): Alice signs, then encrypts for Bob
    bob_key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    msg = "y" * 150 + " signed by Alice"
    sig = sign(msg, private_key)
    cipher = encrypt_text(msg, bob_key.public_key())

    # Bob decrypts with his private key and checks with Alice's public key
    received = decrypt_text(cipher, bob_key)
    ok = verify(received, sig, public_key)
    print()
    print("Alice -> Bob (sign + encrypt):",
          "signature OK, text correct" if ok and received == msg else "ERROR")


if __name__ == "__main__":
    main()
