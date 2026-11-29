# DES and AES assignment

C++17 implementation of Twofish for parts 1 and 2. The professor has approved
using Twofish for the Feistel cipher exercise.

## Part 1: the cipher

We use the full [Twofish design](https://www.schneier.com/wp-content/uploads/2016/02/paper-twofish-paper.pdf)
with these choices:

| Choice | Explanation |
| --- | --- |
| 128-bit blocks | Twofish's standard block size, split into four 32-bit words that form two 64-bit halves. |
| 16 rounds | We keep the full Twofish round count so we implement the original algorithm rather than a reduced version. |
| Round function F | Nonlinear S-boxes, matrix mixing, rotations, and addition combine the data with two round keys. This is stronger than a trivial XOR-only construction. |
| Key schedule | A 128-, 192-, or 256-bit key produces S-box key material and 40 subkeys: 8 for input/output whitening and 32 for the rounds. We keep the standard schedule to match Twofish. |

**Encryption:** XOR the block with the input whitening keys, run the 16 Feistel
rounds, then apply the final word ordering and output whitening. Each round
computes F from one half, mixes it into the other half, and swaps the halves.

**Decryption:** undo output whitening and word ordering, run the rounds backwards
with the round keys in reverse order, and undo input whitening. The XORs and
rotations are reversed; F itself does not need to be inverted.

**Confusion:** the nonlinear, key-dependent S-boxes make the relationship between
the key and ciphertext complicated.

**Diffusion:** matrix mixing, word additions, rotations, and repeated rounds
spread changes across the block.

[text.cpp](feistel/text.cpp) handles messages of any length with PKCS#7 padding.
It always adds padding, including for empty input and exact block lengths.
Decryption checks and removes that padding to recover the original bytes.
Blocks are encrypted independently (ECB), so repeated blocks remain visible.

## Part 2: correctness tests

[feistel_tests.cpp](tests/feistel_tests.cpp) is one simple test program. It uses
five random keys of each supported size and checks 12 messages for each key:

- Empty input, one character, odd-length text, and ordinary text.
- Messages of 15, 16, and 17 bytes, around the block boundary.
- A repeated `ABCD` pattern and a longer 1,000-byte message.
- Embedded NUL bytes, all 256 byte values, and random binary data.

For each case, it verifies `decrypt(encrypt(message, key), key) == message`,
including every binary byte. The random generator uses seed 42 so the tests
are repeatable. Three published Twofish vectors also check encryption and
decryption against known results, one for each key size.

Result: **180 message tests and 3 published test vectors passed** on Windows
with an MSVC Release build. A failure prints a message and returns a nonzero
exit code.

## Build and run

```sh
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

On Windows, run the demo or see the test output directly:

```powershell
.\build\Release\feistel.exe
.\build\Release\feistel_tests.exe
```

With a single-configuration generator, the executables are `build/feistel`
and `build/feistel_tests` instead.

The implementation and tests cover parts 1 and 2. Include the explanation,
source code, test cases, and results in the assignment's final PDF report.

## ECC lecture example

`ECC/ecc.h` declares the point/curve structures and functions. `ECC/ecc.cpp`
implements modular arithmetic, curve/point validation, negation, addition
(including doubling), double-and-add scalar multiplication, point order,
public-key derivation and point ElGamal encryption/decryption.
The three starter functions previously in `ECC/main.cpp` now live in `ECC/ecc.cpp`.
`ECC/main.cpp` demonstrates lecture slides 55-58; `ECC/tests.cpp` checks the
lecture results, edge cases and group laws on both small E23 curves.

To build ECC without installing the separate RSA example's GMP dependency:

```powershell
cmake -S . -B build-ecc -DBUILD_RSA=OFF
cmake --build build-ecc --config Release
ctest --test-dir build-ecc -C Release --output-on-failure
.\build-ecc\Release\ecc.exe
```

With a single-configuration generator, run `./build-ecc/ecc` instead.
The original targets are preserved; `BUILD_RSA` defaults to `ON`.

The demo uses E257(0,-4), G=(2,2), private key 101 and k=41. The first
positive multiple of G reaching infinity is 129, so its order is 129.
Expected output:

```text
Order of G: 129
Bob's public key: (197, 167)
Message: (112, 26)
k * public key: (68, 84)
C1: (136, 128)
C2: (246, 174)
Recovered message: (112, 26)
```

This is an educational implementation for small prime fields, with
3 < p <= 2^31 - 1. It uses `long long`, reduces intermediate products,
rejects singular curves and requires finite coordinates in [0,p-1].
`Point{}` means infinity. Negative scalars are supported; invalid inputs
throw `std::invalid_argument`. G and n are only needed for key/encryption
functions. Point-order discovery uses repeated addition and is intended
for the lecture's small curves, not large-curve performance measurements.

`generateKeys(privateKey, curve)` derives a key pair from a supplied private
scalar. `encryptWithK(message, publicKey, k, curve)` takes an already encoded
message point and the recipient's public key, which must be derived from G.
Both scalars must be between 1 and n-1. An infinity shared mask is rejected
(possible with composite-order examples). Callers are responsible for choosing
private scalars and a fresh random k; no random generation or text encoding is
included. The fixed demo values reproduce the lecture and are not secure keys.
This implementation is not intended for protecting real data.

Performance measurements, graphs and the written assignment report remain
separate work; the empty `ECC/benchmark.cpp` is left for that step.
