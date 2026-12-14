# Cybersecurity 101

[![CI](https://github.com/mmohamedkhaled/cybersecurity-101/actions/workflows/ci.yml/badge.svg)](https://github.com/mmohamedkhaled/cybersecurity-101/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

Small, self-contained Python scripts that implement the building blocks of
security: classical ciphers, AES and RSA, hashing and MACs, error detection,
the number theory underneath, and the arithmetic of TCP/IP. Each file teaches
one idea and is short enough to read in one sitting.

```console
$ python3 diffie_hellman.py
Public: p = 23, a = 5
Alice sends A = a^x mod p = 8
Bob sends   B = a^y mod p = 19
Shared secret (Alice): 2
Shared secret (Bob): 2

All Diffie-Hellman tests passed.
```

> [!WARNING]
> **This is teaching code, not production cryptography.** Many files show a
> weakness on purpose: textbook RSA without padding, ECB mode, toy key sizes,
> fast password hashes. Each module's docstring says what is wrong and what real
> systems use instead. See [`SECURITY.md`](SECURITY.md).

## Quick start

```bash
git clone https://github.com/mmohamedkhaled/cybersecurity-101.git
cd cybersecurity-101
python3 caesar_cipher.py          # any script: a short demo, then its self-tests
```

That's all you need: **25 of the 32 scripts use only the standard library.**
To run the other 7 as well, install the optional packages:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Scripts never crash on a missing package. They print
`... skipped (missing dependency: X)` and exit cleanly.

Requires **Python 3.10+**.

## Learning path

Work through the levels in order; each builds on the one before.

Almost every script implements its algorithm from scratch, because that is
where the learning is. Four are marked 📚: there the point is to use a
standard library *correctly*, as real code should. Each of those explains
what the library call hides and links to the from-scratch version where one
exists.

### Level 1: Foundations
| Script | What you'll learn |
|--------|-------------------|
| [`modular_arithmetic.py`](modular_arithmetic.py) | Remainders, modular `+` and `×`, and congruence: the arithmetic all public-key crypto lives in |
| [`euler_totient.py`](euler_totient.py) | Euler's totient φ(n), which counts the integers coprime to n, the heart of RSA |
| [`caesar_cipher.py`](caesar_cipher.py) | Shift letters to encrypt, then break the cipher by brute force and by "most common letter = e" |
| [`xor_cipher.py`](xor_cipher.py) | XOR is its own inverse, so the same operation encrypts and decrypts |
| [`xor_hash.py`](xor_hash.py) | A one-nibble XOR checksum, and why it is not a hash |
| [`sha256.py`](sha256.py) 📚 | What a cryptographic hash guarantees: fixed size, the avalanche effect, official test vectors |
| [`password_strength.py`](password_strength.py) | Rule-based password scoring, and why modern guidance distrusts it |

### Level 2: Classic algorithms
| Script | What you'll learn |
|--------|-------------------|
| [`modular_exponentiation.py`](modular_exponentiation.py) | Square-and-multiply: compute `bᵉ mod n` in one step per bit of `e` |
| [`modular_inverse.py`](modular_inverse.py) | The extended Euclidean algorithm, used to find RSA's private exponent |
| [`primitive_root.py`](primitive_root.py) | Generators of the multiplicative group, needed for Diffie-Hellman |
| [`columnar_transposition.py`](columnar_transposition.py) | Encrypt and decrypt by reordering letters instead of replacing them |
| [`playfair.py`](playfair.py) | Encrypt and decrypt letter *pairs* with a 5×5 keyword square |
| [`caesar_frequency_attack.py`](caesar_frequency_attack.py) | A sturdier attack: score all 26 shifts against English letter statistics |
| [`checksum.py`](checksum.py) | 4- and 8-bit Internet-style checksums, with a step-by-step addition table |
| [`crc.py`](crc.py) | Cyclic redundancy checks: polynomial division over GF(2) |
| [`salted_password_hash.py`](salted_password_hash.py) | What a salt does for stored passwords, and what it doesn't |
| [`hmac_auth.py`](hmac_auth.py) 📚 | Message authentication: why HMAC rather than `hash(key + msg)`, and why compare in constant time |
| [`tcp_math.py`](tcp_math.py) | TCP header size, handshake sequence numbers, port ranges, DNS TTL and spoofing odds |
| [`subnet.py`](subnet.py) | Size and allocate aligned CIDR subnets for several sites |

### Level 3: Public-key crypto, AES and experiments
| Script | What you'll learn |
|--------|-------------------|
| [`diffie_hellman.py`](diffie_hellman.py) | Agree on a shared secret over a public channel |
| [`rsa_keygen.py`](rsa_keygen.py) | Derive n, φ(n) and the key pair, then check they encrypt and decrypt |
| [`rsa_modular_exponentiation.py`](rsa_modular_exponentiation.py) | The pencil-and-paper method for RSA decryption `M = Cᵈ mod n` |
| [`rsa_signature.py`](rsa_signature.py) | Textbook RSA signatures, and how to forge one from two others |
| [`rsa_hash_signature.py`](rsa_hash_signature.py) | Hash-then-sign with SHA-256 |
| [`rsa_encrypt_decrypt.py`](rsa_encrypt_decrypt.py) 📚 | The production version of the RSA above: 2048-bit keys with OAEP padding *(needs `cryptography`)* |
| [`aes_inverse_steps.py`](aes_inverse_steps.py) | One AES round by hand (SubBytes, ShiftRows, MixColumns, AddRoundKey) and its inverse, checked against FIPS-197 |
| [`aes_sbox_analysis.py`](aes_sbox_analysis.py) | Build the AES S-box from its definition and test its output distribution *(chi-square needs `scipy`)* |
| [`aes_cbc.py`](aes_cbc.py) 📚 | Using AES-CBC correctly: random key and IV, padding, and why CBC alone is not enough *(needs `pycryptodome`)* |
| [`aes_ecb_pattern_leak.py`](aes_ecb_pattern_leak.py) | Why ECB leaks repeated blocks and CBC doesn't, with an optional image *(needs `pycryptodome`; image needs `matplotlib`, `numpy`)* |
| [`bloom_filter.py`](bloom_filter.py) | Trade a small false-positive rate for a lot of memory *(needs `mmh3`, `bitarray`)* |
| [`caesar_random_forest.py`](caesar_random_forest.py) | ML experiment: a random forest learns the Caesar shift on one sentence and fails on new ones *(needs `scikit-learn`)* |
| [`caesar_ngram_model.py`](caesar_ngram_model.py) | ML experiment: the same with character n-grams, which generalise a little better *(needs `scikit-learn`)* |

> [!TIP]
> Run the two ML experiments right after `caesar_frequency_attack.py`. The
> statistical attack needs no training data and breaks every test sentence. The
> models are perfect on the sentence they were trained on and much worse on new
> text: a compact lesson in overfitting.

## Optional dependencies

| Package | Used by |
|---------|---------|
| `pycryptodome` | `aes_cbc.py`, `aes_ecb_pattern_leak.py` |
| `cryptography` | `rsa_encrypt_decrypt.py` |
| `scipy` | `aes_sbox_analysis.py` (chi-square test only) |
| `numpy`, `matplotlib` | `aes_ecb_pattern_leak.py` (saves `ecb_pattern.png`) |
| `scikit-learn` | `caesar_random_forest.py`, `caesar_ngram_model.py` |
| `mmh3`, `bitarray` | `bloom_filter.py` |

## Testing

Every script ends with a `run_tests()` function made of plain `assert`s, and
runs it when executed, so `python3 crc.py` both demonstrates and tests CRC.
Where a published reference exists, the tests check against it: SHA-256 test
vectors, the FIPS-197 AES example, and the classic Playfair example.

```bash
make test     # run every script's self-tests
make all      # ruff + mypy + tests (what CI runs)
make help     # list all targets
```

CI runs the suite on Python 3.10, 3.11 and 3.12 with all optional packages
installed.

## Contributing

Contributions are welcome. Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) for
the conventions each script follows, and the
[Code of Conduct](CODE_OF_CONDUCT.md). Found an incorrect result? Open an
[issue](https://github.com/mmohamedkhaled/cybersecurity-101/issues).

## License

[MIT](LICENSE) © 2026 mmohamedkhaled
