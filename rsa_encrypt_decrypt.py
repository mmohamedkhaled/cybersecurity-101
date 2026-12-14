"""Real-world RSA: 2048-bit keys with OAEP padding, via ``cryptography``.

Library usage example: RSA is worked by hand in the ``rsa_*.py`` files; this
one shows the production version for contrast.

The other RSA files in this repo use tiny primes and "textbook" RSA
(``c = m^e mod n`` with no padding), which is deterministic and malleable.
This file shows what production code does instead: generate a 2048-bit key
pair and encrypt with OAEP (SHA-256), which randomises every ciphertext.
Encrypting the same message twice gives different ciphertexts.

RSA can only encrypt short messages (190 bytes for this key size); real systems
use it to encrypt a random symmetric key, then encrypt the data with AES.

Requires the ``cryptography`` package.
"""

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False

PUBLIC_EXPONENT = 65537
KEY_SIZE = 2048


MAX_MESSAGE_BYTES = KEY_SIZE // 8 - 2 * 32 - 2  # OAEP overhead with SHA-256


def build_oaep_padding() -> "padding.OAEP":
    """Return the OAEP padding object used for encryption and decryption.

    Returns:
        An :class:`OAEP` instance configured with MGF1 and SHA-256.
    """
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def generate_key_pair() -> tuple["rsa.RSAPrivateKey", "rsa.RSAPublicKey"]:
    """Generate a fresh RSA key pair.

    Returns:
        A ``(private_key, public_key)`` tuple.
    """
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT, key_size=KEY_SIZE
    )
    return private_key, private_key.public_key()


def encrypt_message(public_key: "rsa.RSAPublicKey", message: bytes) -> bytes:
    """Encrypt ``message`` with ``public_key`` using OAEP+SHA-256.

    Args:
        public_key: The RSA public key to encrypt with.
        message: The plaintext bytes to encrypt.

    Returns:
        The ciphertext bytes.

    Raises:
        ValueError: If ``message`` is empty or too long for the key.
    """
    if not isinstance(message, bytes):
        raise ValueError("message must be bytes")
    if len(message) == 0:
        raise ValueError("message must not be empty")
    if len(message) > MAX_MESSAGE_BYTES:
        raise ValueError("message too long for the configured RSA key size")
    return public_key.encrypt(message, build_oaep_padding())


def decrypt_message(
    private_key: "rsa.RSAPrivateKey", ciphertext: bytes
) -> bytes:
    """Decrypt ``ciphertext`` with ``private_key`` using OAEP+SHA-256.

    Args:
        private_key: The RSA private key to decrypt with.
        ciphertext: The ciphertext bytes produced by :func:`encrypt_message`.

    Returns:
        The recovered plaintext bytes.
    """
    return private_key.decrypt(ciphertext, build_oaep_padding())


def run_tests() -> None:
    """Round-trip a message and check OAEP's randomised, length-limited output."""
    if not CRYPTOGRAPHY_AVAILABLE:
        print("RSA-OAEP tests skipped (missing dependency: cryptography).")
        return

    private_key, public_key = generate_key_pair()
    message = b"Attack at dawn"
    ciphertext = encrypt_message(public_key, message)
    assert ciphertext != message
    assert len(ciphertext) == KEY_SIZE // 8
    assert decrypt_message(private_key, ciphertext) == message
    # OAEP is randomised: the same message never encrypts the same way twice.
    assert encrypt_message(public_key, message) != ciphertext

    longest = b"A" * MAX_MESSAGE_BYTES
    assert decrypt_message(private_key, encrypt_message(public_key, longest)) == longest
    try:
        encrypt_message(public_key, longest + b"A")
        raise AssertionError("Expected ValueError for an over-long message")
    except ValueError:
        pass

    try:
        encrypt_message(public_key, "")  # type: ignore[arg-type]
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError for empty message")

    print("All RSA public/private key tests passed.")


if __name__ == "__main__":
    if CRYPTOGRAPHY_AVAILABLE:
        demo_private, demo_public = generate_key_pair()
        demo_message = b"Attack at dawn"
        first = encrypt_message(demo_public, demo_message)
        second = encrypt_message(demo_public, demo_message)
        print(f"Message: {demo_message!r}")
        print(f"Ciphertext #1 (first 16 bytes): {first[:16].hex()}...")
        print(f"Ciphertext #2 (first 16 bytes): {second[:16].hex()}...")
        print(f"Decrypted: {decrypt_message(demo_private, first)!r}")
    else:
        print("Demo skipped (missing dependency: cryptography).")
    print()
    run_tests()
