"""SHA-256 with Python's standard library, and the properties that matter.

Library usage example: this file does not implement SHA-256. It calls
:mod:`hashlib`, which is what real code should do. The lesson is what a
cryptographic hash guarantees, shown by the demo and the tests:

* **Deterministic, fixed size**: any input gives 256 bits (64 hex characters).
* **Avalanche effect**: changing one input character flips about half of the
  output bits, so similar inputs give unrelated digests.
* **Standardised**: the results match the official NIST test vectors.

Contrast ``xor_hash.py``, a checksum with none of these properties. Note that a
fast hash like this is wrong for storing passwords; see
``salted_password_hash.py``.
"""

import hashlib

HEX_DIGEST_LENGTH = 64


def sha256_digest(message: str) -> str:
    """Return the lowercase hex SHA-256 digest of ``message``.

    Args:
        message: The UTF-8 string to hash. Must not be ``None``.

    Returns:
        The 64-character lowercase hexadecimal SHA-256 digest.

    Raises:
        ValueError: If ``message`` is not a ``str``.
    """
    if not isinstance(message, str):
        raise ValueError("message must be a str")
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


def bit_difference(digest_a: str, digest_b: str) -> int:
    """Return how many bits differ between two equal-length hex digests.

    Args:
        digest_a: First hex digest.
        digest_b: Second hex digest.

    Returns:
        The Hamming distance between the two digests, in bits.

    Raises:
        ValueError: If the digests have different lengths.
    """
    if len(digest_a) != len(digest_b):
        raise ValueError("digests must have the same length")
    return bin(int(digest_a, 16) ^ int(digest_b, 16)).count("1")


def run_tests() -> None:
    empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    abc_hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_digest("") == empty_hash
    assert sha256_digest("abc") == abc_hash
    assert len(sha256_digest("Hello world!")) == HEX_DIGEST_LENGTH
    assert sha256_digest("same") == sha256_digest("same")
    assert sha256_digest("a") != sha256_digest("b")
    assert len(sha256_digest("x" * 100_000)) == HEX_DIGEST_LENGTH

    # Avalanche: a one-character change flips roughly half of the 256 bits.
    flipped = bit_difference(sha256_digest("Hello world!"), sha256_digest("Hello world?"))
    assert 80 < flipped < 176, f"expected ~128 differing bits, got {flipped}"
    assert bit_difference(sha256_digest("abc"), sha256_digest("abc")) == 0
    try:
        sha256_digest(123)  # type: ignore[arg-type]
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError for non-str input")
    print("All SHA-256 tests passed.")


if __name__ == "__main__":
    first, second = "Hello world!", "Hello world?"
    digest_1, digest_2 = sha256_digest(first), sha256_digest(second)
    print(f"SHA-256({first!r}) = {digest_1}")
    print(f"SHA-256({second!r}) = {digest_2}")
    print(f"One character changed; {bit_difference(digest_1, digest_2)} of 256 bits differ.")
    print()
    run_tests()
