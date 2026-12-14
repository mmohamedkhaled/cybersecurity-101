"""Caesar cipher: encryption, decryption and a one-line frequency attack.

Each letter is rotated a fixed number of places through the alphabet. With only
26 possible keys the cipher falls to brute force (the demo prints every shift)
or to frequency analysis: in English text the most common letter is usually
``e``, so the most common ciphertext letter reveals the shift.

That shortcut fails on short or unusual text; ``caesar_frequency_attack.py``
shows a sturdier attack that scores all 26 shifts against English statistics.
"""

import string
from collections import Counter

ALPHABET_SIZE = 26


def caesar_cipher(text: str, shift: int) -> str:
    """Apply a Caesar shift to ``text``.

    Each letter is shifted by ``shift`` positions within its own case,
    wrapping around the alphabet. Non-letter characters are left unchanged.

    Args:
        text: The plaintext or ciphertext to transform.
        shift: Positions to shift. Positive shifts move forward (encrypt);
            negative shifts move backward (decrypt).

    Returns:
        The transformed string, preserving length, casing, and non-letters.
    """
    result = ""
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            result += chr((ord(char) - base + shift) % ALPHABET_SIZE + base)
        else:
            result += char
    return result


def frequency_analysis_decrypt(ciphertext: str) -> str:
    """Break a Caesar cipher via single-letter frequency analysis.

    Assumes the most frequent letter in ``ciphertext`` maps to ``'e'`` (the
    most common letter in English), derives the shift, and returns the
    plaintext. This is a statistical heuristic and works best on longer,
    typical English text.

    Args:
        ciphertext: The encrypted text to decrypt.

    Returns:
        The best-guess decrypted plaintext.

    Raises:
        ValueError: If ``ciphertext`` contains no letters.
    """
    letter_freq = Counter(
        char for char in ciphertext.lower() if char in string.ascii_lowercase
    )
    if not letter_freq:
        raise ValueError("ciphertext must contain at least one letter")

    most_common_letter, _ = letter_freq.most_common(1)[0]
    shift = ord(most_common_letter) - ord('e')
    return caesar_cipher(ciphertext, -shift)


def run_tests() -> None:
    """Sanity checks for the cipher and frequency-analysis functions."""
    # Standard encryption
    assert caesar_cipher("abc", 1) == "bcd"
    # Wrap-around at the end of the alphabet
    assert caesar_cipher("xyz", 3) == "abc", "lowercase wrap-around failed"
    assert caesar_cipher("XYZ", 3) == "ABC", "uppercase wrap-around failed"
    # Case is preserved
    assert caesar_cipher("Hello", 3) == "Khoor", "case preservation failed"
    # Spaces and punctuation are preserved
    assert caesar_cipher("a b!", 1) == "b c!", "non-letter preservation failed"
    # Negative shifts decrypt correctly
    assert caesar_cipher("bcd", -1) == "abc", "negative shift failed"
    # Encrypt then decrypt is the identity
    original = "The Quick Brown Fox Jumps Over The Lazy Dog!"
    assert caesar_cipher(caesar_cipher(original, 7), -7) == original, "round-trip failed"
    # A full-alphabet shift is a no-op; anything beyond wraps
    assert caesar_cipher("abc", ALPHABET_SIZE) == "abc", "shift == size must be no-op"
    assert caesar_cipher("a", ALPHABET_SIZE + 1) == "b", "shift > size must wrap"
    # Very large and negative shifts reduce modulo the alphabet size
    assert caesar_cipher("abc", 2 * ALPHABET_SIZE + 3) == "def"
    assert caesar_cipher("a", -1) == "z"
    for shift in range(-50, 51):
        assert caesar_cipher(caesar_cipher(original, shift), -shift) == original
    # Edge cases: empty input and input with no letters
    assert caesar_cipher("", 5) == "", "empty string failed"
    assert caesar_cipher("He's 100% OK.", 5) == "Mj'x 100% TP."
    assert caesar_cipher("123!@#", 4) == "123!@#"

    # Frequency analysis on text where 'e' is clearly dominant, for every key
    plain = "we need these green trees near the deep sea here please"
    for shift in range(1, ALPHABET_SIZE):
        assert frequency_analysis_decrypt(caesar_cipher(plain, shift)) == plain, \
            f"frequency analysis failed for shift {shift}"
    try:
        frequency_analysis_decrypt("1234 !!!")
        raise AssertionError("expected ValueError when ciphertext has no letters")
    except ValueError:
        pass
    print("All Caesar cipher tests passed.")


if __name__ == "__main__":
    encrypted = caesar_cipher("Hello, this is a secret message!", 3)
    print(f"Encrypted Text: {encrypted}")
    for i in range(ALPHABET_SIZE):
        print(f"Shift: {i} => {caesar_cipher(encrypted, -i)}")

    run_tests()
