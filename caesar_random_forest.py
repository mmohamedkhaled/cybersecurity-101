"""Experiment: can a random forest learn to break a Caesar cipher?

A scikit-learn ``RandomForestClassifier`` is trained to predict the shift from
the 26 letter frequencies of a ciphertext. The training set is one sentence
encrypted under random shifts.

The result is a lesson in overfitting. On held-out ciphertexts of the *same*
sentence the model scores ~100%, because it has memorised 25 frequency
fingerprints. On sentences it has never seen it gets only about a quarter
right. Compare ``caesar_frequency_attack.py``, which needs no training data and
breaks all of those sentences by scoring each shift against English letter
statistics.

scikit-learn is imported lazily, so the module imports cleanly without it.
"""

import random
import string
from collections import Counter
from typing import Any

MAX_SHIFT = 25
NUM_SAMPLES = 1000
TEST_SIZE = 0.2
RANDOM_STATE = 42
N_ESTIMATORS = 100
EXAMPLE_TEXT = "This is a simple example text for Caesar cipher encryption."
UNSEEN_TEXTS = (
    "Attack at dawn before the enemy wakes up",
    "Meet me near the old bridge tonight",
    "The quick brown fox jumps over the lazy dog",
    "Cryptography is the practice of secure communication",
)


def caesar_encrypt(text: str, shift: int) -> str:
    """Encrypt ``text`` with a Caesar cipher using the given ``shift``.

    Args:
        text: The plaintext to encrypt; case is preserved.
        shift: The number of positions to rotate the alphabet.

    Returns:
        The ciphertext with each letter rotated by ``shift``.
    """
    alphabet = string.ascii_lowercase
    shifted_alphabet = alphabet[shift:] + alphabet[:shift]
    table = str.maketrans(
        alphabet + alphabet.upper(), shifted_alphabet + shifted_alphabet.upper()
    )
    return text.translate(table)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    """Decrypt Caesar ciphertext by reversing the original ``shift``.

    Args:
        ciphertext: The ciphertext to decrypt.
        shift: The shift originally used for encryption.

    Returns:
        The recovered plaintext.
    """
    return caesar_encrypt(ciphertext, -shift)


def generate_caesar_cipher_dataset(
    text: str,
    max_shift: int = MAX_SHIFT,
    num_samples: int = NUM_SAMPLES,
    seed: int = RANDOM_STATE,
) -> list[tuple[str, int]]:
    """Build a dataset of ``(ciphertext, shift)`` pairs from a base text.

    Args:
        text: The base plaintext to repeatedly encrypt.
        max_shift: Inclusive upper bound for the random shift.
        num_samples: Number of ciphertext samples to generate.
        seed: Seed for the random shifts, so runs are reproducible.

    Returns:
        A list of ``(encrypted_text, shift)`` tuples.
    """
    data: list[tuple[str, int]] = []
    rng = random.Random(seed)
    for _ in range(num_samples):
        shift = rng.randint(1, max_shift)
        encrypted_text = caesar_encrypt(text, shift)
        data.append((encrypted_text, shift))
    return data


def extract_letter_frequencies(text: str) -> list[float]:
    """Compute normalized a-z letter frequencies for ``text``.

    Args:
        text: The text to analyze; non-letters are ignored.

    Returns:
        A list of 26 floats summing to 1.0 (or 0.0 when there are no letters),
        ordered ``a`` through ``z``.
    """
    text = text.lower()
    counts = Counter(char for char in text if char in string.ascii_lowercase)
    total_letters = sum(counts.values())
    return [
        counts.get(chr(code), 0) / total_letters if total_letters > 0 else 0
        for code in range(ord("a"), ord("z") + 1)
    ]


def model_decrypt(ciphertext: str, model: Any) -> str:
    """Decrypt ciphertext using a trained model's predicted shift.

    Args:
        ciphertext: The ciphertext to decrypt.
        model: A fitted classifier exposing ``predict`` over feature vectors.

    Returns:
        The plaintext recovered with the model's predicted shift.
    """
    shift_pred = model.predict([extract_letter_frequencies(ciphertext)])[0]
    return caesar_decrypt(ciphertext, shift_pred)


def run_tests() -> None:
    """Check the cipher helpers, then train and evaluate the model.

    The scikit-learn part is skipped (with a notice) when it is not installed.
    """
    assert caesar_encrypt("abc", 0) == "abc"
    assert caesar_encrypt("xyz", 3) == "abc"
    assert caesar_decrypt(caesar_encrypt("Hello, World!", 7), 7) == "Hello, World!"

    freqs = extract_letter_frequencies("aaab")
    assert len(freqs) == 26
    assert abs(sum(freqs) - 1.0) < 1e-9
    assert abs(freqs[0] - 0.75) < 1e-9

    assert len(set(generate_caesar_cipher_dataset("abc", num_samples=50, seed=1))) > 1
    assert generate_caesar_cipher_dataset("abc", seed=1) == generate_caesar_cipher_dataset(
        "abc", seed=1
    ), "dataset generation must be reproducible"

    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import accuracy_score
        from sklearn.model_selection import train_test_split
    except ImportError as exc:
        missing = getattr(exc, "name", None) or "sklearn"
        print(f"Caesar RandomForest tests skipped (missing dependency: {missing}).")
        return

    dataset = generate_caesar_cipher_dataset(
        EXAMPLE_TEXT, max_shift=MAX_SHIFT, num_samples=NUM_SAMPLES
    )

    x = [extract_letter_frequencies(text) for text, _ in dataset]
    y = [shift for _, shift in dataset]

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=TEST_SIZE, random_state=RANDOM_STATE
    )

    model = RandomForestClassifier(
        n_estimators=N_ESTIMATORS, random_state=RANDOM_STATE
    )
    model.fit(x_train, y_train)

    seen_accuracy = accuracy_score(y_test, model.predict(x_test))
    print(f"Accuracy on held-out ciphertexts of the training sentence: {seen_accuracy:.0%}")
    assert seen_accuracy >= 0.9, "model should memorise the training sentence"

    unseen = [(caesar_encrypt(t, s), s) for t in UNSEEN_TEXTS for s in range(1, MAX_SHIFT + 1)]
    predictions = model.predict([extract_letter_frequencies(c) for c, _ in unseen])
    unseen_accuracy = accuracy_score([s for _, s in unseen], predictions)
    print(f"Accuracy on {len(UNSEEN_TEXTS)} sentences it never saw: {unseen_accuracy:.0%}")

    encrypted_example = caesar_encrypt(UNSEEN_TEXTS[0], 7)
    print(f"Encrypted (unseen sentence, shift 7): {encrypted_example}")
    print(f"Model's decryption: {model_decrypt(encrypted_example, model)}")

    print("All Caesar RandomForest tests passed.")


if __name__ == "__main__":
    run_tests()
