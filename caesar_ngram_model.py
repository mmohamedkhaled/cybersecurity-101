"""Experiment: Caesar shift recovery from character n-gram features.

A scikit-learn pipeline (character 1- and 2-gram ``CountVectorizer`` feeding a
``RandomForestClassifier``) predicts the shift straight from the ciphertext.
As in ``caesar_random_forest.py``, the model is trained on a single sentence
under random shifts. It is perfect on that sentence and clearly worse on new
text: it only generalises as far as the new text happens to share letters and
bigrams with the training sentence. The statistical attack in
``caesar_frequency_attack.py`` breaks every one of the test sentences with no
training at all.

scikit-learn is imported lazily, so the module imports cleanly without it.
"""

import random
import string

MAX_SHIFT = 25
NUM_SAMPLES = 100
TEST_SIZE = 0.2
RANDOM_STATE = 42
N_ESTIMATORS = 100
NGRAM_RANGE = (1, 2)
EXAMPLE_TEXT = "Hello, this is a secret message from AI!"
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
    base_text: str,
    max_shift: int = MAX_SHIFT,
    num_samples: int = NUM_SAMPLES,
    seed: int = RANDOM_STATE,
) -> list[tuple[str, int]]:
    """Build a dataset of ``(ciphertext, shift)`` pairs from a base text.

    Args:
        base_text: The base plaintext to repeatedly encrypt.
        max_shift: Inclusive upper bound for the random shift.
        num_samples: Number of ciphertext samples to generate.
        seed: Seed for the random shifts, so runs are reproducible.

    Returns:
        A list of ``(encrypted_text, shift)`` tuples.
    """
    dataset: list[tuple[str, int]] = []
    rng = random.Random(seed)
    for _ in range(num_samples):
        shift = rng.randint(1, max_shift)
        encrypted_text = caesar_encrypt(base_text, shift)
        dataset.append((encrypted_text, shift))
    return dataset


def run_tests() -> None:
    """Check the cipher helpers, then train and evaluate the model.

    The scikit-learn part is skipped (with a notice) when it is not installed.
    """
    assert caesar_encrypt("abc", 0) == "abc"
    assert caesar_encrypt("xyz", 3) == "abc"
    assert caesar_decrypt(caesar_encrypt("Machine Learning!", 13), 13) == "Machine Learning!"

    assert generate_caesar_cipher_dataset("abc", seed=1) == generate_caesar_cipher_dataset(
        "abc", seed=1
    ), "dataset generation must be reproducible"

    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.feature_extraction.text import CountVectorizer
        from sklearn.metrics import accuracy_score
        from sklearn.model_selection import train_test_split
        from sklearn.pipeline import make_pipeline
    except ImportError as exc:
        missing = getattr(exc, "name", None) or "sklearn"
        print(f"Caesar n-gram model tests skipped (missing dependency: {missing}).")
        return


    dataset = generate_caesar_cipher_dataset(
        EXAMPLE_TEXT, max_shift=MAX_SHIFT, num_samples=NUM_SAMPLES
    )

    x = [item[0] for item in dataset]
    y = [item[1] for item in dataset]

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=TEST_SIZE, random_state=RANDOM_STATE
    )

    model = make_pipeline(
        CountVectorizer(analyzer="char", ngram_range=NGRAM_RANGE),
        RandomForestClassifier(n_estimators=N_ESTIMATORS, random_state=RANDOM_STATE),
    )
    model.fit(x_train, y_train)

    seen_accuracy = accuracy_score(y_test, model.predict(x_test))
    print(f"Accuracy on held-out ciphertexts of the training sentence: {seen_accuracy:.0%}")

    unseen = [(caesar_encrypt(t, s), s) for t in UNSEEN_TEXTS for s in range(1, MAX_SHIFT + 1)]
    unseen_accuracy = accuracy_score([s for _, s in unseen], model.predict([c for c, _ in unseen]))
    print(f"Accuracy on {len(UNSEEN_TEXTS)} sentences it never saw: {unseen_accuracy:.0%}")

    new_encrypted = caesar_encrypt(UNSEEN_TEXTS[0], shift=7)
    predicted_shift = model.predict([new_encrypted])[0]
    print(f"Encrypted (unseen sentence, shift 7): {new_encrypted}")
    print(f"Predicted shift: {predicted_shift}")
    print(f"Model's decryption: {caesar_decrypt(new_encrypted, predicted_shift)}")

    print("All Caesar n-gram model tests passed.")


if __name__ == "__main__":
    run_tests()
