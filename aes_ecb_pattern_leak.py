"""Why ECB mode leaks patterns, and how CBC hides them.

AES in ECB (Electronic Codebook) mode encrypts every 16-byte block
independently with the same key, so identical plaintext blocks always produce
identical ciphertext blocks. An eavesdropper learns where the plaintext
repeats without ever touching the key. CBC chains each block to the previous
ciphertext block (starting from a random IV), so repeats disappear.

The demo encrypts a message made of one repeated block under both modes and
counts the duplicate ciphertext blocks. When ``matplotlib`` and ``numpy`` are
installed it also saves ``ecb_pattern.png``: one row of pixels per ciphertext
block, ECB on the left and CBC on the right.

Requires ``pycryptodome`` (imported as ``Crypto``); ``numpy`` and
``matplotlib`` are only needed for the image.
"""

try:
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes
    from Crypto.Util.Padding import pad, unpad

    PYCRYPTODOME_AVAILABLE = True
except ImportError:
    PYCRYPTODOME_AVAILABLE = False

try:
    import matplotlib

    matplotlib.use("Agg")  # headless backend: never block on a GUI window
    import matplotlib.pyplot as plt
    import numpy as np

    PLOTTING_AVAILABLE = True
except ImportError:
    PLOTTING_AVAILABLE = False


BLOCK_SIZE = 16
KEY_SIZE = 16
PLAINTEXT_BLOCK = b"TOP SECRET MSG!!"
REPEATS = 8
IMAGE_PATH = "ecb_pattern.png"


def ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt ``plaintext`` with AES-ECB and PKCS#7 padding.

    Args:
        plaintext: The message bytes to encrypt.
        key: The AES key (16, 24, or 32 bytes).

    Returns:
        The raw ciphertext bytes.
    """
    return AES.new(key, AES.MODE_ECB).encrypt(pad(plaintext, BLOCK_SIZE))


def ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt AES-ECB ciphertext and strip PKCS#7 padding.

    Args:
        ciphertext: Ciphertext produced by ``ecb_encrypt``.
        key: The AES key used for encryption.

    Returns:
        The recovered plaintext bytes.
    """
    return unpad(AES.new(key, AES.MODE_ECB).decrypt(ciphertext), BLOCK_SIZE)


def cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypt ``plaintext`` with AES-CBC and PKCS#7 padding.

    Args:
        plaintext: The message bytes to encrypt.
        key: The AES key (16, 24, or 32 bytes).
        iv: A random 16-byte initialization vector.

    Returns:
        The raw ciphertext bytes (the IV is not included).
    """
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plaintext, BLOCK_SIZE))


def split_blocks(ciphertext: bytes, block_size: int = BLOCK_SIZE) -> list[bytes]:
    """Split ``ciphertext`` into consecutive ``block_size``-byte blocks.

    Args:
        ciphertext: The raw ciphertext bytes.
        block_size: The block size in bytes (default 16 for AES).

    Returns:
        A list of byte-string blocks.

    Raises:
        ValueError: If ``block_size`` is non-positive, ``ciphertext`` is empty,
            or its length is not a multiple of ``block_size``.
    """
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    if len(ciphertext) == 0:
        raise ValueError("ciphertext must not be empty")
    if len(ciphertext) % block_size != 0:
        raise ValueError("ciphertext length must be a multiple of block_size")
    return [ciphertext[i : i + block_size] for i in range(0, len(ciphertext), block_size)]


def count_repeated_blocks(ciphertext: bytes, block_size: int = BLOCK_SIZE) -> int:
    """Return how many blocks duplicate an earlier block.

    Args:
        ciphertext: The raw ciphertext bytes.
        block_size: The block size in bytes.

    Returns:
        ``total blocks - distinct blocks``; ``0`` means no visible pattern.
    """
    blocks = split_blocks(ciphertext, block_size)
    return len(blocks) - len(set(blocks))


def detect_ecb_repetition(ciphertext: bytes, block_size: int = BLOCK_SIZE) -> bool:
    """Return True if any two ciphertext blocks are identical (an ECB tell).

    Args:
        ciphertext: The raw ciphertext bytes.
        block_size: The block size in bytes.

    Returns:
        True if at least one block repeats, False otherwise.
    """
    return count_repeated_blocks(ciphertext, block_size) > 0


def save_comparison_image(ecb: bytes, cbc: bytes, path: str = IMAGE_PATH) -> None:
    """Save the ECB and CBC ciphertexts side by side as a grayscale image.

    Args:
        ecb: ECB ciphertext.
        cbc: CBC ciphertext of the same plaintext.
        path: Where to write the PNG.
    """
    fig, axes = plt.subplots(1, 2, figsize=(6, 4))
    for ax, data, title in ((axes[0], ecb, "ECB"), (axes[1], cbc, "CBC")):
        image = np.array([list(block) for block in split_blocks(data)], dtype=np.uint8)
        ax.imshow(image, cmap="gray", interpolation="nearest")
        ax.set_title(f"{title}: {count_repeated_blocks(data)} repeated blocks")
        ax.set_xlabel("byte in block")
        ax.set_ylabel("block")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def run_tests() -> None:
    """Verify the round trip and that ECB repeats while CBC does not."""
    try:
        split_blocks(b"short", BLOCK_SIZE)
        raise AssertionError("split_blocks should reject a partial block")
    except ValueError:
        pass

    if not PYCRYPTODOME_AVAILABLE:
        print("ECB pattern-leak tests skipped (missing dependency: pycryptodome).")
        return

    key = b"ThisIsA16ByteKey"
    plaintext = PLAINTEXT_BLOCK * 3

    ecb = ecb_encrypt(plaintext, key)
    assert ecb_decrypt(ecb, key) == plaintext, "ECB round trip failed"
    assert ecb_decrypt(ecb_encrypt(b"VIP", key), key) == b"VIP"
    assert len(ecb) % BLOCK_SIZE == 0, "ciphertext not block aligned"
    assert detect_ecb_repetition(ecb), "expected ECB repetition"
    assert count_repeated_blocks(ecb) == 2

    cbc = cbc_encrypt(plaintext, key, get_random_bytes(BLOCK_SIZE))
    assert not detect_ecb_repetition(cbc), "CBC should not repeat blocks"
    print("All ECB pattern-leak tests passed.")


if __name__ == "__main__":
    if PYCRYPTODOME_AVAILABLE:
        demo_key = get_random_bytes(KEY_SIZE)
        message = PLAINTEXT_BLOCK * REPEATS
        ecb_ct = ecb_encrypt(message, demo_key)
        cbc_ct = cbc_encrypt(message, demo_key, get_random_bytes(BLOCK_SIZE))

        print(f"Plaintext: {PLAINTEXT_BLOCK!r} repeated {REPEATS} times\n")
        print("ECB ciphertext blocks:")
        for index, block in enumerate(split_blocks(ecb_ct)):
            print(f"  {index}: {block.hex()}")
        print("CBC ciphertext blocks:")
        for index, block in enumerate(split_blocks(cbc_ct)):
            print(f"  {index}: {block.hex()}")
        print(f"\nRepeated blocks under ECB: {count_repeated_blocks(ecb_ct)}")
        print(f"Repeated blocks under CBC: {count_repeated_blocks(cbc_ct)}")

        if PLOTTING_AVAILABLE:
            save_comparison_image(ecb_ct, cbc_ct)
            print(f"Saved visualization to {IMAGE_PATH}")
        else:
            print("Image skipped (missing dependency: matplotlib/numpy).")
    else:
        print("ECB demo skipped (missing dependency: pycryptodome).")
    print()
    run_tests()
