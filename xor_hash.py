"""Bitwise XOR checksum for hexadecimal strings.

Computes a single-nibble checksum by XOR-ing every hex digit of a
message together, producing a value commonly used as a simple
integrity tag appended to the transmitted message.

It catches any single-bit error, but two flipped bits in the same
position cancel out, and anyone can recompute it after tampering. It is
an error-detection code, not a cryptographic hash (compare ``sha256.py``).
"""

HEX_BASE = 16
NIBBLE_BITS = 4


def bit_by_bit_xor_trace(hex_str: str, verbose: bool = True) -> int:
    """XOR every hex digit of ``hex_str`` together and trace each step.

    Args:
        hex_str: A string of hexadecimal digits (whitespace is ignored).
        verbose: If True, print each XOR step.

    Returns:
        The integer XOR-fold of all hex digits, in the range ``[0, 15]``.

    Raises:
        ValueError: If ``hex_str`` is empty or contains a character
            that is not a hexadecimal digit.
    """
    cleaned = "".join(hex_str.split()).upper()
    if not cleaned:
        raise ValueError("hex_str must contain at least one hexadecimal digit")

    try:
        blocks = [int(ch, HEX_BASE) for ch in cleaned]
    except ValueError as exc:
        raise ValueError("hex_str must contain only hexadecimal digits") from exc

    result = blocks[0]
    if verbose:
        print(f"{cleaned[0]} = {result:0{NIBBLE_BITS}b}")
    for i in range(1, len(blocks)):
        b = blocks[i]
        result ^= b
        if verbose:
            print(f"\u2295 {cleaned[i]} = {b:0{NIBBLE_BITS}b} \u2192 {result:0{NIBBLE_BITS}b}")
    return result


def run_tests() -> None:
    assert bit_by_bit_xor_trace("B37F19", verbose=False) == 8
    # Two flips in the same bit position cancel out: the weakness of XOR checks.
    assert bit_by_bit_xor_trace("B37F19", verbose=False) == bit_by_bit_xor_trace(
        "A27F19", verbose=False
    )
    assert bit_by_bit_xor_trace("0000", verbose=False) == 0
    assert bit_by_bit_xor_trace("F", verbose=False) == 15
    assert bit_by_bit_xor_trace("FF", verbose=False) == 0
    assert bit_by_bit_xor_trace("FFFF", verbose=False) == 0
    assert bit_by_bit_xor_trace("1234", verbose=False) == (1 ^ 2 ^ 3 ^ 4)
    assert bit_by_bit_xor_trace("b37f19", verbose=False) == 8
    assert bit_by_bit_xor_trace("  B37F19  ", verbose=False) == 8
    assert bit_by_bit_xor_trace("B3 7F 19", verbose=False) == 8
    assert 0 <= bit_by_bit_xor_trace("ABCDEF", verbose=False) <= 15

    try:
        bit_by_bit_xor_trace("", verbose=False)
    except ValueError:
        pass
    else:
        raise AssertionError("empty hex_str should raise ValueError")

    try:
        bit_by_bit_xor_trace("   ", verbose=False)
    except ValueError:
        pass
    else:
        raise AssertionError("whitespace-only hex_str should raise ValueError")

    try:
        bit_by_bit_xor_trace("GHIJ", verbose=False)
    except ValueError:
        pass
    else:
        raise AssertionError("non-hex characters should raise ValueError")

    print("All XOR hash value tests passed.")


if __name__ == "__main__":
    msg = "B37F19"
    hash_val = bit_by_bit_xor_trace(msg)
    print("Final hash (hex):", format(hash_val, "X"))
    print("Transmitted message:", msg + format(hash_val, "X"))
    run_tests()
