"""Fast modular exponentiation by square-and-multiply.

Computing ``base ** exponent`` first and reducing afterwards is hopeless for
cryptographic sizes: a 2048-bit RSA exponent would produce a number with more
digits than there are atoms in the universe. Square-and-multiply instead walks
the exponent's bits from least to most significant, keeping every intermediate
value below ``modulus`` and needing only ``O(log exponent)`` multiplications.

This is exactly what Python's built-in ``pow(base, exponent, modulus)`` does;
the implementation here exposes each step so it can be followed by hand.
"""

DEFAULT_BASE = 5
DEFAULT_EXPONENT = 17
DEFAULT_MODULUS = 16

Step = tuple[int, int, int]


def modular_exponentiation(base: int, exponent: int, modulus: int) -> tuple[int, list[Step]]:
    """Return ``base ** exponent mod modulus`` plus a trace of each step.

    Args:
        base: The base integer.
        exponent: Non-negative integer exponent.
        modulus: Positive modulus.

    Returns:
        A tuple ``(result, steps)``. Each step is ``(bit, square, result)``:
        the exponent bit processed, the current ``base^(2^i) mod modulus``,
        and the running result after that bit.

    Raises:
        ValueError: If ``modulus`` is not positive or ``exponent`` is negative.
    """
    if modulus <= 0:
        raise ValueError("Modulus must be a positive integer.")
    if exponent < 0:
        raise ValueError("Exponent must be non-negative.")

    result = 1 % modulus
    square = base % modulus
    steps: list[Step] = []
    while exponent > 0:
        bit = exponent & 1
        if bit:
            result = (result * square) % modulus
        steps.append((bit, square, result))
        square = (square * square) % modulus
        exponent >>= 1
    return result, steps


def run_tests() -> None:
    """Run assertions covering standard and edge cases."""
    assert modular_exponentiation(5, 17, 16)[0] == 5
    assert modular_exponentiation(2, 10, 1000)[0] == 24
    assert modular_exponentiation(7, 0, 13)[0] == 1
    assert modular_exponentiation(0, 5, 13)[0] == 0
    assert modular_exponentiation(3, 1, 1)[0] == 0
    assert modular_exponentiation(3, 0, 1)[0] == 0
    assert modular_exponentiation(-2, 3, 7)[0] == pow(-2, 3, 7)

    # Matches the built-in on cryptographic-size numbers, in one step per bit.
    big_base, big_exp, big_mod = 3**200 + 7, 2**521 - 1, 2**607 - 1
    result, steps = modular_exponentiation(big_base, big_exp, big_mod)
    assert result == pow(big_base, big_exp, big_mod)
    assert len(steps) == big_exp.bit_length()

    for base, exponent, modulus in ((5, 17, 0), (5, -1, 16)):
        try:
            modular_exponentiation(base, exponent, modulus)
            raise AssertionError("Expected ValueError")
        except ValueError:
            pass
    print("All modular exponentiation tests passed.")


if __name__ == "__main__":
    b, e, m = DEFAULT_BASE, DEFAULT_EXPONENT, DEFAULT_MODULUS
    result, steps = modular_exponentiation(b, e, m)
    print(f"{b}^{e} mod {m}   (exponent {e} = 0b{e:b})\n")
    print(f"{'i':>3} {'bit':>4} {f'{b}^(2^i) mod {m}':>16} {'result':>8}")
    for i, (bit, square, running) in enumerate(steps):
        print(f"{i:>3} {bit:>4} {square:>16} {running:>8}")
    print(f"\nFinal result: {b}^{e} mod {m} = {result}")
    print()
    run_tests()
