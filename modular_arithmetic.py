"""Modular arithmetic basics: remainder, addition, multiplication, congruence.

Every public-key scheme in this repo (RSA, Diffie-Hellman) lives inside the
integers modulo ``n``. This module introduces the four operations they build on:

* ``modulo(a, n)``           -- the remainder ``a mod n`` (always in ``[0, n)``)
* ``modular_add(a, b, n)``   -- ``(a + b) mod n``
* ``modular_mul(a, b, n)``   -- ``(a * b) mod n``
* ``are_congruent(a, b, n)`` -- ``a ≡ b (mod n)``, i.e. same remainder

Note that Python's ``%`` already returns a non-negative result for a positive
modulus (``-1 % 5 == 4``), which is the mathematical convention; C and Java
return ``-1`` instead.
"""


def _check_modulus(n: int) -> None:
    """Raise ``ValueError`` unless ``n`` is a positive modulus."""
    if n <= 0:
        raise ValueError(f"modulus n must be a positive integer, got {n}")


def modulo(a: int, n: int) -> int:
    """Return the remainder of ``a`` divided by ``n``.

    Args:
        a: The integer being divided (may be negative).
        n: Positive modulus.

    Returns:
        ``a mod n``, always in the range ``[0, n)``.

    Raises:
        ValueError: If ``n`` is not positive.
    """
    _check_modulus(n)
    return a % n


def modular_add(a: int, b: int, n: int) -> int:
    """Return ``(a + b) mod n``.

    Args:
        a: First addend.
        b: Second addend.
        n: Positive modulus.

    Returns:
        The sum of ``a`` and ``b`` reduced modulo ``n``.

    Raises:
        ValueError: If ``n`` is not positive.
    """
    _check_modulus(n)
    return (a + b) % n


def modular_mul(a: int, b: int, n: int) -> int:
    """Return ``(a * b) mod n``.

    Args:
        a: First factor.
        b: Second factor.
        n: Positive modulus.

    Returns:
        The product of ``a`` and ``b`` reduced modulo ``n``.

    Raises:
        ValueError: If ``n`` is not positive.
    """
    _check_modulus(n)
    return (a * b) % n


def are_congruent(a: int, b: int, n: int) -> bool:
    """Return whether ``a ≡ b (mod n)``.

    Equivalently, ``n`` divides ``a - b``.

    Args:
        a: First integer.
        b: Second integer.
        n: Positive modulus.

    Returns:
        ``True`` if ``a`` and ``b`` leave the same remainder modulo ``n``.

    Raises:
        ValueError: If ``n`` is not positive.
    """
    _check_modulus(n)
    return a % n == b % n


def run_tests() -> None:
    """Run assertions covering standard and edge cases."""
    # modulo
    assert modulo(10, 3) == 1
    assert modulo(7, 7) == 0
    assert modulo(0, 5) == 0
    assert modulo(-1, 5) == 4

    # addition / multiplication
    assert modular_add(12, 8, 5) == 0
    assert modular_mul(12, 8, 5) == 1
    assert modular_add(2, 3, 5) == 0
    assert modular_mul(2, 3, 5) == 1
    assert modular_add(0, 0, 7) == 0
    assert modular_mul(0, 100, 7) == 0
    # Reducing before or after the operation gives the same answer.
    assert modular_mul(1234, 5678, 97) == modular_mul(1234 % 97, 5678 % 97, 97)

    # congruence
    assert are_congruent(100, 34, 11) is True
    assert are_congruent(100, 35, 11) is False
    assert are_congruent(10, 10, 7) is True
    assert are_congruent(0, 14, 7) is True
    assert are_congruent(-3, 4, 7) is True

    for bad_n in (0, -1):
        for fn, args in (
            (modulo, (1, bad_n)),
            (modular_add, (1, 1, bad_n)),
            (modular_mul, (1, 1, bad_n)),
            (are_congruent, (1, 2, bad_n)),
        ):
            try:
                fn(*args)
                raise AssertionError(f"{fn.__name__} should reject n={bad_n}")
            except ValueError:
                pass
    print("All modular arithmetic tests passed.")


if __name__ == "__main__":
    a, b, n = 12, 8, 5
    print(f"{a} mod {n} = {modulo(a, n)}")
    print(f"-1 mod {n} = {modulo(-1, n)}")
    print(f"({a} + {b}) mod {n} = {modular_add(a, b, n)}")
    print(f"({a} * {b}) mod {n} = {modular_mul(a, b, n)}")
    print(f"100 ≡ 34 (mod 11)? {are_congruent(100, 34, 11)}")
    print()
    run_tests()
