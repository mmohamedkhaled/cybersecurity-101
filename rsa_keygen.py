"""Step-by-step RSA key-parameter derivation for a worked example.

Given primes p and q and a candidate key pair (e, d):

1. n = p * q is the public modulus.
2. phi(n) = (p - 1) * (q - 1) counts the integers coprime to n.
3. d is a valid private exponent iff e * d ≡ 1 (mod phi(n)).
4. The public key is (e, n); the private key is (d, n).

Anyone who can factor n can recompute phi(n) and hence d, so RSA's security
rests entirely on factoring being hard. With p = 3 and q = 11, it is not.
``modular_inverse.py`` shows how d is actually found from e.
"""


def rsa_key_params(p: int, q: int, e: int, d: int) -> dict[str, int | bool]:
    """Compute the core RSA key parameters from primes p, q and exponents e, d.

    Args:
        p: First prime factor.
        q: Second prime factor.
        e: Public exponent.
        d: Candidate private exponent.

    Returns:
        A dict with keys 'n', 'phi_n', 'inverse_check' (value of (e*d) mod
        phi_n), and 'is_inverse' (True iff inverse_check == 1).

    Raises:
        ValueError: If p or q < 2, or e or d < 1.
    """
    if p < 2:
        raise ValueError(f"p must be >= 2, got {p}")
    if q < 2:
        raise ValueError(f"q must be >= 2, got {q}")
    if e < 1:
        raise ValueError(f"e must be >= 1, got {e}")
    if d < 1:
        raise ValueError(f"d must be >= 1, got {d}")

    n = p * q
    phi_n = (p - 1) * (q - 1)
    inverse_check = (e * d) % phi_n
    return {
        "n": n,
        "phi_n": phi_n,
        "inverse_check": inverse_check,
        "is_inverse": inverse_check == 1,
    }


def rsa_verbose_steps(p: int, q: int, e: int, d: int) -> tuple[str, dict[str, int | bool]]:
    """Print and return the worked RSA key-parameter derivation.

    Args:
        p: First prime factor.
        q: Second prime factor.
        e: Public exponent.
        d: Candidate private exponent.

    Returns:
        A tuple (steps_text, params) where params is the dict produced by
        rsa_key_params.

    Raises:
        ValueError: If p or q < 2, or e or d < 1.
    """
    params = rsa_key_params(p, q, e, d)
    n, phi_n = p * q, (p - 1) * (q - 1)
    check = (e * d) % phi_n
    verdict = "is" if params["is_inverse"] else "is NOT"

    steps = [
        f"1. Modulus:      n = p * q = {p} * {q} = {n}",
        f"2. Totient:      phi(n) = (p - 1)(q - 1) = {p - 1} * {q - 1} = {phi_n}",
        f"3. Check d:      (e * d) mod phi(n) = ({e} * {d}) mod {phi_n}"
        f" = {e * d} mod {phi_n} = {check}",
        f"                 => d {verdict} the modular inverse of e",
        f"4. Public key:   (e, n) = ({e}, {n})",
        f"   Private key:  (d, n) = ({d}, {n})",
    ]
    return "\n".join(steps), params


def run_tests() -> None:
    params = rsa_key_params(3, 11, 7, 3)
    assert params["n"] == 33
    assert params["phi_n"] == 20
    assert params["inverse_check"] == 1
    assert params["is_inverse"] is True

    text, returned_params = rsa_verbose_steps(3, 11, 7, 3)
    assert returned_params["n"] == 33
    assert returned_params["phi_n"] == 20
    assert "33" in text and "20" in text

    bad = rsa_key_params(3, 11, 7, 4)
    assert bad["inverse_check"] == (7 * 4) % 20
    assert bad["is_inverse"] is False

    try:
        rsa_key_params(1, 11, 7, 3)
        raise AssertionError("rsa_key_params should reject p < 2")
    except ValueError:
        pass

    try:
        rsa_key_params(3, 11, 0, 3)
        raise AssertionError("rsa_key_params should reject e < 1")
    except ValueError:
        pass

    # Encrypt/decrypt with the derived keys to show they really work.
    for message in range(33):
        assert pow(pow(message, 7, 33), 3, 33) == message

    print("All RSA key-derivation tests passed.")


if __name__ == "__main__":
    P = 3
    Q = 11
    E = 7
    D = 3
    steps_text, key_params = rsa_verbose_steps(P, Q, E, D)
    print(steps_text)
    demo_message = 4
    demo_cipher = pow(demo_message, E, P * Q)
    print(f"\nEncrypt m = {demo_message}: c = m^e mod n = {demo_cipher}")
    print(f"Decrypt:          m = c^d mod n = {pow(demo_cipher, D, P * Q)}")
    print()
    run_tests()
