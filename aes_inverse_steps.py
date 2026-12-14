"""AES round transformations and their inverses, worked by hand.

Implements the four AES round operations -- SubBytes, ShiftRows, MixColumns and
AddRoundKey -- plus their exact inverses, on the 4x4 byte *state* defined in
FIPS-197. The S-box is generated from its definition (multiplicative inverse in
GF(2^8) followed by an affine map) rather than pasted in as a table.

The tests check the transforms against the worked example in FIPS-197
Appendix B (round 1), and check that every inverse undoes its forward step.
Key expansion and the full 10-round cipher are left out to keep the file short;
see ``aes_cbc.py`` for real AES through a library.

Pure standard library.
"""


State = list[list[int]]
AES_BLOCK_BYTES = 16


def _gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo the AES polynomial 0x11B."""
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return product


def _gf_inverse(a: int) -> int:
    """Return the multiplicative inverse of ``a`` in GF(2^8); 0 maps to 0."""
    if a == 0:
        return 0
    result, base, exponent = 1, a, 254
    while exponent:
        if exponent & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        exponent >>= 1
    return result


def _affine_transform(b: int) -> int:
    """Apply the AES affine transformation to byte ``b``."""
    out = 0
    for i in range(8):
        bit = (
            ((b >> i) & 1)
            ^ ((b >> ((i + 4) % 8)) & 1)
            ^ ((b >> ((i + 5) % 8)) & 1)
            ^ ((b >> ((i + 6) % 8)) & 1)
            ^ ((b >> ((i + 7) % 8)) & 1)
            ^ ((0x63 >> i) & 1)
        )
        out |= bit << i
    return out


S_BOX = [_affine_transform(_gf_inverse(i)) for i in range(256)]
INV_S_BOX = [0] * 256
for _i, _v in enumerate(S_BOX):
    INV_S_BOX[_v] = _i


def text_to_state(text: str) -> State:
    """Load a 16-character ASCII block into a 4x4 state, column by column.

    FIPS-197 fills the state column-major: input byte ``i`` lands at
    ``state[i % 4][i // 4]``.

    Args:
        text: Exactly 16 ASCII characters representing one AES block.

    Returns:
        A 4x4 list of lists of integer byte values, indexed ``state[row][col]``.

    Raises:
        ValueError: If ``text`` is not exactly 16 ASCII characters.
    """
    data = text.encode("ascii")
    if len(data) != AES_BLOCK_BYTES:
        raise ValueError("a single AES state requires exactly 16 ASCII characters")
    return [[data[row + 4 * col] for col in range(4)] for row in range(4)]


def sub_bytes(state: State) -> State:
    """Apply the AES S-box substitution to each byte of ``state``."""
    return [[S_BOX[byte] for byte in row] for row in state]


def inverse_sub_bytes(state: State) -> State:
    """Apply the inverse AES S-box substitution to each byte of ``state``."""
    return [[INV_S_BOX[byte] for byte in row] for row in state]


def shift_rows(state: State) -> State:
    """Cyclically shift row ``r`` of the state left by ``r`` positions."""
    return [state[r][r:] + state[r][:r] for r in range(4)]


def inverse_shift_rows(state: State) -> State:
    """Cyclically shift row ``r`` of the state right by ``r`` positions."""
    return [state[r] if r == 0 else state[r][-r:] + state[r][:-r] for r in range(4)]


def _mix_column(column: list[int], factors: list[list[int]]) -> list[int]:
    """Multiply a 4-byte column by a 4x4 matrix over GF(2^8)."""
    return [
        _gf_mul(factors[i][0], column[0])
        ^ _gf_mul(factors[i][1], column[1])
        ^ _gf_mul(factors[i][2], column[2])
        ^ _gf_mul(factors[i][3], column[3])
        for i in range(4)
    ]


_MIX_COLUMNS_MATRIX = [
    [0x02, 0x03, 0x01, 0x01],
    [0x01, 0x02, 0x03, 0x01],
    [0x01, 0x01, 0x02, 0x03],
    [0x03, 0x01, 0x01, 0x02],
]
_INV_MIX_COLUMNS_MATRIX = [
    [0x0E, 0x0B, 0x0D, 0x09],
    [0x09, 0x0E, 0x0B, 0x0D],
    [0x0D, 0x09, 0x0E, 0x0B],
    [0x0B, 0x0D, 0x09, 0x0E],
]


def mix_columns(state: State) -> State:
    """Apply the AES MixColumns transformation to each column of ``state``."""
    out: State = [[0] * 4 for _ in range(4)]
    for c in range(4):
        column = [state[r][c] for r in range(4)]
        new_column = _mix_column(column, _MIX_COLUMNS_MATRIX)
        for r in range(4):
            out[r][c] = new_column[r]
    return out


def inverse_mix_columns(state: State) -> State:
    """Apply the inverse AES MixColumns transformation to each column."""
    out: State = [[0] * 4 for _ in range(4)]
    for c in range(4):
        column = [state[r][c] for r in range(4)]
        new_column = _mix_column(column, _INV_MIX_COLUMNS_MATRIX)
        for r in range(4):
            out[r][c] = new_column[r]
    return out


def add_round_key(state: State, key: State) -> State:
    """XOR each byte of the state with the corresponding round-key byte."""
    return [
        [state[row][col] ^ key[row][col] for col in range(4)]
        for row in range(4)
    ]


def forward_round(state: State, key: State) -> State:
    """Apply one AES forward round: SubBytes, ShiftRows, MixColumns, AddRoundKey."""
    state = sub_bytes(state)
    state = shift_rows(state)
    state = mix_columns(state)
    state = add_round_key(state, key)
    return state


def inverse_round(state: State, key: State) -> State:
    """Invert one AES round: AddRoundKey, InvMixColumns, InvShiftRows, InvSubBytes."""
    state = add_round_key(state, key)
    state = inverse_mix_columns(state)
    state = inverse_shift_rows(state)
    state = inverse_sub_bytes(state)
    return state


def _hex_state(rows: list[str]) -> State:
    """Parse four rows of space-separated hex bytes into a state."""
    return [[int(byte, 16) for byte in row.split()] for row in rows]


def format_state(state: State) -> str:
    """Return ``state`` as four lines of hex bytes, as printed in FIPS-197."""
    return "\n".join(" ".join(f"{byte:02x}" for byte in row) for row in state)


# FIPS-197 Appendix B, round 1: start-of-round state, round key and the
# expected state after each step.
FIPS_ROUND1_START = _hex_state(["19 a0 9a e9", "3d f4 c6 f8", "e3 e2 8d 48", "be 2b 2a 08"])
FIPS_ROUND1_KEY = _hex_state(["a0 88 23 2a", "fa 54 a3 6c", "fe 2c 39 76", "17 b1 39 05"])
FIPS_AFTER_SUB_BYTES = _hex_state(["d4 e0 b8 1e", "27 bf b4 41", "11 98 5d 52", "ae f1 e5 30"])
FIPS_AFTER_SHIFT_ROWS = _hex_state(["d4 e0 b8 1e", "bf b4 41 27", "5d 52 11 98", "30 ae f1 e5"])
FIPS_AFTER_MIX_COLUMNS = _hex_state(["04 e0 48 28", "66 cb f8 06", "81 19 d3 26", "e5 9a 7a 4c"])
FIPS_ROUND1_END = _hex_state(["a4 68 6b 02", "9c 9f 5b 6a", "7f 35 ea 50", "f2 2b 43 49"])


def run_tests() -> None:
    """Check against FIPS-197 and verify every inverse undoes its forward step."""
    assert S_BOX[0x00] == 0x63, "S-box[0x00] should be 0x63"
    assert S_BOX[0x10] == 0xCA, "S-box[0x10] should be 0xCA"
    assert sorted(S_BOX) == list(range(256)), "S-box must be a permutation"
    assert all(INV_S_BOX[S_BOX[b]] == b for b in range(256))

    # Known-answer test: FIPS-197 Appendix B, round 1.
    state = sub_bytes(FIPS_ROUND1_START)
    assert state == FIPS_AFTER_SUB_BYTES, "SubBytes disagrees with FIPS-197"
    state = shift_rows(state)
    assert state == FIPS_AFTER_SHIFT_ROWS, "ShiftRows disagrees with FIPS-197"
    state = mix_columns(state)
    assert state == FIPS_AFTER_MIX_COLUMNS, "MixColumns disagrees with FIPS-197"
    state = add_round_key(state, FIPS_ROUND1_KEY)
    assert state == FIPS_ROUND1_END, "AddRoundKey disagrees with FIPS-197"
    assert forward_round(FIPS_ROUND1_START, FIPS_ROUND1_KEY) == FIPS_ROUND1_END

    # Every inverse undoes its forward step.
    s = FIPS_ROUND1_START
    assert inverse_sub_bytes(sub_bytes(s)) == s, "SubBytes round-trip failed"
    assert inverse_shift_rows(shift_rows(s)) == s, "ShiftRows round-trip failed"
    assert inverse_mix_columns(mix_columns(s)) == s, "MixColumns round-trip failed"
    assert inverse_round(FIPS_ROUND1_END, FIPS_ROUND1_KEY) == s, "round inverse failed"

    # Column-major loading, as in FIPS-197 section 3.4.
    loaded = text_to_state("ABCDEFGHIJKLMNOP")
    assert loaded[0] == [ord("A"), ord("E"), ord("I"), ord("M")]
    try:
        text_to_state("too short")
        raise AssertionError("text_to_state should reject non-16-byte input")
    except ValueError:
        pass

    print("All AES inverse-step tests passed.")


if __name__ == "__main__":
    print("FIPS-197 Appendix B, round 1\n")
    print(f"Start of round:\n{format_state(FIPS_ROUND1_START)}\n")
    state = sub_bytes(FIPS_ROUND1_START)
    print(f"After SubBytes:\n{format_state(state)}\n")
    state = shift_rows(state)
    print(f"After ShiftRows:\n{format_state(state)}\n")
    state = mix_columns(state)
    print(f"After MixColumns:\n{format_state(state)}\n")
    state = add_round_key(state, FIPS_ROUND1_KEY)
    print(f"After AddRoundKey:\n{format_state(state)}\n")
    recovered = inverse_round(state, FIPS_ROUND1_KEY)
    print(f"Inverse round recovers the start state: {recovered == FIPS_ROUND1_START}\n")
    run_tests()
