"""The BLS12-381 scalar field, its roots of unity, and the coset of each cell.

The cell layout follows consensus-specs Fulu `coset_for_cell`: the extended blob's 8,192 evaluation
points are the 8,192th roots of unity in bit-reversed order, and cell `j` is points [64j, 64j + 64).
"""

from functools import lru_cache

from .constants import (
    BLS_MODULUS,
    FIELD_ELEMENTS_PER_CELL,
    FIELD_ELEMENTS_PER_EXT_BLOB,
    PRIMITIVE_ROOT_OF_UNITY,
)


def inv(x: int) -> int:
    if x % BLS_MODULUS == 0:
        raise ZeroDivisionError("no inverse of zero")
    return pow(x, BLS_MODULUS - 2, BLS_MODULUS)


def reverse_bits(n: int, order: int) -> int:
    """Reverse the low log2(order) bits of n, as consensus-specs `reverse_bits`."""
    bits = order.bit_length() - 1
    return int(format(n, f"0{bits}b")[::-1], 2) if bits else 0


def bit_reversal_permutation(seq: list) -> list:
    return [seq[reverse_bits(i, len(seq))] for i in range(len(seq))]


@lru_cache(maxsize=None)
def roots_of_unity(order: int) -> tuple:
    """consensus-specs `compute_roots_of_unity`: powers of a primitive `order`th root, natural order."""
    if (BLS_MODULUS - 1) % order:
        raise ValueError("no root of unity of this order")
    w = pow(PRIMITIVE_ROOT_OF_UNITY, (BLS_MODULUS - 1) // order, BLS_MODULUS)
    out = [1]
    for _ in range(order - 1):
        out.append(out[-1] * w % BLS_MODULUS)
    return tuple(out)


@lru_cache(maxsize=None)
def _ext_roots_brp() -> tuple:
    return tuple(bit_reversal_permutation(list(roots_of_unity(FIELD_ELEMENTS_PER_EXT_BLOB))))


@lru_cache(maxsize=None)
def coset_for_cell(cell_index: int) -> tuple:
    """The 64 evaluation points of cell `cell_index`, as consensus-specs `coset_for_cell`."""
    if not 0 <= cell_index < FIELD_ELEMENTS_PER_EXT_BLOB // FIELD_ELEMENTS_PER_CELL:
        raise ValueError("cell index out of range")
    start = FIELD_ELEMENTS_PER_CELL * cell_index
    return _ext_roots_brp()[start : start + FIELD_ELEMENTS_PER_CELL]


def coset_shift(cell_index: int) -> int:
    """`h_j`: cell j's coset is h_j times the 64th roots of unity, and its first point is h_j."""
    return coset_for_cell(cell_index)[0]


def vanishing_constant(cell_index: int) -> int:
    """`h_j^64`, so that the cell's vanishing polynomial is Z_j(x) = x^64 - h_j^64."""
    return pow(coset_shift(cell_index), FIELD_ELEMENTS_PER_CELL, BLS_MODULUS)


def fft(values: list, roots: tuple) -> list:
    """Evaluate the polynomial with coefficients `values` at `roots` (natural order, length a power of 2)."""
    n = len(values)
    if n == 1:
        return list(values)
    even = fft(values[0::2], roots[0::2])
    odd = fft(values[1::2], roots[0::2])
    out = [0] * n
    for i in range(n // 2):
        t = odd[i] * roots[i] % BLS_MODULUS
        out[i] = (even[i] + t) % BLS_MODULUS
        out[i + n // 2] = (even[i] - t) % BLS_MODULUS
    return out


def inverse_fft(values: list, roots: tuple) -> list:
    """Coefficients of the polynomial taking `values` at `roots` (natural order)."""
    n = len(values)
    inverse_roots = (roots[0],) + tuple(reversed(roots[1:]))
    n_inv = inv(n)
    return [v * n_inv % BLS_MODULUS for v in fft(values, inverse_roots)]


def evaluate(coefficients: list, x: int) -> int:
    acc = 0
    for c in reversed(coefficients):
        acc = (acc * x + c) % BLS_MODULUS
    return acc
