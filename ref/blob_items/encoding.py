"""Items and their encoding into cells.

An item is 64 field elements: the values of a polynomial Q of degree below 64 on cell 0's coset,
i.e., the values it has when placed in cell 0. Placed in cell j, the cell holds Q's values on cell j's
coset. Every cell an item can land in then has Q as its interpolant, which is what lets the item's
commitment stand in for the cell's interpolant in the cell-proof equation.
"""

from .constants import (
    BLS_MODULUS,
    BYTES_PER_FIELD_ELEMENT,
    CELLS_PER_BLOB,
    FIELD_ELEMENTS_PER_BLOB,
    FIELD_ELEMENTS_PER_ITEM,
    USABLE_BYTES_PER_FIELD_ELEMENT,
    USABLE_BYTES_PER_ITEM,
)
from .field import (
    bit_reversal_permutation,
    coset_shift,
    fft,
    inv,
    inverse_fft,
    roots_of_unity,
)

Item = list  # 64 ints, each below BLS_MODULUS


def check_item(item: Item) -> None:
    if len(item) != FIELD_ELEMENTS_PER_ITEM:
        raise ValueError(f"an item is {FIELD_ELEMENTS_PER_ITEM} field elements, got {len(item)}")
    for v in item:
        if not 0 <= v < BLS_MODULUS:
            raise ValueError("field element not below BLS_MODULUS")


def field_elements_to_bytes(values: list) -> bytes:
    return b"".join(v.to_bytes(BYTES_PER_FIELD_ELEMENT, "big") for v in values)


def bytes_to_field_elements(data: bytes) -> list:
    if len(data) % BYTES_PER_FIELD_ELEMENT:
        raise ValueError("not a whole number of field elements")
    out = []
    for i in range(0, len(data), BYTES_PER_FIELD_ELEMENT):
        v = int.from_bytes(data[i : i + BYTES_PER_FIELD_ELEMENT], "big")
        if v >= BLS_MODULUS:
            raise ValueError("field element not below BLS_MODULUS")
        out.append(v)
    return out


# Application convention: 31 bytes per field element in bytes 1..31, byte 0 zero, zero tail.


def bytes_to_item(data: bytes) -> Item:
    if len(data) > USABLE_BYTES_PER_ITEM:
        raise ValueError(f"at most {USABLE_BYTES_PER_ITEM} bytes fit one item")
    padded = data + bytes(USABLE_BYTES_PER_ITEM - len(data))
    return [
        int.from_bytes(padded[i : i + USABLE_BYTES_PER_FIELD_ELEMENT], "big")
        for i in range(0, USABLE_BYTES_PER_ITEM, USABLE_BYTES_PER_FIELD_ELEMENT)
    ]


def item_to_bytes(item: Item, length: int) -> bytes:
    check_item(item)
    out = b""
    for v in item:
        if v >> (8 * USABLE_BYTES_PER_FIELD_ELEMENT):
            raise ValueError("byte 0 of a field element is not zero")
        out += v.to_bytes(USABLE_BYTES_PER_FIELD_ELEMENT, "big")
    return out[:length]


# Protocol: the item's polynomial, and the item in any cell.


def _roots64() -> tuple:
    return roots_of_unity(FIELD_ELEMENTS_PER_ITEM)


def coefficients_from_cell(values: list, cell_index: int) -> list:
    """Coefficients of the polynomial of degree below 64 that takes `values` on cell `cell_index`'s coset.

    Point m of the coset is h * w^brp(m), with w a primitive 64th root of unity, so the values in
    natural order of w^t are the bit-reversed `values`, and those are the evaluations of Q(h x).
    """
    h = coset_shift(cell_index)
    shifted = inverse_fft(bit_reversal_permutation(list(values)), _roots64())  # coefficients of Q(h x)
    h_inv = inv(h)
    out, scale = [], 1
    for d in shifted:
        out.append(d * scale % BLS_MODULUS)
        scale = scale * h_inv % BLS_MODULUS
    return out


def cell_from_coefficients(coefficients: list, cell_index: int) -> list:
    """The values of the polynomial on cell `cell_index`'s coset, in the cell's order."""
    h = coset_shift(cell_index)
    scaled, scale = [], 1
    for c in coefficients:
        scaled.append(c * scale % BLS_MODULUS)
        scale = scale * h % BLS_MODULUS
    return bit_reversal_permutation(fft(scaled, _roots64()))


def item_coefficients(item: Item) -> list:
    check_item(item)
    return coefficients_from_cell(item, 0)


def item_to_cell(item: Item, cell_index: int) -> list:
    """The 64 field elements that cell `cell_index` holds when the item is placed there."""
    return cell_from_coefficients(item_coefficients(item), cell_index)


def cell_to_item(cell_values: list, cell_index: int) -> Item:
    """Read an item back from the cell it was placed in."""
    return cell_from_coefficients(coefficients_from_cell(cell_values, cell_index), 0)


def item_replica_blob(item: Item) -> bytes:
    """The blob whose polynomial is the item's: every cell holds the item, each on its own coset.

    Its KZG commitment is the item commitment, so a sender can compute the commitment with any
    EIP-4844 library's `blob_to_kzg_commitment`.
    """
    coefficients = item_coefficients(item) + [0] * (FIELD_ELEMENTS_PER_BLOB - FIELD_ELEMENTS_PER_ITEM)
    evaluations = bit_reversal_permutation(fft(coefficients, roots_of_unity(FIELD_ELEMENTS_PER_BLOB)))
    return field_elements_to_bytes(evaluations)


ZERO_CELL = [0] * FIELD_ELEMENTS_PER_ITEM
if CELLS_PER_BLOB * FIELD_ELEMENTS_PER_ITEM != FIELD_ELEMENTS_PER_BLOB:
    raise RuntimeError("an item blob must be 64 cells of one item each")
