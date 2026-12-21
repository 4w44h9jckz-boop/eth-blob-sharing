"""Blob gas and fees with items.

A transaction pays GAS_PER_ITEM blob gas per item at the blob base fee. A block's blob_gas_used counts
paid blob gas, so the unused tail of the last item blob is neither paid nor counted. The per-block
maximum counts rows: whole blobs plus item blobs.
"""

from .constants import (
    BLOB_BASE_COST,
    CELLS_PER_BLOB,
    FIELD_ELEMENTS_PER_BLOB,
    FLOOR_GAS_PER_BYTE,
    GAS_PER_BLOB,
    GAS_PER_ITEM,
    ITEM_DATA_BYTES,
    MAX_ITEMS_PER_TRANSACTION,
    STANDARD_TOKEN_COST,
)
from .packing import item_blob_count


def transaction_blob_gas(blob_count: int, item_count: int) -> int:
    if item_count > MAX_ITEMS_PER_TRANSACTION:
        raise ValueError("too many items in one transaction")
    return blob_count * GAS_PER_BLOB + item_count * GAS_PER_ITEM


def block_blob_gas_used(whole_blobs: int, items: int) -> int:
    return whole_blobs * GAS_PER_BLOB + items * GAS_PER_ITEM


def block_rows(whole_blobs: int, items: int) -> int:
    return whole_blobs + item_blob_count(items)


def block_fits(whole_blobs: int, items: int, max_blobs_per_block: int) -> bool:
    return block_rows(whole_blobs, items) <= max_blobs_per_block


def unpaid_padding_cells(items: int) -> int:
    return item_blob_count(items) * CELLS_PER_BLOB - items


def required_max_fee(max_gas: int, base_fee_per_gas: int, blob_count: int, item_count: int, blob_base_fee: int) -> int:
    """EIP-8141's `required_max_fee`, with items' blob gas added to the blob term."""
    return max_gas * base_fee_per_gas + transaction_blob_gas(blob_count, item_count) * blob_base_fee


def item_intrinsic_gas(item_count: int) -> tuple:
    """The execution gas for the bytes each item adds to history, priced as non-zero frame data:
    (standard, floor), i.e. 4 tokens per byte at STANDARD_TOKEN_COST, and FLOOR_GAS_PER_BYTE."""
    standard = item_count * ITEM_DATA_BYTES * 4 * STANDARD_TOKEN_COST
    floor = item_count * ITEM_DATA_BYTES * FLOOR_GAS_PER_BYTE
    return standard, floor


def field_element_range_blob_gas(field_elements: int) -> int:
    """Blob gas if blob space were sold by the field element, for comparison only."""
    assert (field_elements * GAS_PER_BLOB) % FIELD_ELEMENTS_PER_BLOB == 0
    return field_elements * GAS_PER_BLOB // FIELD_ELEMENTS_PER_BLOB


def reserve_price_in_base_fee_units(blob_gas: int) -> float:
    """At the EIP-7918 reserve, GAS_PER_BLOB * blob_base_fee == BLOB_BASE_COST * base_fee, so
    `blob_gas` costs blob_gas * BLOB_BASE_COST / GAS_PER_BLOB units of the execution base fee.
    An estimate: the reserve bounds the blob base fee from below over time, it does not set it."""
    return blob_gas * BLOB_BASE_COST / GAS_PER_BLOB
