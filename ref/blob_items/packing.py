"""Canonical placement: where each of a block's items lands.

Items take the block's order: transactions in block order, each transaction's items in its own
order. Item k goes to item blob k // 64, cell k % 64. Item blobs follow the block's whole blobs in
the block's blob list. The cells after the last item are zero.
"""

from dataclasses import dataclass, field

from .constants import CELLS_PER_BLOB
from .encoding import ZERO_CELL, field_elements_to_bytes, item_to_cell


@dataclass
class Transaction:
    """The parts of an EIP-8141 frame transaction that blob items touch."""

    blob_count: int = 0  # len(blob_versioned_hashes)
    items: list = field(default_factory=list)  # the item data, in the order of item_versioned_hashes


@dataclass(frozen=True)
class Placement:
    item_index: int  # position in the block's item order
    blob_index: int  # position in the block's blob list: whole blobs first, then item blobs
    cell_index: int


def item_blob_count(item_count: int) -> int:
    return -(-item_count // CELLS_PER_BLOB)


def block_items(transactions: list) -> list:
    return [item for tx in transactions for item in tx.items]


def whole_blob_count(transactions: list) -> int:
    return sum(tx.blob_count for tx in transactions)


def place_items(whole_blobs: int, item_count: int) -> list:
    return [
        Placement(k, whole_blobs + k // CELLS_PER_BLOB, k % CELLS_PER_BLOB)
        for k in range(item_count)
    ]


def item_placement(transactions: list, tx_index: int, item_index_in_tx: int) -> Placement:
    """The placement an instruction reads during execution: fixed by the block, not by execution."""
    before = sum(len(tx.items) for tx in transactions[:tx_index])
    k = before + item_index_in_tx
    whole = whole_blob_count(transactions)
    return Placement(k, whole + k // CELLS_PER_BLOB, k % CELLS_PER_BLOB)


def build_item_blobs(items: list) -> list:
    """The item blobs a builder assembles, as bytes."""
    blobs = []
    for b in range(item_blob_count(len(items))):
        cells = []
        for j in range(CELLS_PER_BLOB):
            k = b * CELLS_PER_BLOB + j
            cells.append(item_to_cell(items[k], j) if k < len(items) else ZERO_CELL)
        blobs.append(b"".join(field_elements_to_bytes(c) for c in cells))
    return blobs

