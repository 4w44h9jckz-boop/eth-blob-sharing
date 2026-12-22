"""Canonical placement: where each of a block's items lands.

Items take the block's order: transactions in block order, each transaction's items in its own
order. Item k goes to item blob k // 64, cell k % 64. The cells after the last item are zero.

An item's position k depends only on the items of the transactions before it, so a reader can find it
from those alone. Item blobs follow the block's whole blobs in the blob list the consensus layer commits
to, so an item blob's row there also depends on the whole blobs of later transactions.
"""

from dataclasses import dataclass, field

from .commitment import item_versioned_hash
from .constants import CELLS_PER_BLOB
from .encoding import ZERO_CELL, field_elements_to_bytes, item_to_cell
from .frames import item_frame


@dataclass
class Transaction:
    """The parts of an EIP-8141 frame transaction that blob items touch, with its wrapper's items."""

    blob_count: int = 0  # len(blob_versioned_hashes)
    items: list = field(default_factory=list)  # the wrapper's items, in the order of items(tx)
    item_frame_sizes: tuple = ()  # how many hashes each item frame lists; () is one frame for all

    def item_frames(self) -> list:
        """The transaction's item frames, listing its items' versioned hashes."""
        if not self.items:
            return []
        sizes = self.item_frame_sizes or (len(self.items),)
        if sum(sizes) != len(self.items) or not all(n > 0 for n in sizes):
            raise ValueError("item frame sizes must be positive and sum to the item count")
        hashes = [item_versioned_hash(item) for item in self.items]
        frames, start = [], 0
        for n in sizes:
            frames.append(item_frame(hashes[start : start + n]))
            start += n
        return frames


@dataclass(frozen=True)
class Placement:
    item_index: int  # k, the position in the block's item order
    item_blob_index: int  # k // 64, the position among the block's item blobs
    cell_index: int  # k % 64


def item_blob_count(item_count: int) -> int:
    return -(-item_count // CELLS_PER_BLOB)


def block_items(transactions: list) -> list:
    return [item for tx in transactions for item in tx.items]


def whole_blob_count(transactions: list) -> int:
    return sum(tx.blob_count for tx in transactions)


def place_items(item_count: int) -> list:
    return [Placement(k, k // CELLS_PER_BLOB, k % CELLS_PER_BLOB) for k in range(item_count)]


def item_placement(transactions: list, tx_index: int, item_index_in_tx: int) -> Placement:
    """Where item `item_index_in_tx` of transaction `tx_index` lands: it reads only earlier transactions."""
    k = sum(len(tx.items) for tx in transactions[:tx_index]) + item_index_in_tx
    return Placement(k, k // CELLS_PER_BLOB, k % CELLS_PER_BLOB)


def blob_row(whole_blobs: int, placement: Placement) -> int:
    """The item blob's position in the consensus layer's blob list: whole blobs first."""
    return whole_blobs + placement.item_blob_index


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

