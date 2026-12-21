"""The 80-ciphertext block used by the tests, the vectors and the worked example.

80 senders each send one ERC-8441 payment in the item form, one item per transaction. Item 0 carries
the real ciphertext of pq-stealth-scheme5-public's V5-14 opening (fixtures/erc8441-opening.json).
Items 1 to 79 carry stand-ins of the same length,
SHAKE256("blob-items test vectors: stand-in ciphertext" || u16be(i), 1568): packing never reads them.
"""

import hashlib
import json
from functools import lru_cache
from pathlib import Path

from .commitment import compute_item_commitment, kzg_to_versioned_hash
from .packing import Transaction, block_items, build_item_blobs, whole_blob_count
from .placement import (
    aggregate_placement_proofs,
    compute_item_blob_commitments_and_cell_proofs,
    compute_item_degree_proof,
)
from .stealth import CIPHERTEXT_BYTES, ciphertext_to_item

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "erc8441-opening.json"
STAND_IN_LABEL = b"blob-items test vectors: stand-in ciphertext"
PAYMENTS = 80


def fixture() -> dict:
    return json.loads(FIXTURE.read_text())


def stand_in_ciphertext(i: int) -> bytes:
    return hashlib.shake_256(STAND_IN_LABEL + i.to_bytes(2, "big")).digest(CIPHERTEXT_BYTES)


def ciphertexts() -> list:
    return [bytes.fromhex(fixture()["ct"])] + [stand_in_ciphertext(i) for i in range(1, PAYMENTS)]


@lru_cache(maxsize=None)
def eighty_payment_block() -> dict:
    cts = ciphertexts()
    transactions = [Transaction(blob_count=0, items=[ciphertext_to_item(ct)]) for ct in cts]
    items = block_items(transactions)
    item_commitments = [compute_item_commitment(item) for item in items]
    item_blobs = build_item_blobs(items)
    blob_commitments, cell_proofs = compute_item_blob_commitments_and_cell_proofs(item_blobs)
    proofs = aggregate_placement_proofs(blob_commitments, item_commitments, cell_proofs)
    degree_proof = compute_item_degree_proof(blob_commitments, item_commitments, items)
    return {
        "ciphertexts": cts,
        "transactions": transactions,
        "whole_blobs": whole_blob_count(transactions),
        "items": items,
        "item_commitments": item_commitments,
        "item_versioned_hashes": [kzg_to_versioned_hash(c) for c in item_commitments],
        "item_blobs": item_blobs,
        "item_blob_commitments": blob_commitments,
        "cell_proofs": cell_proofs,
        "placement_proofs": proofs,
        "degree_proof": degree_proof,
    }
