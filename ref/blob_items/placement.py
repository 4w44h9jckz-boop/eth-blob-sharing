"""The placement check: the item blobs hold the block's items, each in its canonical cell.

For item blob b and cell index j, the cell's interpolant must be the polynomial of item 64b + j, or
zero after the last item. Since the item commitment K is the commitment to that polynomial, the
cell-proof equation of EIP-7594 holds with K in place of the interpolant's commitment:

    e(C_b - K, [1]_2) == e(proof_bj, [tau^64 - h_j^64]_2)

The builder combines the 64 cells of each index j across item blobs with powers of a Fiat-Shamir
challenge r, so a block carries 64 proofs whatever its item count. Each is a sum of the item blobs'
own cell proofs. A node checks all 64 with a second challenge s and two pairings, with no blob data.
"""

import hashlib

import ckzg

from .constants import (
    BLS_MODULUS,
    CELLS_PER_BLOB,
    G1_POINT_AT_INFINITY,
    PLACEMENT_BATCH_DOMAIN,
    PLACEMENT_CHALLENGE_DOMAIN,
)
from .field import vanishing_constant
from .encoding import field_elements_to_bytes, item_to_cell
from .kzg import (
    ckzg_setup,
    g1_from_bytes,
    g1_lincomb,
    g1_to_bytes,
    g2_generator,
    g2_tau_pow_64,
    pairing_check,
)
from .packing import item_blob_count


def hash_to_bls_field(data: bytes) -> int:
    """consensus-specs Deneb `hash_to_bls_field`."""
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % BLS_MODULUS


def compute_placement_challenge(item_blob_commitments: list, item_commitments: list) -> int:
    data = (
        PLACEMENT_CHALLENGE_DOMAIN
        + len(item_commitments).to_bytes(8, "big")
        + b"".join(item_blob_commitments)
        + b"".join(item_commitments)
    )
    return hash_to_bls_field(data)


def compute_placement_batch_challenge(r: int, proofs: list) -> int:
    return hash_to_bls_field(PLACEMENT_BATCH_DOMAIN + r.to_bytes(32, "big") + b"".join(proofs))


def _powers(x: int, n: int) -> list:
    out, acc = [], 1
    for _ in range(n):
        out.append(acc)
        acc = acc * x % BLS_MODULUS
    return out


def compute_item_blob_commitments_and_cell_proofs(item_blobs: list) -> tuple:
    """What a builder computes anyway for EIP-7594: each item blob's commitment and its cell proofs."""
    setup = ckzg_setup()
    commitments, proofs = [], []
    for blob in item_blobs:
        commitments.append(ckzg.blob_to_kzg_commitment(blob, setup))
        _, cell_proofs = ckzg.compute_cells_and_kzg_proofs(blob, setup)
        proofs.append(list(cell_proofs))
    return commitments, proofs


def aggregate_placement_proofs(item_blob_commitments: list, item_commitments: list, cell_proofs: list) -> list:
    """The builder's 64 placement proofs: proof_j = sum_b r^b * cell_proof[b][j]."""
    r = compute_placement_challenge(item_blob_commitments, item_commitments)
    weights = _powers(r, len(item_blob_commitments))
    out = []
    for j in range(CELLS_PER_BLOB):
        points = [g1_from_bytes(cell_proofs[b][j]) for b in range(len(item_blob_commitments))]
        out.append(g1_to_bytes(g1_lincomb(points, weights)))
    return out


def verify_item_placement(item_blob_commitments: list, item_commitments: list, proofs: list) -> bool:
    """What every node runs, sampling or not: no blob data, two pairings.

    For each j, with X_j = sum_b r^b (C_b - K_{64b+j}) and K = 0 past the last item:
        e(X_j, [1]_2) == e(P_j, [tau^64]_2 - h_j^64 [1]_2)
    and the 64 equations are combined with powers of s:
        e(sum_j s^j (X_j + h_j^64 P_j), [1]_2) == e(sum_j s^j P_j, [tau^64]_2)
    """
    n_items = len(item_commitments)
    n_blobs = len(item_blob_commitments)
    if n_items == 0:
        return n_blobs == 0 and len(proofs) == 0
    if n_blobs != item_blob_count(n_items) or len(proofs) != CELLS_PER_BLOB:
        return False
    try:
        blob_points = [g1_from_bytes(c) for c in item_blob_commitments]
        item_points = [g1_from_bytes(c) for c in item_commitments]
        proof_points = [g1_from_bytes(p) for p in proofs]
    except Exception:
        return False

    r = compute_placement_challenge(item_blob_commitments, item_commitments)
    s = compute_placement_batch_challenge(r, proofs)
    r_pows = _powers(r, n_blobs)
    s_pows = _powers(s, CELLS_PER_BLOB)
    s_sum = sum(s_pows) % BLS_MODULUS

    lhs_points, lhs_scalars = [], []
    for b, point in enumerate(blob_points):  # every item blob has all 64 cells
        lhs_points.append(point)
        lhs_scalars.append(r_pows[b] * s_sum % BLS_MODULUS)
    for k, point in enumerate(item_points):
        b, j = divmod(k, CELLS_PER_BLOB)
        lhs_points.append(point)
        lhs_scalars.append(-r_pows[b] * s_pows[j] % BLS_MODULUS)
    for j, point in enumerate(proof_points):
        lhs_points.append(point)
        lhs_scalars.append(s_pows[j] * vanishing_constant(j) % BLS_MODULUS)
    lhs = g1_lincomb(lhs_points, lhs_scalars)
    rhs = g1_lincomb(proof_points, s_pows)
    return pairing_check(lhs, g2_generator(), rhs, g2_tau_pow_64())


def verify_cell_as_custodian(
    blob_commitment: bytes, item_commitment: bytes, cell_index: int, cell: bytes, cell_proof: bytes
) -> bool:
    """A node that holds the cell checks it with c-kzg's existing function, twice over the same bytes:
    against the blob commitment with the cell's proof, and against the item commitment with the
    identity point as proof, since the item's polynomial is the cell's interpolant."""
    setup = ckzg_setup()
    return ckzg.verify_cell_kzg_proof_batch(
        [blob_commitment, item_commitment],
        [cell_index, cell_index],
        [cell, cell],
        [cell_proof, G1_POINT_AT_INFINITY],
        setup,
    )


def expected_item_blob(items: list, blob_position: int) -> bytes:
    """A full-data holder's check: rebuild an item blob from the items and compare bytes."""
    cells = []
    for j in range(CELLS_PER_BLOB):
        k = blob_position * CELLS_PER_BLOB + j
        cells.append(item_to_cell(items[k], j) if k < len(items) else [0] * CELLS_PER_BLOB)
    return b"".join(field_elements_to_bytes(c) for c in cells)

