"""Generate the blob-items test vectors into vectors/, one JSON file per vector and a manifest.

Each file is {"id", "claim", "given", "expect", "wrong"?}: the claim, its inputs, the expected output,
and where useful the wrong outputs it tells apart. Item data that is not in a file is derived from a
stated rule, so another implementation can rebuild it:

    synthetic item k:  bytes_to_item(SHAKE256("blob-items test vectors: item" || u16be(k), 1984))

    python3 gen_vectors.py           # write vectors/
    python3 gen_vectors.py --check   # regenerate and compare with vectors/
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ckzg  # noqa: E402

from blob_items import constants as K  # noqa: E402
from blob_items import encoding as E  # noqa: E402
from blob_items import frames as F  # noqa: E402
from blob_items import gas as G  # noqa: E402
from blob_items import packing as P  # noqa: E402
from blob_items import placement as PL  # noqa: E402
from blob_items import stealth as S  # noqa: E402
from blob_items.commitment import compute_item_commitment, kzg_to_versioned_hash  # noqa: E402
from blob_items.examples import STAND_IN_LABEL, eighty_payment_block, fixture  # noqa: E402
from blob_items.field import vanishing_constant  # noqa: E402
from blob_items.kzg import ckzg_setup, g1_from_bytes, g1_generator, g1_lincomb, g1_monomial, g1_to_bytes  # noqa: E402

OUT = HERE / "vectors"
ITEM_LABEL = b"blob-items test vectors: item"


def synthetic_item(k: int) -> list:
    return E.bytes_to_item(hashlib.shake_256(ITEM_LABEL + k.to_bytes(2, "big")).digest(K.USABLE_BYTES_PER_ITEM))


def hx(b: bytes) -> str:
    return b.hex()


def fe_hex(values: list) -> str:
    return E.field_elements_to_bytes(values).hex()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def block_case(transactions: list, data_items: list = None, padding_patch: tuple = None) -> dict:
    """Commitments, blobs and proofs for a block; `data_items` places other data than the
    transactions declare, and `padding_patch` = (blob, byte offset, value) writes into padding."""
    items = P.block_items(transactions)
    item_commitments = [compute_item_commitment(i) for i in items]
    blobs = P.build_item_blobs(data_items if data_items is not None else items)
    if padding_patch:
        b, off, v = padding_patch
        blob = bytearray(blobs[b])
        blob[off] = v
        blobs[b] = bytes(blob)
    blob_commitments, cell_proofs = PL.compute_item_blob_commitments_and_cell_proofs(blobs)
    proofs = PL.aggregate_placement_proofs(blob_commitments, item_commitments, cell_proofs)
    degree_proof = PL.compute_item_degree_proof(blob_commitments, item_commitments, items)
    return {
        "item_versioned_hashes": [hx(kzg_to_versioned_hash(c)) for c in item_commitments],
        "item_kzg_commitments": [hx(c) for c in item_commitments],
        "item_blob_sha256": [sha(b) for b in blobs],
        "item_blob_kzg_commitments": [hx(c) for c in blob_commitments],
        "placement_challenge_r": hex(PL.compute_placement_challenge(blob_commitments, item_commitments)),
        "placement_batch_challenge_s": hex(PL.compute_placement_batch_challenge(
            PL.compute_placement_challenge(blob_commitments, item_commitments), proofs)),
        "item_placement_proofs": [hx(p) for p in proofs],
        "item_degree_proof": hx(degree_proof),
        "placement_equation": PL.verify_placement_equation(blob_commitments, item_commitments, proofs),
        "degree_bound": PL.verify_degree_bound(blob_commitments, item_commitments, degree_proof),
        "valid": PL.verify_item_placement(blob_commitments, item_commitments, proofs, degree_proof),
    }


def vi01() -> dict:
    data = bytes(range(100))
    item = E.bytes_to_item(data)
    wrong = int.from_bytes(b"\xff" * 32, "big")
    return {
        "claim": "bytes to an item: 31 bytes in bytes 1 to 31 of each field element, byte 0 zero, then zero field elements",
        "given": {"data": hx(data)},
        "expect": {"item": fe_hex(item), "non_zero_field_elements": sum(1 for v in item if v)},
        "wrong": {
            "packing_32_bytes": "32 bytes per field element: data starting 0xff..ff gives " + hex(wrong) + ", above BLS_MODULUS",
            "above_modulus": wrong >= K.BLS_MODULUS,
        },
    }


def vi02() -> dict:
    ct_item = S.ciphertext_to_item(bytes.fromhex(fixture()["ct"]))
    item = synthetic_item(0)
    rows = {}
    for name, it in (("synthetic_item_0", item), ("erc8441_ciphertext", ct_item)):
        c = compute_item_commitment(it)
        zero_padded = E.field_elements_to_bytes(it) + bytes(K.BYTES_PER_BLOB - K.BYTES_PER_CELL)
        rows[name] = {
            "item_sha256": sha(E.field_elements_to_bytes(it)),
            "item_kzg_commitment": hx(c),
            "item_versioned_hash": hx(kzg_to_versioned_hash(c)),
            "replica_blob_sha256": sha(E.item_replica_blob(it)),
            "wrong_zero_padded_blob_commitment": hx(ckzg.blob_to_kzg_commitment(zero_padded, ckzg_setup())),
        }
    return {
        "claim": "the item commitment is the KZG commitment to the item's polynomial of degree below 64, i.e. blob_to_kzg_commitment of its replica blob; its versioned hash is kzg_to_versioned_hash",
        "given": {"items": "synthetic item 0, and the ERC-8441 ciphertext of fixtures/erc8441-opening.json as an item"},
        "expect": rows,
        "wrong": {
            "zero_padded_blob": "the commitment of a blob holding the item verbatim in cell 0 and zeros elsewhere: it verifies only in cell 0",
            "hash": "sha256 of the item: a node without the cell cannot relate it to the blob commitment",
        },
    }


def vi03() -> dict:
    item = synthetic_item(1)
    return {
        "claim": "placed in cell j, an item is its polynomial's values on cell j's coset; cell 0 holds it verbatim, and reading cell j back gives the item",
        "given": {"item": fe_hex(item)},
        "expect": {f"cell_{j}": fe_hex(E.item_to_cell(item, j)) for j in (0, 1, 63)},
        "wrong": {"verbatim_in_cell_1": "the item's own values in cell 1: the cell's interpolant is then not the item's polynomial, and the placement check fails (test_rejects_verbatim_item)"},
    }


def small_block() -> list:
    k = iter(range(1000))
    return [
        P.Transaction(blob_count=1, items=[synthetic_item(next(k)) for _ in range(3)]),
        P.Transaction(blob_count=0, items=[synthetic_item(next(k)) for _ in range(64)], item_frame_sizes=(32, 32)),
        P.Transaction(blob_count=2, items=[synthetic_item(next(k)) for _ in range(3)], item_frame_sizes=(1, 2)),
    ]


def vi04() -> dict:
    txs = small_block()
    whole = P.whole_blob_count(txs)
    placements = P.place_items(len(P.block_items(txs)))
    return {
        "claim": "placement follows block order: items(tx) lists each transaction's items, in item frame order then data order; item k of the block goes to item blob k // 64, cell k % 64; item blobs follow the whole blobs in the consensus layer's blob list",
        "given": {"transactions": [{"blob_count": tx.blob_count, "items_per_item_frame": list(tx.item_frame_sizes or (len(tx.items),))} for tx in txs]},
        "expect": {
            "whole_blobs": whole,
            "item_blobs": len({p.item_blob_index for p in placements}),
            "placements_item_blob_cell": [[p.item_blob_index, p.cell_index] for p in placements],
            "blob_rows": [P.blob_row(whole, p) for p in placements],
            "first_item_of_each_transaction": [
                {"transaction": t, "k": pl.item_index, "item_blob_index": pl.item_blob_index, "cell_index": pl.cell_index}
                for t, pl in ((t, P.item_placement(txs, t, 0)) for t in range(len(txs)))
            ],
        },
        "wrong": {
            "restart_per_transaction": "each transaction's items starting in a fresh item blob: 3 item blobs here, not 2",
            "restart_per_frame": "each item frame's items starting in a fresh item blob: 5 item blobs here, not 2",
            "position_by_row": "a position counting whole blobs: it would change when a later transaction adds a whole blob",
        },
    }


def vi05() -> dict:
    case = block_case(small_block())
    assert case["valid"]
    return {
        "claim": "the builder's 64 aggregated proofs pass the placement check, with no blob data",
        "given": {"transactions": "VI-04's, with synthetic items 0 to 69 in block order"},
        "expect": case,
    }


def vi06() -> dict:
    txs = small_block()
    items = P.block_items(txs)
    moved = list(items)
    moved[3], moved[4] = moved[4], moved[3]
    case = block_case(txs, data_items=moved)
    assert not case["valid"]
    return {
        "claim": "a block whose item blob holds two items in each other's cells fails, though it holds the same items",
        "given": {"transactions": "VI-05's", "item_blobs": "built with items 3 and 4 exchanged"},
        "expect": case,
        "wrong": {"multiset_check": "a check that every item is somewhere in the item blobs would accept"},
    }


def vi07() -> dict:
    txs = small_block()
    case = block_case(txs, padding_patch=(1, 2048 * 10 + 31, 1))
    assert not case["valid"]
    return {
        "claim": "a padding cell after the last item must be zero",
        "given": {"transactions": "VI-05's", "item_blobs": "item blob 1 with byte 31 of cell 10 set to 0x01"},
        "expect": case,
    }


def vi08() -> dict:
    b = eighty_payment_block()
    assert PL.verify_item_placement(b["item_blob_commitments"], b["item_commitments"], b["placement_proofs"], b["degree_proof"])
    return {
        "claim": "80 ERC-8441 ciphertexts from 80 transactions fill 2 item blobs, 64 and 16 items, and pass the placement check",
        "given": {
            "ciphertext_0": "fixtures/erc8441-opening.json ct (pq-stealth-scheme5-public V5-14)",
            "ciphertexts_1_to_79": "SHAKE256(" + STAND_IN_LABEL.decode() + " || u16be(i), 1568)",
            "transactions": "80, each with one item and no blob",
        },
        "expect": {
            "item_versioned_hashes": [hx(v) for v in b["item_versioned_hashes"]],
            "item_kzg_commitments": [hx(c) for c in b["item_commitments"]],
            "item_blob_sha256": [sha(x) for x in b["item_blobs"]],
            "item_blob_kzg_commitments": [hx(c) for c in b["item_blob_commitments"]],
            "item_placement_proofs": [hx(p) for p in b["placement_proofs"]],
            "item_degree_proof": hx(b["degree_proof"]),
            "blob_gas_used": G.block_blob_gas_used(0, 80),
            "rows": G.block_rows(0, 80),
            "unpaid_padding_cells": G.unpaid_padding_cells(80),
            "valid": True,
        },
        "wrong": {
            "one_blob_each": "80 rows and 80 * 131,072 blob gas",
            "field_element_packing": "2 blobs as well (80 * 51 = 4,080 field elements fit one blob), at 80 * 1,632 blob gas, but placement not checkable without the data",
        },
    }


def vi09() -> dict:
    return {
        "claim": "blob gas: 2,048 per item; a block's blob_gas_used counts paid gas; rows count whole blobs and item blobs",
        "given": {"cases": [[0, 1], [0, 80], [2, 130], [19, 128], [19, 129]]},
        "expect": {
            "per_item": K.GAS_PER_ITEM,
            "per_51_field_elements_for_comparison": G.field_element_range_blob_gas(51),
            "per_blob": K.GAS_PER_BLOB,
            "blob_gas_used": [G.block_blob_gas_used(w, n) for w, n in ([0, 1], [0, 80], [2, 130], [19, 128], [19, 129])],
            "rows": [G.block_rows(w, n) for w, n in ([0, 1], [0, 80], [2, 130], [19, 128], [19, 129])],
            "fits_max_21": [G.block_fits(w, n, 21) for w, n in ([0, 1], [0, 80], [2, 130], [19, 128], [19, 129])],
            "item_commitment_gas_standard_floor": list(F.item_commitment_gas(1)),
        },
        "wrong": {"padding_counted": "counting the 48 padding cells of [0, 80] gives 262,144, which a builder could raise without paying"},
    }


def vi10() -> dict:
    b = eighty_payment_block()
    fx = fixture()
    epk = bytes.fromhex(fx["epk"])
    e = S.item_form(epk, b["item_versioned_hashes"][0])
    measured = json.loads((HERE / "measure" / "measured.json").read_text())
    return {
        "claim": "the item form of an ERC-8441 announcement is epk || item_versioned_hash, 65 bytes",
        "given": {"epk": hx(epk), "item_versioned_hash": hx(b["item_versioned_hashes"][0])},
        "expect": {
            "ephemeralPubKey": hx(e),
            "length": len(e),
            "announce_gas_prague_measured": {k: v["gas_used"] for k, v in measured["rows"].items()},
        },
        "wrong": {"blob_form": "ERC-BBBB's 67-byte epk || versioned_hash || u16be(index)", "calldata_form": "ERC-8441's 1,601-byte epk || ct"},
    }


def vi11() -> dict:
    """The degree-64 commitment of test_rejects_high_degree_commitment, on VI-05's block."""
    txs = small_block()
    items = P.block_items(txs)
    item_commitments = [compute_item_commitment(i) for i in items]
    a = 987654321
    k_bad = g1_to_bytes(g1_lincomb([g1_from_bytes(item_commitments[5]), g1_monomial(64)], [1, a]))
    commitments = list(item_commitments)
    commitments[5] = k_bad
    read_back = list(items)
    read_back[5] = [(v + a * vanishing_constant(5)) % K.BLS_MODULUS for v in items[5]]
    blobs = P.build_item_blobs(read_back)
    bc, cp = PL.compute_item_blob_commitments_and_cell_proofs(blobs)
    cp[0][5] = g1_to_bytes(g1_lincomb([g1_from_bytes(cp[0][5]), g1_generator()], [1, -a % K.BLS_MODULUS]))
    proofs = PL.aggregate_placement_proofs(bc, commitments, cp)
    degree = PL.compute_item_degree_proof(bc, commitments, read_back)
    case = {
        "item_kzg_commitment_5": hx(k_bad),
        "item_versioned_hash_5": hx(kzg_to_versioned_hash(k_bad)),
        "item_blob_kzg_commitments": [hx(c) for c in bc],
        "item_placement_proofs": [hx(p) for p in proofs],
        "item_degree_proof_from_read_back_items": hx(degree),
        "placement_equation": PL.verify_placement_equation(bc, commitments, proofs),
        "degree_bound": PL.verify_degree_bound(bc, commitments, degree),
        "valid": PL.verify_item_placement(bc, commitments, proofs, degree),
    }
    assert case["placement_equation"] and not case["degree_bound"] and not case["valid"]
    return {
        "claim": "an item commitment of degree 64 passes the placement equation and fails the degree check",
        "given": {
            "transactions": "VI-05's",
            "item_5": "commitment [Q_5(tau) + a tau^64]_1 with a = 987654321; cell 5 of item blob 0 holds Q_5 + a h_5^64 on coset 5; that cell's proof less a [1]_1",
        },
        "expect": case,
        "wrong": {"no_degree_check": "the block is accepted, and item 5 reads back as Q_5 + a h_j^64, which depends on its cell j"},
    }


def vi12() -> dict:
    vh = eighty_payment_block()["item_versioned_hashes"][0]
    one = S.payment_item_frame(vh)
    many = F.item_frame([vh] * 64)
    invalid = {
        "empty_data": F.Frame(mode=F.ITEM_FRAME_MODE),
        "data_not_multiple_of_32": F.Frame(mode=F.ITEM_FRAME_MODE, data=vh + b"\x01"),
        "version_not_0x01": F.Frame(mode=F.ITEM_FRAME_MODE, data=b"\x02" + vh[1:]),
        "target_set": F.Frame(mode=F.ITEM_FRAME_MODE, data=vh, target=bytes(20)),
        "value_non_zero": F.Frame(mode=F.ITEM_FRAME_MODE, data=vh, value=1),
        "flags_non_zero": F.Frame(mode=F.ITEM_FRAME_MODE, data=vh, flags=1),
        "execution_limit_non_zero": F.Frame(mode=F.ITEM_FRAME_MODE, data=vh, limits=(1, 0)),
        "state_limit_non_zero": F.Frame(mode=F.ITEM_FRAME_MODE, data=vh, limits=(0, 1)),
    }
    for frame in invalid.values():
        try:
            F.check_frames([frame])
        except ValueError:
            continue
        raise AssertionError("accepted an invalid item frame")
    return {
        "claim": "an item frame lists versioned hashes as its data; with the commitment charge, one item in its own frame adds 1,755 gas, or 5,696 at the floor",
        "given": {"item_frame_mode": F.ITEM_FRAME_MODE, "item_versioned_hash": hx(vh)},
        "expect": {
            "one_item_frame_rlp": hx(F.encode_frame(one)),
            "one_item_frame_bytes": len(F.encode_frame(one)),
            "one_item_frame_gas_standard_floor": list(F.frame_intrinsic_gas(one)),
            "one_item_with_commitment_gas_standard_floor": list(F.item_frame_gas(one)),
            "sixty_four_item_frame_bytes": len(F.encode_frame(many)),
            "sixty_four_items_with_commitments_gas_standard_floor": list(F.item_frame_gas(many)),
            "invalid_alone": sorted(invalid),
            "invalid_in_context": [
                "an item frame after a frame with ATOMIC_BATCH_FLAG",
                "a proof frame after an item frame (EIP-8141's proof frames lead)",
                "more than 64 hashes over a transaction's item frames",
            ],
        },
        "wrong": {"payload_field": "a list of versioned hashes as an eighth payload field: it changes the encoding of every frame transaction"},
    }


def vi13() -> dict:
    item = S.ciphertext_to_item(bytes.fromhex(fixture()["ct"]))
    case = block_case([P.Transaction(blob_count=0, items=[item])])
    assert case["valid"]
    blob = P.build_item_blobs([item])[0]
    cells, _ = ckzg.compute_cells_and_kzg_proofs(blob, ckzg_setup())
    zero = bytes(K.BYTES_PER_CELL)
    return {
        "claim": "a sender alone in its block: one item blob, placed and checked as any other, paying 2,048 blob gas; the row's other 63 cells are zero and unpaid",
        "given": {"transactions": "one, with the ERC-8441 ciphertext of fixtures/erc8441-opening.json as its only item, and no blob"},
        "expect": {
            **case,
            "blob_gas_used": G.block_blob_gas_used(0, 1),
            "rows": G.block_rows(0, 1),
            "unpaid_padding_cells": G.unpaid_padding_cells(1),
            "non_zero_cells_of_128": sum(c != zero for c in cells),
            "fits_with_20_whole_blobs_max_21": G.block_fits(20, 1, 21),
            "fits_with_21_whole_blobs_max_21": G.block_fits(21, 1, 21),
        },
        "wrong": {"padding_charged": "charging the sender for the 63 padding cells: its price would depend on who else is in the block"},
    }


def vi14() -> dict:
    """Errors in cell 2 of both item blobs of VI-05's block that cancel in an unweighted sum."""
    txs = small_block()
    items = P.block_items(txs)
    item_commitments = [compute_item_commitment(i) for i in items]
    j = 2
    delta = synthetic_item(1000)
    data = list(items)
    data[j] = [(v + d) % K.BLS_MODULUS for v, d in zip(items[j], delta)]
    data[K.CELLS_PER_BLOB + j] = [(v - d) % K.BLS_MODULUS for v, d in zip(items[K.CELLS_PER_BLOB + j], delta)]
    blobs = P.build_item_blobs(data)
    bc, cp = PL.compute_item_blob_commitments_and_cell_proofs(blobs)
    proofs = PL.aggregate_placement_proofs(bc, item_commitments, cp)
    degree = PL.compute_item_degree_proof(bc, item_commitments, items)
    with mock.patch.object(PL, "compute_placement_challenge", return_value=1):
        unweighted_proofs = PL.aggregate_placement_proofs(bc, item_commitments, cp)
        unweighted = PL.verify_placement_equation(bc, item_commitments, unweighted_proofs)
    case = {
        "item_blob_sha256": [sha(b) for b in blobs],
        "item_blob_kzg_commitments": [hx(c) for c in bc],
        "placement_challenge_r": hex(PL.compute_placement_challenge(bc, item_commitments)),
        "item_placement_proofs": [hx(p) for p in proofs],
        "placement_equation": PL.verify_placement_equation(bc, item_commitments, proofs),
        "degree_bound": PL.verify_degree_bound(bc, item_commitments, degree),
        "valid": PL.verify_item_placement(bc, item_commitments, proofs, degree),
    }
    assert not case["placement_equation"] and case["degree_bound"] and not case["valid"] and unweighted
    return {
        "claim": "the check weights item blob b by r^b: errors in cell 2 of both item blobs that cancel in an unweighted sum are rejected",
        "given": {
            "transactions": "VI-05's",
            "delta": "synthetic item 1000, as a polynomial of degree below 64",
            "item_blobs": "cell 2 of item blob 0 holds item 2 + delta, and cell 2 of item blob 1 holds item 66 - delta, both on coset 2; every other cell as in VI-05",
        },
        "expect": case,
        "wrong": {
            "unweighted": "the same check with r fixed to 1, and proofs aggregated with weight 1, accepts",
            "unweighted_item_placement_proofs": [hx(p) for p in unweighted_proofs],
        },
    }


def vi15() -> dict:
    """VI-05's block with item 66's commitment swapped, and proofs that would hide it if s ignored them."""
    txs = small_block()
    items = P.block_items(txs)
    honest = [compute_item_commitment(i) for i in items]
    blobs = P.build_item_blobs(items)
    bc, cp = PL.compute_item_blob_commitments_and_cell_proofs(blobs)
    k0, j0, i = K.CELLS_PER_BLOB + 2, 2, 3
    other = synthetic_item(1001)
    listed = list(items)
    listed[k0] = other
    commitments = list(honest)
    commitments[k0] = compute_item_commitment(other)
    r = PL.compute_placement_challenge(bc, commitments)
    proofs = PL.aggregate_placement_proofs(bc, commitments, cp)
    degree = PL.compute_item_degree_proof(bc, commitments, listed)

    def s_without_proofs(r_value, _proofs):
        return PL.hash_to_bls_field(K.PLACEMENT_BATCH_DOMAIN + r_value.to_bytes(32, "big"))

    s0 = s_without_proofs(r, proofs)
    g = g1_lincomb([g1_from_bytes(commitments[k0]), g1_from_bytes(honest[k0])], [-r % K.BLS_MODULUS, r])
    inv = pow((vanishing_constant(i) - vanishing_constant(j0)) % K.BLS_MODULUS, -1, K.BLS_MODULUS)
    forged = list(proofs)
    forged[j0] = g1_to_bytes(g1_lincomb([g1_from_bytes(proofs[j0]), g], [1, inv]))
    forged[i] = g1_to_bytes(g1_lincomb([g1_from_bytes(proofs[i]), g], [1, -inv * pow(s0, -1, K.BLS_MODULUS) % K.BLS_MODULUS]))
    with mock.patch.object(PL, "compute_placement_batch_challenge", side_effect=s_without_proofs):
        accepted_without = PL.verify_item_placement(bc, commitments, forged, degree)
    case = {
        "item_kzg_commitment_66": hx(commitments[k0]),
        "item_blob_kzg_commitments": [hx(c) for c in bc],
        "placement_challenge_r": hex(r),
        "item_placement_proofs": [hx(p) for p in forged],
        "degree_proof": hx(degree),
        "placement_challenge_s": hex(PL.compute_placement_batch_challenge(r, forged)),
        "placement_equation": PL.verify_placement_equation(bc, commitments, forged),
        "degree_bound": PL.verify_degree_bound(bc, commitments, degree),
        "valid": PL.verify_item_placement(bc, commitments, forged, degree),
    }
    assert not case["placement_equation"] and case["degree_bound"] and not case["valid"] and accepted_without
    return {
        "claim": "the challenge s hashes the 64 proofs: proofs chosen to hide a wrong item, which pass when s is known before the proofs, are rejected",
        "given": {
            "transactions": "VI-05's, with item 66 listed as synthetic item 1001",
            "item_blobs": "VI-05's: cell 2 of item blob 1 holds item 66",
            "proofs": "VI-05's aggregation for these commitments, with u added to proof 2 and s0^-1 u subtracted from proof 3, where u = r (K_66 - K'_66) / (h_3^64 - h_2^64) and s0 = hash_to_bls_field(PLACEMENT_BATCH_DOMAIN || r)",
        },
        "expect": case,
        "wrong": {
            "s_without_proofs": "the same check with s = hash_to_bls_field(PLACEMENT_BATCH_DOMAIN || r), which does not hash the proofs, accepts",
            "placement_challenge_s_without_proofs": hex(s0),
        },
    }


VECTORS = {
    "VI-01": vi01, "VI-02": vi02, "VI-03": vi03, "VI-04": vi04, "VI-05": vi05,
    "VI-06": vi06, "VI-07": vi07, "VI-08": vi08, "VI-09": vi09, "VI-10": vi10,
    "VI-11": vi11, "VI-12": vi12, "VI-13": vi13, "VI-14": vi14, "VI-15": vi15,
}


def generate() -> dict:
    files = {}
    for vid, fn in VECTORS.items():
        body = {"id": vid, **fn()}
        files[f"{vid}.json"] = json.dumps(body, indent=1) + "\n"
    manifest = {
        "generator": "ref/gen_vectors.py",
        "trusted_setup": "c-kzg-4844 v2.1.8 src/trusted_setup.txt, sha256 d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7",
        "files": {name: hashlib.sha256(text.encode()).hexdigest() for name, text in files.items()},
    }
    files["manifest.json"] = json.dumps(manifest, indent=1) + "\n"
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    files = generate()
    if args.check:
        bad = [n for n, t in files.items() if not (OUT / n).exists() or (OUT / n).read_text() != t]
        if bad:
            print("differs:", ", ".join(bad), file=sys.stderr)
            return 1
        print("vectors match")
        return 0
    OUT.mkdir(exist_ok=True)
    for name, text in files.items():
        (OUT / name).write_text(text)
    print("wrote", len(files), "files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
