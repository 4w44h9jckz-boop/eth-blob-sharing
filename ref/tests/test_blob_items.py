"""Tests of the blob-items reference model.  Run from ref/:  python3 -m unittest discover -s tests"""

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ckzg  # noqa: E402

from blob_items import constants as K  # noqa: E402
from blob_items import encoding as E  # noqa: E402
from blob_items import gas as G  # noqa: E402
from blob_items import packing as P  # noqa: E402
from blob_items import placement as PL  # noqa: E402
from blob_items import stealth as S  # noqa: E402
from blob_items.commitment import (  # noqa: E402
    compute_item_commitment,
    compute_item_commitment_msm,
    item_versioned_hash,
    kzg_to_versioned_hash,
)
from blob_items.examples import eighty_payment_block, fixture  # noqa: E402
from blob_items.field import coset_for_cell, coset_shift, reverse_bits, roots_of_unity, vanishing_constant  # noqa: E402
from blob_items.kzg import ckzg_setup  # noqa: E402


def random_item(rng: random.Random) -> list:
    return [rng.randrange(K.BLS_MODULUS) for _ in range(K.FIELD_ELEMENTS_PER_ITEM)]


class Constants(unittest.TestCase):
    def test_derived(self):
        self.assertEqual(K.BYTES_PER_CELL, 2048)
        self.assertEqual(K.CELLS_PER_BLOB, 64)
        self.assertEqual(K.CELLS_PER_EXT_BLOB, 128)
        self.assertEqual(K.GAS_PER_ITEM, 2048)
        self.assertEqual(K.USABLE_BYTES_PER_ITEM, 1984)

    def test_ckzg_cells_are_blob_ranges(self):
        """c-kzg's cell j, j < 64, is blob bytes [2048 j, 2048 (j + 1)): the layout the model assumes."""
        rng = random.Random(1)
        blob = E.field_elements_to_bytes([rng.randrange(K.BLS_MODULUS) for _ in range(4096)])
        cells = ckzg.compute_cells(blob, ckzg_setup())
        self.assertEqual(len(cells), 128)
        for j in range(64):
            self.assertEqual(cells[j], blob[2048 * j : 2048 * (j + 1)])


class Cosets(unittest.TestCase):
    def test_coset_is_shifted_subgroup(self):
        w = roots_of_unity(64)
        for j in (0, 1, 2, 37, 63, 64, 127):
            h = coset_shift(j)
            for m in range(64):
                self.assertEqual(coset_for_cell(j)[m], h * w[reverse_bits(m, 64)] % K.BLS_MODULUS)
                self.assertEqual(pow(coset_for_cell(j)[m], 64, K.BLS_MODULUS), vanishing_constant(j))

    def test_cell_zero_is_the_subgroup(self):
        self.assertEqual(coset_shift(0), 1)
        self.assertEqual(vanishing_constant(0), 1)

    def test_vanishing_constants_distinct(self):
        self.assertEqual(len({vanishing_constant(j) for j in range(128)}), 128)


class Encoding(unittest.TestCase):
    def test_bytes_round_trip(self):
        data = bytes(range(256)) * 7 + b"\xff" * 192  # 1,984 bytes
        item = E.bytes_to_item(data)
        self.assertEqual(len(item), 64)
        self.assertTrue(all(v < 2**248 for v in item))
        self.assertEqual(E.item_to_bytes(item, len(data)), data)

    def test_bytes_too_long(self):
        with self.assertRaises(ValueError):
            E.bytes_to_item(bytes(1985))

    def test_cell_round_trip(self):
        item = random_item(random.Random(2))
        self.assertEqual(E.item_to_cell(item, 0), item)
        for j in (1, 2, 37, 63):
            cell = E.item_to_cell(item, j)
            self.assertNotEqual(cell, item)
            self.assertEqual(E.cell_to_item(cell, j), item)

    def test_non_canonical_rejected(self):
        with self.assertRaises(ValueError):
            E.check_item([K.BLS_MODULUS] + [0] * 63)
        with self.assertRaises(ValueError):
            E.check_item([0] * 63)


class Commitments(unittest.TestCase):
    def test_two_ways_agree(self):
        item = random_item(random.Random(3))
        self.assertEqual(compute_item_commitment(item), compute_item_commitment_msm(item))

    def test_zero_item_is_identity(self):
        self.assertEqual(compute_item_commitment([0] * 64), K.G1_POINT_AT_INFINITY)

    def test_replica_cell_proofs_are_identity(self):
        item = random_item(random.Random(4))
        cells, proofs = ckzg.compute_cells_and_kzg_proofs(E.item_replica_blob(item), ckzg_setup())
        self.assertTrue(all(p == K.G1_POINT_AT_INFINITY for p in proofs))
        for j in (0, 5, 63):
            self.assertEqual(E.bytes_to_field_elements(cells[j]), E.item_to_cell(item, j))

    def test_not_the_zero_padded_blob(self):
        """The item commitment is not the commitment of a blob holding the item in cell 0 and zeros."""
        item = random_item(random.Random(5))
        zero_padded = E.field_elements_to_bytes(item) + bytes(K.BYTES_PER_BLOB - K.BYTES_PER_CELL)
        self.assertNotEqual(ckzg.blob_to_kzg_commitment(zero_padded, ckzg_setup()), compute_item_commitment(item))

    def test_versioned_hash(self):
        vh = kzg_to_versioned_hash(K.G1_POINT_AT_INFINITY)
        self.assertEqual(vh[0], 1)
        self.assertEqual(len(vh), 32)


class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rng = random.Random(6)
        cls.txs = [
            P.Transaction(blob_count=1, items=[random_item(rng) for _ in range(3)]),
            P.Transaction(blob_count=0, items=[random_item(rng) for _ in range(64)]),
            P.Transaction(blob_count=2, items=[random_item(rng) for _ in range(3)]),
        ]
        cls.items = P.block_items(cls.txs)
        cls.item_commitments = [compute_item_commitment(i) for i in cls.items]
        cls.blobs = P.build_item_blobs(cls.items)
        cls.blob_commitments, cls.cell_proofs = PL.compute_item_blob_commitments_and_cell_proofs(cls.blobs)
        cls.proofs = PL.aggregate_placement_proofs(cls.blob_commitments, cls.item_commitments, cls.cell_proofs)

    def test_canonical_positions(self):
        self.assertEqual(P.whole_blob_count(self.txs), 3)
        placements = P.place_items(3, len(self.items))
        self.assertEqual(len(self.items), 70)
        self.assertEqual(placements[0], P.Placement(0, 3, 0))
        self.assertEqual(placements[63], P.Placement(63, 3, 63))
        self.assertEqual(placements[64], P.Placement(64, 4, 0))
        self.assertEqual(placements[69], P.Placement(69, 4, 5))
        self.assertEqual(P.item_placement(self.txs, 2, 0), P.Placement(67, 4, 3))

    def test_accepts(self):
        self.assertEqual(len(self.blobs), 2)
        self.assertTrue(PL.verify_item_placement(self.blob_commitments, self.item_commitments, self.proofs))

    def test_full_data_holder(self):
        for b, blob in enumerate(self.blobs):
            self.assertEqual(blob, PL.expected_item_blob(self.items, b))

    def test_custodian(self):
        for b, j in ((0, 0), (0, 63), (1, 5)):
            cell = self.blobs[b][2048 * j : 2048 * (j + 1)]
            k = 64 * b + j
            self.assertTrue(PL.verify_cell_as_custodian(self.blob_commitments[b], self.item_commitments[k], j, cell, self.cell_proofs[b][j]))
        cell = self.blobs[0][0:2048]
        self.assertFalse(PL.verify_cell_as_custodian(self.blob_commitments[0], self.item_commitments[1], 0, cell, self.cell_proofs[0][0]))

    def test_padding_cell_custodian(self):
        cell = self.blobs[1][2048 * 6 : 2048 * 7]
        self.assertEqual(cell, bytes(2048))
        self.assertTrue(PL.verify_cell_as_custodian(self.blob_commitments[1], K.G1_POINT_AT_INFINITY, 6, cell, self.cell_proofs[1][6]))

    def test_rejects_swapped_commitments(self):
        bad = list(self.item_commitments)
        bad[3], bad[4] = bad[4], bad[3]
        proofs = PL.aggregate_placement_proofs(self.blob_commitments, bad, self.cell_proofs)
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, bad, proofs))

    def test_rejects_item_in_wrong_cell(self):
        moved = list(self.items)
        moved[3], moved[4] = moved[4], moved[3]  # the data swapped, the commitments in block order
        blobs = P.build_item_blobs(moved)
        bc, cp = PL.compute_item_blob_commitments_and_cell_proofs(blobs)
        proofs = PL.aggregate_placement_proofs(bc, self.item_commitments, cp)
        self.assertFalse(PL.verify_item_placement(bc, self.item_commitments, proofs))

    def test_rejects_verbatim_item(self):
        """An item copied verbatim into cell j != 0 is not placed: its cell does not have Q as interpolant."""
        blob = bytearray(self.blobs[1])
        blob[2048 * 1 : 2048 * 2] = E.field_elements_to_bytes(self.items[65])
        bc, cp = PL.compute_item_blob_commitments_and_cell_proofs([self.blobs[0], bytes(blob)])
        proofs = PL.aggregate_placement_proofs(bc, self.item_commitments, cp)
        self.assertFalse(PL.verify_item_placement(bc, self.item_commitments, proofs))

    def test_rejects_non_zero_padding(self):
        blob = bytearray(self.blobs[1])
        blob[2048 * 10 + 31] = 1
        bc, cp = PL.compute_item_blob_commitments_and_cell_proofs([self.blobs[0], bytes(blob)])
        proofs = PL.aggregate_placement_proofs(bc, self.item_commitments, cp)
        self.assertFalse(PL.verify_item_placement(bc, self.item_commitments, proofs))

    def test_rejects_wrong_proof(self):
        proofs = list(self.proofs)
        proofs[7], proofs[8] = proofs[8], proofs[7]
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments, proofs))

    def test_rejects_unaggregated_proofs(self):
        """Blob 0's own cell proofs are not the aggregate when there are two item blobs."""
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments, list(self.cell_proofs[0][:64])))

    def test_rejects_counts(self):
        self.assertFalse(PL.verify_item_placement(self.blob_commitments[:1], self.item_commitments, self.proofs))
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments, self.proofs[:63]))
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments[:64], self.proofs))
        self.assertTrue(PL.verify_item_placement([], [], []))
        self.assertFalse(PL.verify_item_placement([], [], self.proofs))


class EightyPayments(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = eighty_payment_block()

    def test_two_item_blobs(self):
        b = self.block
        self.assertEqual(len(b["items"]), 80)
        self.assertEqual(len(b["item_blobs"]), 2)
        self.assertEqual(G.unpaid_padding_cells(80), 48)
        self.assertTrue(PL.verify_item_placement(b["item_blob_commitments"], b["item_commitments"], b["placement_proofs"]))

    def test_item_layout_is_erc_bbbb(self):
        ct = self.block["ciphertexts"][0]
        item = self.block["items"][0]
        for j in range(51):
            self.assertEqual(item[j].to_bytes(32, "big"), b"\x00" + (ct + bytes(13))[31 * j : 31 * j + 31])
        self.assertTrue(all(v == 0 for v in item[51:]))

    def test_scanner_reads_each_payment(self):
        fx = fixture()
        epk = bytes.fromhex(fx["epk"])
        b = self.block
        read_back = [E.cell_to_item(E.bytes_to_field_elements(blob[2048 * j : 2048 * (j + 1)]), j) for blob in b["item_blobs"] for j in range(64)][:80]
        self.assertEqual(read_back, b["items"])
        e = S.item_form(epk, b["item_versioned_hashes"][0])
        self.assertEqual(len(e), 65)
        self.assertEqual(S.scan_item_form(e, read_back), ("found", epk + b["ciphertexts"][0]))
        self.assertEqual(S.scan_item_form(S.item_form(epk, b"\x01" + bytes(31)), read_back), ("skip",))

    def test_gas(self):
        self.assertEqual(G.block_blob_gas_used(0, 80), 163_840)
        self.assertEqual(G.block_rows(0, 80), 2)
        self.assertEqual(G.transaction_blob_gas(0, 1), 2048)


class Gas(unittest.TestCase):
    def test_per_payment(self):
        self.assertEqual(G.transaction_blob_gas(0, 1), 2048)
        self.assertEqual(G.field_element_range_blob_gas(51), 1632)
        self.assertEqual(G.transaction_blob_gas(1, 0), 131072)
        self.assertEqual(G.reserve_price_in_base_fee_units(2048), 128)
        self.assertEqual(G.reserve_price_in_base_fee_units(1632), 102)
        self.assertEqual(G.reserve_price_in_base_fee_units(131072), 8192)

    def test_block(self):
        self.assertEqual(G.block_blob_gas_used(2, 130), 2 * 131072 + 130 * 2048)
        self.assertEqual(G.block_rows(2, 130), 5)
        self.assertTrue(G.block_fits(19, 128, 21))
        self.assertFalse(G.block_fits(19, 129, 21))
        self.assertEqual(G.unpaid_padding_cells(129), 63)
        self.assertEqual(G.unpaid_padding_cells(128), 0)

    def test_transaction(self):
        with self.assertRaises(ValueError):
            G.transaction_blob_gas(0, 65)
        self.assertEqual(G.required_max_fee(50_000, 10, 0, 1, 3), 50_000 * 10 + 2048 * 3)
        self.assertEqual(G.item_intrinsic_gas(1), (1280, 5120))


class Forms(unittest.TestCase):
    def test_parse(self):
        epk = b"\x02" + bytes(range(1, 33))
        vh = b"\x01" + bytes(range(31))
        self.assertEqual(S.parse_ephemeral_pub_key(epk + vh)[0], "item")
        self.assertEqual(S.parse_ephemeral_pub_key(epk + vh + b"\x00\x07")[0], "blob")
        self.assertEqual(S.parse_ephemeral_pub_key(epk + bytes(1568))[0], "calldata")
        self.assertEqual(S.parse_ephemeral_pub_key(epk + b"\x02" + vh[1:])[0], "skip")
        self.assertEqual(S.parse_ephemeral_pub_key(epk + vh[:31])[0], "skip")

    def test_lengths_distinct(self):
        self.assertEqual(len({S.CALLDATA_FORM_BYTES, S.BLOB_FORM_BYTES, S.ITEM_FORM_BYTES}), 3)
        self.assertEqual(S.CIPHERTEXT_FIELD_ELEMENTS, 51)

    def test_item_vh_matches_example(self):
        ct = bytes.fromhex(fixture()["ct"])
        self.assertEqual(item_versioned_hash(S.ciphertext_to_item(ct)), eighty_payment_block()["item_versioned_hashes"][0])


if __name__ == "__main__":
    unittest.main()
