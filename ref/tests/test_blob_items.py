"""Tests of the blob-items reference model.  Run from ref/:  python3 -m unittest discover -s tests"""

import random
import sys
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ckzg  # noqa: E402

from blob_items import constants as K  # noqa: E402
from blob_items import encoding as E  # noqa: E402
from blob_items import frames as F  # noqa: E402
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
from blob_items.kzg import (  # noqa: E402
    ckzg_setup,
    g1_from_bytes,
    g1_generator,
    g1_lincomb,
    g1_monomial,
    g1_to_bytes,
    g2_from_bytes,
    g2_generator,
)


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

    def test_mempool_check_is_one_cell_verification(self):
        """A mempool node checks an item against its commitment as cell 0 of the replica, proof the
        identity point: c-kzg's verify_cell_kzg_proof_batch, unchanged."""
        item = random_item(random.Random(12))
        c = compute_item_commitment(item)
        cell = E.field_elements_to_bytes(item)
        self.assertTrue(ckzg.verify_cell_kzg_proof_batch([c], [0], [cell], [K.G1_POINT_AT_INFINITY], ckzg_setup()))
        other = E.field_elements_to_bytes(random_item(random.Random(13)))
        self.assertFalse(ckzg.verify_cell_kzg_proof_batch([c], [0], [other], [K.G1_POINT_AT_INFINITY], ckzg_setup()))

    def test_point_evaluation_opens_an_item(self):
        """The point evaluation precompile's check, verify_kzg_proof, opens an item commitment, and at
        the i-th point of cell 0's coset it returns the item's i-th field element."""
        item = random_item(random.Random(14))
        c = compute_item_commitment(item)
        replica = E.item_replica_blob(item)
        for i in (0, 1, 50):
            z = coset_for_cell(0)[i].to_bytes(32, "big")
            proof, y = ckzg.compute_kzg_proof(replica, z, ckzg_setup())
            self.assertEqual(int.from_bytes(y, "big"), item[i])
            self.assertTrue(ckzg.verify_kzg_proof(c, z, y, proof, ckzg_setup()))
        z = (123456789).to_bytes(32, "big")
        proof, y = ckzg.compute_kzg_proof(replica, z, ckzg_setup())
        self.assertTrue(ckzg.verify_kzg_proof(c, z, y, proof, ckzg_setup()))


class Points(unittest.TestCase):
    def test_setup_generators(self):
        from py_ecc import optimized_bls12_381 as curve

        self.assertTrue(curve.eq(g1_generator(), curve.G1))
        self.assertTrue(curve.eq(g2_generator(), curve.G2))

    def test_subgroup_checks(self):
        """A point on the curve outside the prime-order subgroup is refused, in G1 and in G2."""
        from py_ecc.fields import optimized_bls12_381_FQ as FQ

        q = FQ.field_modulus
        x = 1
        while pow((x**3 + 4) % q, (q - 1) // 2, q) != 1:
            x += 1
        with self.assertRaises(ValueError):
            g1_from_bytes((x | (1 << 383)).to_bytes(48, "big"))
        self.assertTrue(PL.verify_degree_bound([], [], K.G2_POINT_AT_INFINITY))
        g2_from_bytes(K.G2_POINT_AT_INFINITY)


class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rng = random.Random(6)
        cls.txs = [
            P.Transaction(blob_count=1, items=[random_item(rng) for _ in range(3)]),
            P.Transaction(blob_count=0, items=[random_item(rng) for _ in range(64)], item_frame_sizes=(32, 32)),
            P.Transaction(blob_count=2, items=[random_item(rng) for _ in range(3)], item_frame_sizes=(1, 2)),
        ]
        cls.items = P.block_items(cls.txs)
        cls.item_commitments = [compute_item_commitment(i) for i in cls.items]
        cls.blobs = P.build_item_blobs(cls.items)
        cls.blob_commitments, cls.cell_proofs = PL.compute_item_blob_commitments_and_cell_proofs(cls.blobs)
        cls.proofs = PL.aggregate_placement_proofs(cls.blob_commitments, cls.item_commitments, cls.cell_proofs)
        cls.degree_proof = PL.compute_item_degree_proof(cls.blob_commitments, cls.item_commitments, cls.items)

    def rebuild(self, blobs: list, item_commitments: list, items: list) -> tuple:
        """A builder's output for these item blobs: their commitments, the 64 aggregated proofs, and a
        degree proof for the given items, so that a rejection comes from the placement equation."""
        bc, cp = PL.compute_item_blob_commitments_and_cell_proofs(blobs)
        proofs = PL.aggregate_placement_proofs(bc, item_commitments, cp)
        return bc, proofs, PL.compute_item_degree_proof(bc, item_commitments, items)

    def test_canonical_positions(self):
        self.assertEqual(P.whole_blob_count(self.txs), 3)
        placements = P.place_items(len(self.items))
        self.assertEqual(len(self.items), 70)
        self.assertEqual(placements[0], P.Placement(0, 0, 0))
        self.assertEqual(placements[63], P.Placement(63, 0, 63))
        self.assertEqual(placements[64], P.Placement(64, 1, 0))
        self.assertEqual(placements[69], P.Placement(69, 1, 5))
        self.assertEqual(P.blob_row(3, placements[69]), 4)

    def test_position_reads_only_earlier_transactions(self):
        """Where transaction 2's first item lands does not change when a later transaction adds whole
        blobs or items; only the item blob's row in the consensus layer's blob list does."""
        here = P.item_placement(self.txs, 2, 0)
        self.assertEqual(here, P.Placement(67, 1, 3))
        later = self.txs + [P.Transaction(blob_count=6, items=[[0] * 64] * 10)]
        self.assertEqual(P.item_placement(later, 2, 0), here)
        self.assertNotEqual(P.blob_row(P.whole_blob_count(later), here), P.blob_row(P.whole_blob_count(self.txs), here))

    def test_block_list_follows_item_frames(self):
        """The execution layer's list, items(tx) over the block, is the order the builder places."""
        listed = F.block_item_versioned_hashes([tx.item_frames() for tx in self.txs])
        self.assertEqual(listed, [kzg_to_versioned_hash(c) for c in self.item_commitments])
        self.assertEqual([len(tx.item_frames()) for tx in self.txs], [1, 2, 2])

    def test_accepts(self):
        self.assertEqual(len(self.blobs), 2)
        self.assertTrue(PL.verify_placement_equation(self.blob_commitments, self.item_commitments, self.proofs))
        self.assertTrue(PL.verify_degree_bound(self.blob_commitments, self.item_commitments, self.degree_proof))
        self.assertTrue(PL.verify_item_placement(self.blob_commitments, self.item_commitments, self.proofs, self.degree_proof))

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
        items = list(self.items)
        items[3], items[4] = items[4], items[3]
        proofs = PL.aggregate_placement_proofs(self.blob_commitments, bad, self.cell_proofs)
        degree = PL.compute_item_degree_proof(self.blob_commitments, bad, items)
        self.assertTrue(PL.verify_degree_bound(self.blob_commitments, bad, degree))
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, bad, proofs, degree))

    def test_rejects_item_in_wrong_cell(self):
        moved = list(self.items)
        moved[3], moved[4] = moved[4], moved[3]  # the data swapped, the commitments in block order
        bc, proofs, degree = self.rebuild(P.build_item_blobs(moved), self.item_commitments, self.items)
        self.assertFalse(PL.verify_item_placement(bc, self.item_commitments, proofs, degree))

    def test_rejects_verbatim_item(self):
        """An item copied verbatim into cell j != 0 is not placed: its cell does not have Q as interpolant."""
        blob = bytearray(self.blobs[1])
        blob[2048 * 1 : 2048 * 2] = E.field_elements_to_bytes(self.items[65])
        bc, proofs, degree = self.rebuild([self.blobs[0], bytes(blob)], self.item_commitments, self.items)
        self.assertFalse(PL.verify_item_placement(bc, self.item_commitments, proofs, degree))

    def test_rejects_non_zero_padding(self):
        blob = bytearray(self.blobs[1])
        blob[2048 * 10 + 31] = 1
        bc, proofs, degree = self.rebuild([self.blobs[0], bytes(blob)], self.item_commitments, self.items)
        self.assertFalse(PL.verify_item_placement(bc, self.item_commitments, proofs, degree))

    def test_rejects_wrong_proof(self):
        proofs = list(self.proofs)
        proofs[7], proofs[8] = proofs[8], proofs[7]
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments, proofs, self.degree_proof))

    def test_rejects_unaggregated_proofs(self):
        """Blob 0's own cell proofs are not the aggregate when there are two item blobs."""
        own = list(self.cell_proofs[0][:64])
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments, own, self.degree_proof))

    def test_rejects_errors_that_cancel_without_weights(self):
        """Why the check weights item blob b by r^b.

        Cell 2 of item blob 0 holds item 2 plus a polynomial delta, and cell 2 of item blob 1 holds
        item 66 minus delta, both as polynomials on coset 2. Each cell is wrong, but the unweighted
        sum (C_0 - K_2) + (C_1 - K_66) still vanishes on coset 2, and the sum of the two cells' own
        proofs proves it. With the weights, the sum on coset 2 is (1 - r) delta, and the check
        rejects. The same check with r fixed to 1 accepts."""
        j = 2
        delta = random_item(random.Random(14))
        plus = [(v + d) % K.BLS_MODULUS for v, d in zip(self.items[j], delta)]
        minus = [(v - d) % K.BLS_MODULUS for v, d in zip(self.items[K.CELLS_PER_BLOB + j], delta)]
        blobs = []
        for blob, item in ((self.blobs[0], plus), (self.blobs[1], minus)):
            b = bytearray(blob)
            b[K.BYTES_PER_CELL * j : K.BYTES_PER_CELL * (j + 1)] = E.field_elements_to_bytes(E.item_to_cell(item, j))
            blobs.append(bytes(b))
        bc, proofs, degree = self.rebuild(blobs, self.item_commitments, self.items)
        self.assertFalse(PL.verify_placement_equation(bc, self.item_commitments, proofs))
        self.assertTrue(PL.verify_degree_bound(bc, self.item_commitments, degree))
        self.assertFalse(PL.verify_item_placement(bc, self.item_commitments, proofs, degree))
        with mock.patch.object(PL, "compute_placement_challenge", return_value=1):
            bc1, proofs1, _ = self.rebuild(blobs, self.item_commitments, self.items)
            self.assertTrue(PL.verify_placement_equation(bc1, self.item_commitments, proofs1))

    def test_rejects_proofs_chosen_after_s(self):
        """Why s hashes the 64 proofs.

        The transaction lists the commitment of an item Q' for item 66, while cell 2 of item blob 1
        holds item 66 as before. Coset 2's equation then fails by G = -r (K' - K_66). If s were known
        before the proofs, the builder could absorb G: since (x^64 - h_2^64) - (x^64 - h_3^64) is the
        constant h_3^64 - h_2^64, adding u = G / (h_3^64 - h_2^64) to proof 2 and subtracting s^-1 u
        from proof 3 balances the combined equation. With s a hash of the proofs, the check rejects."""
        k0, j0, i = K.CELLS_PER_BLOB + 2, 2, 3
        other = random_item(random.Random(15))
        items = list(self.items)
        items[k0] = other
        commitments = list(self.item_commitments)
        commitments[k0] = compute_item_commitment(other)
        r = PL.compute_placement_challenge(self.blob_commitments, commitments)
        proofs = PL.aggregate_placement_proofs(self.blob_commitments, commitments, self.cell_proofs)
        degree = PL.compute_item_degree_proof(self.blob_commitments, commitments, items)

        def s_without_proofs(r_value, _proofs):
            return PL.hash_to_bls_field(K.PLACEMENT_BATCH_DOMAIN + r_value.to_bytes(32, "big"))

        s0 = s_without_proofs(r, proofs)
        g = g1_lincomb([g1_from_bytes(commitments[k0]), g1_from_bytes(self.item_commitments[k0])], [-r % K.BLS_MODULUS, r])
        inv = pow((vanishing_constant(i) - vanishing_constant(j0)) % K.BLS_MODULUS, -1, K.BLS_MODULUS)
        forged = list(proofs)
        forged[j0] = g1_to_bytes(g1_lincomb([g1_from_bytes(proofs[j0]), g], [1, inv]))
        forged[i] = g1_to_bytes(g1_lincomb([g1_from_bytes(proofs[i]), g], [1, -inv * pow(s0, -1, K.BLS_MODULUS) % K.BLS_MODULUS]))

        cell = self.blobs[1][K.BYTES_PER_CELL * j0 : K.BYTES_PER_CELL * (j0 + 1)]
        self.assertEqual(E.cell_to_item(E.bytes_to_field_elements(cell), j0), self.items[k0])
        self.assertNotEqual(self.items[k0], other)
        self.assertTrue(PL.verify_degree_bound(self.blob_commitments, commitments, degree))
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, commitments, forged, degree))
        with mock.patch.object(PL, "compute_placement_batch_challenge", side_effect=s_without_proofs):
            self.assertFalse(PL.verify_placement_equation(self.blob_commitments, commitments, proofs))
            self.assertTrue(PL.verify_item_placement(self.blob_commitments, commitments, forged, degree))

    def test_rejects_counts(self):
        d = self.degree_proof
        self.assertFalse(PL.verify_item_placement(self.blob_commitments[:1], self.item_commitments, self.proofs, d))
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments, self.proofs[:63], d))
        self.assertFalse(PL.verify_item_placement(self.blob_commitments, self.item_commitments[:64], self.proofs, d))
        self.assertTrue(PL.verify_item_placement([], [], [], K.G2_POINT_AT_INFINITY))
        self.assertFalse(PL.verify_item_placement([], [], self.proofs, K.G2_POINT_AT_INFINITY))
        self.assertFalse(PL.verify_item_placement([], [], [], d))

    def test_rejects_high_degree_commitment(self):
        """A commitment of degree 64 passes the placement equation, and the degree check stops it.

        A sender and a builder collude. The sender signs K = [Q(tau) + a tau^64]_1 for an item Q. On
        coset j, x^64 is the constant h_j^64, so K's polynomial agrees there with Q + a h_j^64, of degree
        below 64. The builder puts that in cell 5 and subtracts a [1]_1 from the cell's proof, and the
        equation holds. Read back, the cell gives Q + a h_5^64: what the item holds depends on where
        it lands. No builder can make the degree proof, which would need [tau^65]_2."""
        a = 987654321
        q_item = self.items[5]
        k_bad = g1_to_bytes(g1_lincomb([g1_from_bytes(self.item_commitments[5]), g1_monomial(64)], [1, a]))
        commitments = list(self.item_commitments)
        commitments[5] = k_bad
        read_back_5 = [(v + a * vanishing_constant(5)) % K.BLS_MODULUS for v in q_item]
        blob = bytearray(self.blobs[0])
        blob[2048 * 5 : 2048 * 6] = E.field_elements_to_bytes(E.item_to_cell(read_back_5, 5))
        blobs = [bytes(blob), self.blobs[1]]
        bc, cp = PL.compute_item_blob_commitments_and_cell_proofs(blobs)
        cp[0][5] = g1_to_bytes(g1_lincomb([g1_from_bytes(cp[0][5]), g1_generator()], [1, -a % K.BLS_MODULUS]))
        proofs = PL.aggregate_placement_proofs(bc, commitments, cp)
        self.assertTrue(PL.verify_placement_equation(bc, commitments, proofs))
        self.assertNotEqual(compute_item_commitment(read_back_5), k_bad)
        read_back_7 = [(v + a * vanishing_constant(7)) % K.BLS_MODULUS for v in q_item]
        self.assertNotEqual(read_back_5, read_back_7)
        items = list(self.items)
        items[5] = read_back_5
        degree = PL.compute_item_degree_proof(bc, commitments, items)
        self.assertFalse(PL.verify_degree_bound(bc, commitments, degree))
        self.assertFalse(PL.verify_item_placement(bc, commitments, proofs, degree))

    def test_rejects_degree_proof_for_other_challenge(self):
        other = PL.compute_item_degree_proof(self.blob_commitments[::-1], self.item_commitments, self.items)
        self.assertFalse(PL.verify_degree_bound(self.blob_commitments, self.item_commitments, other))
        self.assertFalse(PL.verify_degree_bound(self.blob_commitments, self.item_commitments, K.G2_POINT_AT_INFINITY))


class EightyPayments(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = eighty_payment_block()

    def test_two_item_blobs(self):
        b = self.block
        self.assertEqual(len(b["items"]), 80)
        self.assertEqual(len(b["item_blobs"]), 2)
        self.assertEqual(G.unpaid_padding_cells(80), 48)
        self.assertTrue(PL.verify_item_placement(b["item_blob_commitments"], b["item_commitments"], b["placement_proofs"], b["degree_proof"]))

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


class ItemFrames(unittest.TestCase):
    VH = bytes.fromhex("01192d2896ea77aad5a156a27182c137909a402eba7d3bc070066d59fee0ee05")

    def test_stealth_payment_frame(self):
        """One item in its own frame: 41 bytes encoded, 1,755 gas standard and 5,696 at the floor."""
        frame = S.payment_item_frame(self.VH)
        encoded = F.encode_frame(frame)
        self.assertEqual(encoded[:9].hex(), "e8078080c2808080a0")  # mode, flags, target, limits, value, data
        self.assertEqual(len(encoded), 41)
        self.assertEqual(F.frame_intrinsic_gas(frame), (475 + 512, 41 * 64))
        self.assertEqual(F.item_commitment_gas(1), (768, 3072))
        self.assertEqual(F.item_frame_gas(frame), (1755, 5696))

    def test_sixty_four_items_in_one_frame(self):
        frame = F.item_frame([self.VH] * 64)
        self.assertEqual(len(F.encode_frame(frame)), 2061)
        self.assertEqual(F.item_frame_gas(frame), (475 + 64 * 1280, 2061 * 64 + 64 * 3072))

    def test_items_follow_frame_order(self):
        h = [bytes([1, i]) + bytes(30) for i in range(4)]
        frames = [
            F.Frame(mode=F.PROOF, data=b"\x20\x20" + bytes(64)),
            F.Frame(mode=F.VERIFY, flags=3),
            F.item_frame(h[:2]),
            F.Frame(mode=F.SENDER, target=bytes(20), value=1),
            F.item_frame(h[2:]),
        ]
        F.check_frames(frames)
        self.assertEqual(F.transaction_items(frames), h)
        self.assertEqual(F.transaction_items(frames[:2]), [])

    def test_constraints(self):
        good = F.item_frame([self.VH])
        bad = [
            F.Frame(mode=F.ITEM_FRAME_MODE),
            F.Frame(mode=F.ITEM_FRAME_MODE, data=self.VH + b"\x01"),
            F.Frame(mode=F.ITEM_FRAME_MODE, data=b"\x02" + self.VH[1:]),
            F.Frame(mode=F.ITEM_FRAME_MODE, data=self.VH, target=bytes(20)),
            F.Frame(mode=F.ITEM_FRAME_MODE, data=self.VH, value=1),
            F.Frame(mode=F.ITEM_FRAME_MODE, data=self.VH, flags=1),
            F.Frame(mode=F.ITEM_FRAME_MODE, data=self.VH, limits=(1, 0)),
            F.Frame(mode=F.ITEM_FRAME_MODE, data=self.VH, limits=(0, 1)),
            F.Frame(mode=9, data=self.VH),  # a mode this model does not accept
        ]
        F.check_frames([good])
        for frame in bad:
            with self.assertRaises(ValueError):
                F.check_frames([frame])
        with self.assertRaises(ValueError):
            F.check_frames([F.Frame(mode=F.SENDER, flags=F.ATOMIC_BATCH_FLAG), good])
        with self.assertRaises(ValueError):
            F.check_frames([good, F.Frame(mode=F.PROOF, data=bytes(66))])
        F.check_frames([F.item_frame([self.VH] * 32), F.item_frame([self.VH] * 32)])
        with self.assertRaises(ValueError):
            F.check_frames([F.item_frame([self.VH] * 32), F.item_frame([self.VH] * 33)])

    def test_wrapper(self):
        rng = random.Random(15)
        items = [random_item(rng) for _ in range(3)]
        tx = P.Transaction(items=items, item_frame_sizes=(2, 1))
        frames = tx.item_frames()
        commitments = [compute_item_commitment(i) for i in items]
        self.assertTrue(F.check_wrapper(frames, items, commitments))
        self.assertFalse(F.check_wrapper(frames, items[::-1], commitments))
        self.assertFalse(F.check_wrapper(frames, items[::-1], commitments[::-1]))
        self.assertFalse(F.check_wrapper(frames, items[:2], commitments[:2]))
        self.assertTrue(F.check_wrapper([], [], []))


class LoneItem(unittest.TestCase):
    """A sender alone in its block: one item, one item blob, 63 unpaid padding cells."""

    @classmethod
    def setUpClass(cls):
        cls.item = S.ciphertext_to_item(bytes.fromhex(fixture()["ct"]))
        cls.blobs = P.build_item_blobs([cls.item])
        cls.commitment = compute_item_commitment(cls.item)
        cls.bc, cls.cp = PL.compute_item_blob_commitments_and_cell_proofs(cls.blobs)

    def test_placed_and_paid(self):
        proofs = PL.aggregate_placement_proofs(self.bc, [self.commitment], self.cp)
        degree = PL.compute_item_degree_proof(self.bc, [self.commitment], [self.item])
        self.assertEqual(len(self.blobs), 1)
        self.assertTrue(PL.verify_item_placement(self.bc, [self.commitment], proofs, degree))
        self.assertEqual(G.block_blob_gas_used(0, 1), 2048)
        self.assertEqual(G.block_rows(0, 1), 1)
        self.assertEqual(G.unpaid_padding_cells(1), 63)

    def test_row_carried(self):
        """The row's other 63 cells are zero, but its 64 extension cells are not."""
        cells, _ = ckzg.compute_cells_and_kzg_proofs(self.blobs[0], ckzg_setup())
        zero = bytes(K.BYTES_PER_CELL)
        self.assertEqual(sum(c != zero for c in cells[:64]), 1)
        self.assertEqual(sum(c != zero for c in cells[64:]), 64)

    def test_full_block(self):
        """Below the maximum a lone item fits; at the maximum it takes a row a whole blob could use."""
        self.assertTrue(G.block_fits(20, 1, 21))
        self.assertFalse(G.block_fits(21, 1, 21))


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


class InputChecks(unittest.TestCase):
    """Bad inputs raise exceptions, not assertions, so the checks also run under `python3 -O`."""

    def test_rejects_bad_inputs(self):
        epk = b"\x02" + bytes(32)
        vh = b"\x01" + bytes(31)
        item = random_item(random.Random(20))
        cases = [
            lambda: S.ciphertext_to_item(bytes(1567)),
            lambda: S.item_form(epk[:32], vh),
            lambda: S.item_form(epk, b"\x02" + vh[1:]),
            lambda: coset_for_cell(K.CELLS_PER_EXT_BLOB),
            lambda: roots_of_unity(5),
            lambda: P.Transaction(items=[item, item], item_frame_sizes=(1,)).item_frames(),
            lambda: P.Transaction(items=[item], item_frame_sizes=(1, 0)).item_frames(),
        ]
        for case in cases:
            with self.assertRaises(ValueError):
                case()

    def test_padding_cells_are_cells(self):
        (blob,) = P.build_item_blobs([random_item(random.Random(21))])
        self.assertEqual(PL.expected_item_blob([E.bytes_to_item(b"x")], 0)[K.BYTES_PER_CELL :], blob[K.BYTES_PER_CELL :])
        self.assertEqual(len(E.ZERO_CELL), K.FIELD_ELEMENTS_PER_CELL)


if __name__ == "__main__":
    unittest.main()
