"""Item commitments and versioned hashes."""

import hashlib

import ckzg

from .constants import FIELD_ELEMENTS_PER_ITEM, VERSIONED_HASH_VERSION_KZG
from .encoding import Item, item_coefficients, item_replica_blob
from .kzg import ckzg_setup, g1_lincomb, g1_monomial, g1_to_bytes


def kzg_to_versioned_hash(commitment: bytes) -> bytes:
    """EIP-4844 `kzg_to_versioned_hash`."""
    return VERSIONED_HASH_VERSION_KZG + hashlib.sha256(commitment).digest()[1:]


def compute_item_commitment(item: Item) -> bytes:
    """The KZG commitment to the item's polynomial, via c-kzg on the item's replica blob."""
    return ckzg.blob_to_kzg_commitment(item_replica_blob(item), ckzg_setup())


def compute_item_commitment_msm(item: Item) -> bytes:
    """The same commitment as sum(c_i * [tau^i]_1) over the item's 64 coefficients."""
    coefficients = item_coefficients(item)
    points = [g1_monomial(i) for i in range(FIELD_ELEMENTS_PER_ITEM)]
    return g1_to_bytes(g1_lincomb(points, coefficients))


def item_versioned_hash(item: Item) -> bytes:
    return kzg_to_versioned_hash(compute_item_commitment(item))
