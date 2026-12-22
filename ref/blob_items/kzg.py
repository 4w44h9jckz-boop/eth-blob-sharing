"""The KZG backends: c-kzg-4844 for commitments and cell proofs, py_ecc for group arithmetic and pairings.

The trusted setup is c-kzg-4844's `src/trusted_setup.txt` at tag v2.1.8, the output of the EIP-4844
ceremony: 4,096 G1 points in Lagrange form, 65 G2 points and 4,096 G1 points in monomial form.
"""

import hashlib
from functools import lru_cache
from pathlib import Path

import ckzg
from py_ecc import optimized_bls12_381 as curve
from py_ecc.bls.point_compression import compress_G1, compress_G2, decompress_G1, decompress_G2

TRUSTED_SETUP_PATH = Path(__file__).with_name("trusted_setup.txt")
TRUSTED_SETUP_SHA256 = "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7"

N_G1 = 4096
N_G2 = 65


@lru_cache(maxsize=None)
def _setup_lines() -> tuple:
    raw = TRUSTED_SETUP_PATH.read_bytes()
    if hashlib.sha256(raw).hexdigest() != TRUSTED_SETUP_SHA256:
        raise RuntimeError("trusted_setup.txt is not c-kzg-4844 v2.1.8's")
    lines = raw.decode().split()
    if int(lines[0]) != N_G1 or int(lines[1]) != N_G2:
        raise RuntimeError("trusted_setup.txt has unexpected point counts")
    return tuple(lines[2:])


@lru_cache(maxsize=None)
def ckzg_setup():
    return ckzg.load_trusted_setup(str(TRUSTED_SETUP_PATH), 0)


@lru_cache(maxsize=None)
def g2_power(i: int):
    """[tau^i]_2 for i in 0..64, the setup's G2 points in monomial form."""
    if not 0 <= i < N_G2:
        raise ValueError("the setup has G2 powers 0 to 64 only")
    z = bytes.fromhex(_setup_lines()[N_G1 + i])
    return decompress_G2((int.from_bytes(z[:48], "big"), int.from_bytes(z[48:], "big")))


def g2_generator():
    return g2_power(0)


def g2_tau():
    """[tau]_2, which the degree check pairs with the combined item commitments."""
    return g2_power(1)


def g2_tau_pow_64():
    """[tau^64]_2, the 65th G2 point; every cell proof's vanishing polynomial x^64 - c needs it."""
    return g2_power(64)


@lru_cache(maxsize=None)
def g1_monomial(i: int):
    return decompress_G1(int(_setup_lines()[N_G1 + N_G2 + i], 16))


def g1_generator():
    return g1_monomial(0)


def g1_from_bytes(b: bytes):
    """A compressed G1 point, checked to be on the curve (py_ecc) and in the subgroup (here),
    as consensus-specs `validate_kzg_g1` requires."""
    if len(b) != 48:
        raise ValueError("a G1 point is 48 bytes")
    p = decompress_G1(int.from_bytes(b, "big"))
    if not curve.is_inf(curve.multiply(p, curve.curve_order)):
        raise ValueError("G1 point not in the subgroup")
    return p


def g1_to_bytes(p) -> bytes:
    return compress_G1(p).to_bytes(48, "big")


def g2_from_bytes(b: bytes):
    """A compressed G2 point, checked to be on the twist (py_ecc) and in the subgroup (here)."""
    if len(b) != 96:
        raise ValueError("a G2 point is 96 bytes")
    p = decompress_G2((int.from_bytes(b[:48], "big"), int.from_bytes(b[48:], "big")))
    if not curve.is_inf(curve.multiply(p, curve.curve_order)):
        raise ValueError("G2 point not in the subgroup")
    return p


def g2_to_bytes(p) -> bytes:
    z1, z2 = compress_G2(p)
    return z1.to_bytes(48, "big") + z2.to_bytes(48, "big")


def g1_lincomb(points: list, scalars: list):
    """sum(s * P); py_ecc has no MSM, so this is a plain loop."""
    acc = curve.Z1
    for p, s in zip(points, scalars):
        if s % curve.curve_order:
            acc = curve.add(acc, curve.multiply(p, s % curve.curve_order))
    return acc


def g2_lincomb(points: list, scalars: list):
    acc = curve.Z2
    for p, s in zip(points, scalars):
        if s % curve.curve_order:
            acc = curve.add(acc, curve.multiply(p, s % curve.curve_order))
    return acc


def pairing_check(p1, q1, p2, q2) -> bool:
    """e(p1, q1) == e(p2, q2), for G1 points p and G2 points q."""
    return curve.pairing(q1, p1) == curve.pairing(q2, p2)

