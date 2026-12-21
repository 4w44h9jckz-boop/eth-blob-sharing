"""The KZG backends: c-kzg-4844 for commitments and cell proofs, py_ecc for group arithmetic and pairings.

The trusted setup is c-kzg-4844's `src/trusted_setup.txt` at tag v2.1.8, the output of the EIP-4844
ceremony: 4,096 G1 points in Lagrange form, 65 G2 points and 4,096 G1 points in monomial form.
"""

import hashlib
from functools import lru_cache
from pathlib import Path

import ckzg
from py_ecc import optimized_bls12_381 as curve
from py_ecc.bls.point_compression import compress_G1, decompress_G1, decompress_G2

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
    assert int(lines[0]) == N_G1 and int(lines[1]) == N_G2
    return tuple(lines[2:])


@lru_cache(maxsize=None)
def ckzg_setup():
    return ckzg.load_trusted_setup(str(TRUSTED_SETUP_PATH), 0)


def _g2(i: int):
    h = _setup_lines()[N_G1 + i]
    z = bytes.fromhex(h)
    return decompress_G2((int.from_bytes(z[:48], "big"), int.from_bytes(z[48:], "big")))


@lru_cache(maxsize=None)
def g2_generator():
    return _g2(0)


@lru_cache(maxsize=None)
def g2_tau_pow_64():
    """[tau^64]_2, the 65th G2 point; every cell proof's vanishing polynomial x^64 - c needs it."""
    return _g2(64)


@lru_cache(maxsize=None)
def g1_monomial(i: int):
    return decompress_G1(int(_setup_lines()[N_G1 + N_G2 + i], 16))


def g1_from_bytes(b: bytes):
    assert len(b) == 48
    return decompress_G1(int.from_bytes(b, "big"))


def g1_to_bytes(p) -> bytes:
    return compress_G1(p).to_bytes(48, "big")


def g1_lincomb(points: list, scalars: list):
    """sum(s * P); py_ecc has no MSM, so this is a plain loop."""
    acc = curve.Z1
    for p, s in zip(points, scalars):
        if s % curve.curve_order:
            acc = curve.add(acc, curve.multiply(p, s % curve.curve_order))
    return acc


def pairing_check(p1, q1, p2, q2) -> bool:
    """e(p1, q1) == e(p2, q2), for G1 points p and G2 points q."""
    return curve.pairing(q1, p1) == curve.pairing(q2, p2)


def g1_add(a, b):
    return curve.add(a, b)


def g1_neg(a):
    return curve.neg(a)


G1_IDENTITY = curve.Z1
