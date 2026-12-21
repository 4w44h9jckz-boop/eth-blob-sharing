"""The item frame: an EIP-8141 frame that lists a transaction's items by versioned hash.

EIP-8141 encodes frames as [[mode, flags, target, limits, value, data], ...] with limits =
[execution, state], and accepts the modes DEFAULT 0, VERIFY 1, SENDER 2 and PROOF 3. Another EIP
adds a mode by adding its value to that set. Drafts in ethereum/EIPs claim 4 (EIP-7906), 5 (EIP-8288
and EIP-8209), 6 (EIP-8209) and 8 (EIP-8425). This EIP adds ITEM_FRAME_MODE, whose value here, 7, is
provisional.

An item frame's data is the concatenation of 32-byte versioned hashes. The frame is not executed. A
transaction's items are the hashes of its item frames, in frame order and then in data order, and
its network wrapper carries the items themselves in that order.
"""

from dataclasses import dataclass
from typing import Optional

import ckzg

from .commitment import kzg_to_versioned_hash
from .constants import (
    FLOOR_GAS_PER_BYTE,
    G1_POINT_AT_INFINITY,
    ITEM_COMMITMENT_BYTES,
    MAX_ITEMS_PER_TRANSACTION,
    STANDARD_TOKEN_COST,
    VERSIONED_HASH_VERSION_KZG,
)
from .encoding import field_elements_to_bytes
from .kzg import ckzg_setup

# EIP-8141
DEFAULT, VERIFY, SENDER, PROOF = 0, 1, 2, 3
ATOMIC_BATCH_FLAG = 1 << 2
FRAME_TX_PER_FRAME_COST = 475

# This EIP, provisional
ITEM_FRAME_MODE = 7

VALID_MODES = (DEFAULT, VERIFY, SENDER, PROOF, ITEM_FRAME_MODE)


@dataclass(frozen=True)
class Frame:
    mode: int
    flags: int = 0
    target: Optional[bytes] = None
    limits: tuple = (0, 0)
    value: int = 0
    data: bytes = b""


def _rlp_int(n: int) -> bytes:
    return b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")


def rlp_encode(x) -> bytes:
    """RLP of a byte string or a list; integers go through _rlp_int first."""
    if isinstance(x, int):
        x = _rlp_int(x)
    if isinstance(x, (bytes, bytearray)):
        if len(x) == 1 and x[0] < 0x80:
            return bytes(x)
        return _length_prefix(len(x), 0x80) + bytes(x)
    payload = b"".join(rlp_encode(e) for e in x)
    return _length_prefix(len(payload), 0xC0) + payload


def _length_prefix(n: int, offset: int) -> bytes:
    if n <= 55:
        return bytes([offset + n])
    length = _rlp_int(n)
    return bytes([offset + 55 + len(length)]) + length


def encode_frame(frame: Frame) -> bytes:
    """A frame as EIP-8141 encodes it; an absent target is the empty string."""
    target = b"" if frame.target is None else frame.target
    return rlp_encode([frame.mode, frame.flags, target, [frame.limits[0], frame.limits[1]], frame.value, frame.data])


def item_frame(versioned_hashes: list) -> Frame:
    return Frame(mode=ITEM_FRAME_MODE, data=b"".join(versioned_hashes))


def frame_hashes(frame: Frame) -> list:
    return [frame.data[i : i + 32] for i in range(0, len(frame.data), 32)]


def check_frames(frames: list) -> None:
    """EIP-8141's mode set and proof-frame order, and this EIP's item frame rules. Raises ValueError."""
    for i, frame in enumerate(frames):
        if frame.mode not in VALID_MODES:
            raise ValueError("unknown frame mode")
        if frame.mode == PROOF and i > 0 and frames[i - 1].mode != PROOF:
            raise ValueError("a proof frame must follow only proof frames")
        if frame.mode != ITEM_FRAME_MODE:
            continue
        if len(frame.data) == 0 or len(frame.data) % 32 != 0:
            raise ValueError("item frame data must be a non-empty concatenation of 32-byte hashes")
        if any(h[:1] != VERSIONED_HASH_VERSION_KZG for h in frame_hashes(frame)):
            raise ValueError("item versioned hash must have version 0x01")
        if frame.target is not None or frame.value != 0 or frame.flags != 0 or tuple(frame.limits) != (0, 0):
            raise ValueError("item frame must have no target, zero value, zero flags and zero limits")
        if i > 0 and frames[i - 1].flags & ATOMIC_BATCH_FLAG:
            raise ValueError("item frame must not be part of an atomic batch")
    if len(transaction_items(frames)) > MAX_ITEMS_PER_TRANSACTION:
        raise ValueError("too many items in one transaction")


def transaction_items(frames: list) -> list:
    """items(tx): the versioned hashes of the item frames, in frame order, then data order."""
    return [h for f in frames if f.mode == ITEM_FRAME_MODE for h in frame_hashes(f)]


def block_item_versioned_hashes(transactions_frames: list) -> list:
    """The list the execution layer checks against the consensus layer's: items(tx) over the block."""
    return [h for frames in transactions_frames for h in transaction_items(frames)]


def tokens_in(data: bytes) -> int:
    """EIP-8141's tokens_in (EIP-7976): one token per zero byte, four per non-zero byte."""
    zero = data.count(0)
    return zero + 4 * (len(data) - zero)


def frame_intrinsic_gas(frame: Frame) -> tuple:
    """EIP-8141's per-frame share of intrinsic gas, (standard, floor), for a frame with no value:
    FRAME_TX_PER_FRAME_COST plus its data at STANDARD_TOKEN_COST per token, and its encoded length at
    FLOOR_GAS_PER_BYTE."""
    standard = FRAME_TX_PER_FRAME_COST + STANDARD_TOKEN_COST * tokens_in(frame.data)
    floor = FLOOR_GAS_PER_BYTE * len(encode_frame(frame))
    return standard, floor


def item_commitment_gas(item_count: int) -> tuple:
    """This EIP's charge for the 48-byte commitment each item keeps in history, (standard, floor):
    48 non-zero bytes at 4 tokens each, and at FLOOR_GAS_PER_BYTE."""
    return (
        item_count * ITEM_COMMITMENT_BYTES * 4 * STANDARD_TOKEN_COST,
        item_count * ITEM_COMMITMENT_BYTES * FLOOR_GAS_PER_BYTE,
    )


def item_frame_gas(frame: Frame) -> tuple:
    """What an item frame and its items add to a transaction's intrinsic gas, (standard, floor)."""
    s, f = frame_intrinsic_gas(frame)
    cs, cf = item_commitment_gas(len(frame_hashes(frame)))
    return s + cs, f + cf


def check_wrapper(frames: list, items: list, item_commitments: list) -> bool:
    """A mempool node's check of the network wrapper's items against the signed transaction."""
    hashes = transaction_items(frames)
    n = len(hashes)
    if len(items) != n or len(item_commitments) != n:
        return False
    if any(kzg_to_versioned_hash(c) != h for c, h in zip(item_commitments, hashes)):
        return False
    if n == 0:
        return True
    cells = [field_elements_to_bytes(item) for item in items]
    return ckzg.verify_cell_kzg_proof_batch(item_commitments, [0] * n, cells, [G1_POINT_AT_INFINITY] * n, ckzg_setup())
