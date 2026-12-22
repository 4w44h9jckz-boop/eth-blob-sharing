---
eip: IIII
title: Blob items
description: Transactions put cell-sized items in shared blobs at 1/64 of a blob each, packed by the builder and checked by every node
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: Core
created: 2026-12-21
requires: 4844, 7594, 7732, 8141
---

## Abstract

A transaction whose data is much smaller than a blob can put it in a blob shared with other transactions, and pay for its share alone.
An [EIP-8141](./eip-8141.md) frame transaction lists up to 64 items in item frames, each by the versioned hash of a KZG commitment to the item's polynomial of degree below 64, and its network wrapper carries the items.
An item is 64 field elements, the size of one [EIP-7594](./eip-7594.md) cell, and pays 2,048 blob gas, 1/64 of a blob, however many other items its block holds.
The builder packs the block's items, in block order, into item blobs of 64 cells.
In each cell it writes the item's polynomial evaluated on that cell's coset, so the cell's own KZG proof against the blob commitment also proves the item, wherever the item lands.
Each block with items carries 64 aggregated cell proofs and one degree proof, which every node checks with four pairings and no blob data.
Senders do not coordinate and no aggregator is involved: a sender alone in its block is placed and charged in the same way as one among hundreds.
Item blobs are ordinary blobs for sampling, custody and retention.

## Motivation

Blob space is sold by the blob.
A blob holds 4,096 field elements and pays `GAS_PER_BLOB` = 131,072 blob gas ([EIP-4844](./eip-4844.md)), however little of it is used.
A transaction with a few kilobytes that off-chain readers need and no contract reads has three options:

- calldata, priced as execution gas and kept in history permanently;
- a blob of its own, paid for in full whatever it uses;
- an aggregator, which packs pieces from many senders into one blob.

[ERC-8441](./eip-8441.md) stealth payments with `schemeId` 3 show the problem.
Each payment announces a 1,568-byte ML-KEM-1024 ciphertext.
[ERC-BBBB](./eip-BBBB.md) moves the ciphertext from calldata to a blob and reports announcement gas falling from 88,170 to 29,169 at Prague.
The ciphertext fills 51 field elements, about 1.2% of the blob, and a sender alone pays for all 4,096.

An aggregator removes the waste and adds a party between the sender and the chain.
It learns which sender submitted which piece, it can drop or delay any piece, and it has to be paid outside the protocol.
Application-level schemes also leave the placement unchecked.
[ERC-8179](./eip-8179.md) says its declarations "should be treated as claims, not guarantees".
The blob aggregation design of ethresear.ch topic 21624 says "there is no guarantee that the Blob Aggregator actually includes the blob shard in the blob", and lists support in the protocol, "potentially as a new transaction type", as one option.

The same granularity problem affects small rollups.
Ethresear.ch topic 22659 reports Taiko blob fill rates of "approximately 7%, 33%, and 55%" in one sequence of submissions.
Topic 20619 simulates blob sharing and reports "at least 85% cost savings in DA" for all rollups it studied.

This EIP makes sharing a blob part of the protocol.
A transaction lists its items, and its network wrapper carries them.
The builder packs every included transaction's items into shared blobs at positions fixed by block order, and every node checks the packing against the commitments the senders signed.
Senders do not coordinate.
An item's price does not depend on who else is in the block, and a sender alone in its block is included and charged in the same way as one among many.
A builder that leaves out an item cannot include its transaction.
For ERC-8441, one frame transaction pays the stealth address, announces the payment and carries the ciphertext.
The announcement names the ciphertext by the item's versioned hash, 65 bytes with the ephemeral public key, and the payment pays 2,048 blob gas.

The EIP is for data that off-chain readers need and contracts do not read, from about a hundred bytes to 126,976 bytes per transaction.
[Scope](#scope) lists what it leaves out.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation and sources

`[x]_1` and `[x]_2` are `x` times the generators of G1 and G2 of BLS12-381.
`tau` is the secret of the EIP-4844 trusted setup, so `KZG_SETUP_G1_MONOMIAL[i]` is `[tau^i]_1` and `KZG_SETUP_G2_MONOMIAL[i]` is `[tau^i]_2`, the latter for `i` up to 64.

Names not defined here come from:

- EIP-4844 and EIP-7594;
- EIP-8141, for the frame transaction, its frames, modes and frame receipts, `ATOMIC_BATCH_FLAG`, `FRAME_TX_PER_FRAME_COST`, `STANDARD_TOKEN_COST`, `FLOOR_GAS_PER_BYTE`, `frame_tx_intrinsic_gas`, `calldata_floor_gas`, the fee budget and the introspection instructions;
- the consensus-specs Deneb polynomial commitments specification and the Fulu sampling specification at commit [`9d377fd5`](https://github.com/ethereum/consensus-specs/blob/9d377fd53d029536e57cfda1a4d2c700c59f86bf/specs/fulu/polynomial-commitments-sampling.md), which EIP-7594 pins: `Cell`, `CellIndex`, `CosetEvals`, `coset_for_cell`, `coset_shift_for_cell`, `cell_to_coset_evals`, `coset_evals_to_cell`, `interpolate_polynomialcoeff`, `evaluate_polynomialcoeff`, `g1_lincomb`, `compute_powers`, `hash_to_bls_field`, `bls_field_to_bytes`, `bytes_to_kzg_commitment`, `bytes_to_kzg_proof`, `KZG_SETUP_G1_MONOMIAL`, `KZG_SETUP_G2_MONOMIAL`, `KZG_ENDIANNESS`;
- the consensus-specs Gloas specification at commit [`518f3954`](https://github.com/ethereum/consensus-specs/blob/518f3954360f78c6f9842d5d16169720aa3490fd/specs/gloas/beacon-chain.md), for [EIP-7732](./eip-7732.md): `ExecutionPayloadBid`, `ExecutionPayloadEnvelope`, `NewPayloadRequest` and `verify_execution_payload_envelope`.

### 2. Parameters

| Name | Value | Note |
|---|---|---|
| `FORK_TIMESTAMP` | TBD | |
| `FIELD_ELEMENTS_PER_ITEM` | `FIELD_ELEMENTS_PER_CELL` (64) | |
| `BYTES_PER_ITEM` | `BYTES_PER_CELL` (2,048) | |
| `ITEMS_PER_BLOB` | `FIELD_ELEMENTS_PER_BLOB // FIELD_ELEMENTS_PER_ITEM` (64) | |
| `GAS_PER_ITEM` | `GAS_PER_BLOB // ITEMS_PER_BLOB` (2,048) | blob gas |
| `MAX_ITEMS_PER_TX` | `ITEMS_PER_BLOB` (64) | |
| `ITEM_FRAME_MODE` | 7 | frame mode, provisional |
| `ITEM_COMMITMENT_BYTES` | 48 | the commitment each item keeps in the payload envelope |
| `MAX_ITEM_COMMITMENTS_PER_BLOCK` | `MAX_BLOB_COMMITMENTS_PER_BLOCK * ITEMS_PER_BLOB` | an SSZ list limit, not a block limit |
| `PLACEMENT_CHALLENGE_DOMAIN` | `b'BLOB_ITEM_PLACEMENT_V1_R'` | |
| `PLACEMENT_BATCH_DOMAIN` | `b'BLOB_ITEM_PLACEMENT_V1_S'` | |
| `G2_POINT_AT_INFINITY` | `b'\xc0' + b'\x00' * 95` | the compressed G2 point at infinity |
| `ITEM_WRAPPER_VERSION` | 2 | |

Drafts in the EIPs repository, at commit `9d3f9505` of 2026-12-20, claim frame modes 4 (`ASSERT`, [EIP-7906](./eip-7906.md)), 5 (`DEP_VERIFY_FRAME_MODE`, [EIP-8288](./eip-8288.md), and `COMMIT`, [EIP-8209](./eip-8209.md)), 6 (`REVEAL`, EIP-8209) and 8 (`RECOVER`, [EIP-8425](./eip-8425.md)).
EIP-8288 and EIP-8209 both claim 5, and none claims 7.

### 3. Items

An item is a `Cell`: 64 field elements, each a 32-byte big-endian integer below `BLS_MODULUS`.
How an application lays its bytes over field elements is not part of this EIP.

The item's polynomial is the polynomial of degree below 64 that takes the item's `i`-th field element at the `i`-th point of `coset_for_cell(0)`.
That coset is the subgroup of 64th roots of unity, in bit-reversed order.
The item commitment is the KZG commitment to that polynomial, and the item versioned hash is its versioned hash.

```python
def item_to_polynomialcoeff(item: Cell) -> PolynomialCoeff:
    return interpolate_polynomialcoeff(coset_for_cell(CellIndex(0)), cell_to_coset_evals(item))


def compute_item_commitment(item: Cell) -> KZGCommitment:
    return g1_lincomb(KZG_SETUP_G1_MONOMIAL[:FIELD_ELEMENTS_PER_ITEM], item_to_polynomialcoeff(item))


def item_versioned_hash(item_commitment: KZGCommitment) -> VersionedHash:
    return kzg_to_versioned_hash(item_commitment)
```

Placed in cell `j`, an item is its polynomial's values on cell `j`'s coset.
Cell 0 holds the item's field elements as they are.

```python
def item_to_cell(item: Cell, cell_index: CellIndex) -> Cell:
    coeff = item_to_polynomialcoeff(item)
    return coset_evals_to_cell(CosetEvals([evaluate_polynomialcoeff(coeff, z) for z in coset_for_cell(cell_index)]))


def cell_to_item(cell: Cell, cell_index: CellIndex) -> Cell:
    coeff = interpolate_polynomialcoeff(coset_for_cell(cell_index), cell_to_coset_evals(cell))
    return coset_evals_to_cell(CosetEvals([evaluate_polynomialcoeff(coeff, z) for z in coset_for_cell(CellIndex(0))]))
```

For `j` below 64, cell `j` of a blob's extension is the blob's field elements `64j` to `64j + 63`.
The blob holds its polynomial's values on the 4,096th roots of unity in bit-reversed order, and `coset_for_cell(j)` is entries `64j` to `64j + 63` of the 8,192nd roots of unity in bit-reversed order, whose first 4,096 entries are the 4,096th roots in bit-reversed order.
An item's replica blob is the blob whose cell `j` is `item_to_cell(item, j)` for every `j` below 64.
Its polynomial is the item's, so `blob_to_kzg_commitment` of the replica blob equals `compute_item_commitment(item)`.
The item versioned hash has version `VERSIONED_HASH_VERSION_KZG`, and the EIP-4844 point evaluation precompile opens it unchanged.

### 4. Transactions

#### 4.1 Item frames

From `FORK_TIMESTAMP`, EIP-8141 accepts frames with mode `ITEM_FRAME_MODE`, in addition to the modes it accepts.
Such a frame is an item frame.
Its `data` is the concatenation of the versioned hashes of one or more items.
The EIP-8141 payload, its signature hash and its encoding of frames are unchanged.

```python
def frame_item_hashes(frame: Frame) -> Sequence[VersionedHash]:
    return [frame.data[i:i + 32] for i in range(0, len(frame.data), 32)]


def item_hashes(tx: FrameTx) -> Sequence[VersionedHash]:
    return [h for frame in tx.frames if frame.mode == ITEM_FRAME_MODE for h in frame_item_hashes(frame)]
```

`item_hashes(tx)` lists the transaction's items in frame order and, within a frame, in the order of its data.
A transaction MAY list the same versioned hash more than once, and each listed item is placed and paid for.

#### 4.2 Constraints

These are added to EIP-8141's static constraints, for each frame `frame` at index `i`:

```python
if frame.mode == ITEM_FRAME_MODE:
    assert len(frame.data) > 0 and len(frame.data) % 32 == 0
    for h in frame_item_hashes(frame):
        assert h[0] == VERSIONED_HASH_VERSION_KZG
    assert frame.target is None
    assert frame.value == 0 and frame.flags == 0
    assert frame.limits.execution == 0 and frame.limits.state == 0
    assert i == 0 or not tx.frames[i - 1].flags & ATOMIC_BATCH_FLAG
```

and, for the transaction:

```python
assert len(item_hashes(tx)) <= MAX_ITEMS_PER_TX
```

An item frame is not part of an atomic batch.
EIP-8141's rule that proof frames lead the frame list applies, so no item frame precedes a proof frame.
The EIP-7594 limit on blobs per transaction applies to `blob_versioned_hashes` only.

#### 4.3 Gas and fees

An item frame pays `FRAME_TX_PER_FRAME_COST` and its `data` in `frame_tx_intrinsic_gas`, and its encoded length in `calldata_floor_gas`, as every frame does under EIP-8141.
Each item also pays for its commitment, which the payload envelope keeps:

```python
item_count = len(item_hashes(tx))

# Added to EIP-8141's frame_tx_intrinsic_gas: 48 non-zero bytes of frame data per item.
item_commitment_gas = item_count * ITEM_COMMITMENT_BYTES * 4 * STANDARD_TOKEN_COST  # 768 per item

# Added to EIP-8141's calldata_floor_gas.
item_commitment_floor_gas = item_count * ITEM_COMMITMENT_BYTES * FLOOR_GAS_PER_BYTE  # 3,072 per item

# Replaces blob_gas in EIP-8141's fee budget.
blob_gas = len(tx.blob_versioned_hashes) * GAS_PER_BLOB + item_count * GAS_PER_ITEM
```

`required_max_fee`, `max_cost` and the validity check against `max_fee` are those of EIP-8141, with this `blob_gas`.
The payer is charged `blob_gas * blob_base_fee`, which is burned.
Items count towards `blob_gas_used` and the block's row limit as section 7.1 specifies.
EIP-8141's other rules for blob-carrying transactions apply to transactions with non-empty `blob_versioned_hashes` only.

#### 4.4 Execution

An item frame is not executed: when execution reaches it in frame order, it calls no code, charges no account access and reads no state.
It produces an EIP-8141 frame receipt with `status` 1, execution and state gas used 0, and no logs.

Code reads a transaction's items with EIP-8141's introspection instructions.
`FRAMEPARAM` with `FRAMEPARAM_MODE` returns `ITEM_FRAME_MODE` for an item frame and with `FRAMEPARAM_DATA_LENGTH` the length of its data, and `FRAMEDATALOAD` and `FRAMEDATACOPY` read its versioned hashes.
No instruction is added.
`BLOBHASH` and `TXPARAM_BLOB_COUNT` are unchanged and see whole blobs only.

### 5. Network wrapper

A frame transaction with items propagates in this form:

```
rlp([tx_payload_body, wrapper_version, blobs, commitments, cell_proofs, items, item_commitments])
```

`wrapper_version` is `ITEM_WRAPPER_VERSION`.
`blobs`, `commitments` and `cell_proofs` are those of the EIP-7594 wrapper, and empty lists when the transaction has no blobs.
`items` holds the transaction's items as 2,048-byte cells and `item_commitments` their commitments, both in the order of `item_hashes(tx)`.
A frame transaction with blobs and no items uses the EIP-7594 wrapper, and one with neither uses the plain payload, as EIP-8141 specifies.

A node that receives the wrapper MUST check:

```python
hashes = item_hashes(tx)
n = len(hashes)
assert len(items) == n and len(item_commitments) == n
for i in range(n):
    assert item_versioned_hash(item_commitments[i]) == hashes[i]
assert verify_cell_kzg_proof_batch(item_commitments, [CellIndex(0)] * n, items, [G1_POINT_AT_INFINITY] * n)
```

The last line checks each item as cell 0 of its replica blob, whose cell proofs are all the point at infinity.
It holds if and only if each commitment is to the item's polynomial of degree below 64.

### 6. Placement

#### 6.1 Item blobs

A block's items are `item_hashes(tx)` of its transactions, concatenated in block order.
With `N` items, the block has `B = (N + ITEMS_PER_BLOB - 1) // ITEMS_PER_BLOB` item blobs.
The block's `k`-th item goes to item blob `k // ITEMS_PER_BLOB`, cell `k % ITEMS_PER_BLOB`.
The cells after the last item are zero.

```python
def compute_item_blobs(items: Sequence[Cell]) -> Sequence[Blob]:
    blobs = []
    for b in range((len(items) + ITEMS_PER_BLOB - 1) // ITEMS_PER_BLOB):
        cells = []
        for j in range(ITEMS_PER_BLOB):
            k = b * ITEMS_PER_BLOB + j
            cells.append(item_to_cell(items[k], CellIndex(j)) if k < len(items) else Cell())
        blobs.append(Blob(b"".join(cells)))
    return blobs
```

The block's blob list, `ExecutionPayloadBid.blob_kzg_commitments`, holds the commitments of the whole blobs, in the order of their versioned hashes in the block's transactions, followed by the commitments of the item blobs in order.
An item blob is a blob for data column sidecars, custody, sampling, the payload timeliness committee and retention.

#### 6.2 Placement proofs

The builder computes each item blob's 128 cell proofs with `compute_cells_and_kzg_proofs`, as for any blob, and publishes them in the data column sidecars.
It also computes 64 placement proofs, the `j`-th the combination of the item blobs' `j`-th cell proofs with powers of a challenge `r`, and one degree proof.

```python
def compute_placement_challenge(item_blob_commitments: Sequence[KZGCommitment],
                                item_commitments: Sequence[KZGCommitment]) -> BLSFieldElement:
    data = (
        PLACEMENT_CHALLENGE_DOMAIN
        + int.to_bytes(len(item_commitments), 8, KZG_ENDIANNESS)
        + b"".join(item_blob_commitments)
        + b"".join(item_commitments)
    )
    return hash_to_bls_field(data)


def compute_placement_batch_challenge(r: BLSFieldElement, placement_proofs: Sequence[KZGProof]) -> BLSFieldElement:
    return hash_to_bls_field(PLACEMENT_BATCH_DOMAIN + bls_field_to_bytes(r) + b"".join(placement_proofs))


def compute_item_placement_proofs(item_blob_commitments: Sequence[KZGCommitment],
                                  item_commitments: Sequence[KZGCommitment],
                                  cell_proofs: Sequence[Sequence[KZGProof]]) -> Sequence[KZGProof]:
    # cell_proofs[b][j] is the proof of cell j of item blob b.
    r = compute_placement_challenge(item_blob_commitments, item_commitments)
    weights = compute_powers(r, len(item_blob_commitments))
    return [
        g1_lincomb([cell_proofs[b][j] for b in range(len(item_blob_commitments))], weights)
        for j in range(ITEMS_PER_BLOB)
    ]


def g2_lincomb(points: Sequence[Bytes96], scalars: Sequence[BLSFieldElement]) -> Bytes96:
    return bls.G2_to_bytes96(bls.multi_exp([bls.bytes96_to_G2(p) for p in points], scalars))


def compute_item_degree_proof(item_blob_commitments: Sequence[KZGCommitment],
                              item_commitments: Sequence[KZGCommitment],
                              items: Sequence[Cell]) -> Bytes96:
    if len(items) == 0:
        return G2_POINT_AT_INFINITY
    r = compute_placement_challenge(item_blob_commitments, item_commitments)
    weights = compute_powers(r, len(items))
    combined = [BLSFieldElement(0)] * FIELD_ELEMENTS_PER_ITEM
    for w, item in zip(weights, items):
        for i, c in enumerate(item_to_polynomialcoeff(item)):
            combined[i] += w * c
    # [tau * sum_k r^k Q_k(tau)]_2, from the setup's G2 powers 1 to 64
    return g2_lincomb(KZG_SETUP_G2_MONOMIAL[1:FIELD_ELEMENTS_PER_ITEM + 1], combined)
```

#### 6.3 Placement check

Every node runs this check, with no blob data.

```python
def verify_item_placement(item_blob_commitments: Sequence[KZGCommitment],
                          item_commitments: Sequence[KZGCommitment],
                          placement_proofs: Sequence[KZGProof],
                          degree_proof: Bytes96) -> bool:
    n = len(item_commitments)
    if n == 0:
        return (len(item_blob_commitments) == 0 and len(placement_proofs) == 0
                and degree_proof == G2_POINT_AT_INFINITY)
    if len(item_blob_commitments) != (n + ITEMS_PER_BLOB - 1) // ITEMS_PER_BLOB:
        return False
    if len(placement_proofs) != ITEMS_PER_BLOB:
        return False
    for c in list(item_blob_commitments) + list(item_commitments):
        bytes_to_kzg_commitment(c)
    for p in placement_proofs:
        bytes_to_kzg_proof(p)
    degree_point = bls.bytes96_to_G2(degree_proof)  # rejects a point outside the subgroup

    r = compute_placement_challenge(item_blob_commitments, item_commitments)
    s = compute_placement_batch_challenge(r, placement_proofs)
    r_powers = compute_powers(r, n)  # n >= the number of item blobs
    s_powers = compute_powers(s, ITEMS_PER_BLOB)
    s_sum = sum(s_powers, BLSFieldElement(0))

    # For each j, with X_j = sum_b r^b (C_b - K_{64b+j}), and K = 0 past the last item:
    #     e(X_j, [1]_2) == e(P_j, [tau^64 - h_j^64]_2)
    # The 64 equations, combined with powers of s:
    #     e(sum_j s^j (X_j + h_j^64 P_j), [1]_2) == e(sum_j s^j P_j, [tau^64]_2)
    points, scalars = [], []
    for b, c in enumerate(item_blob_commitments):
        points.append(c)
        scalars.append(r_powers[b] * s_sum)
    for k, c in enumerate(item_commitments):
        b, j = divmod(k, ITEMS_PER_BLOB)
        points.append(c)
        scalars.append(-r_powers[b] * s_powers[j])
    for j, p in enumerate(placement_proofs):
        points.append(p)
        scalars.append(s_powers[j] * coset_shift_for_cell(CellIndex(j)) ** FIELD_ELEMENTS_PER_ITEM)
    lhs = g1_lincomb(points, scalars)
    rhs = g1_lincomb(placement_proofs, s_powers)
    placed = bls.pairing_check([
        [bls.bytes48_to_G1(lhs), bls.G2()],
        [bls.neg(bls.bytes48_to_G1(rhs)), bls.bytes96_to_G2(KZG_SETUP_G2_MONOMIAL[FIELD_ELEMENTS_PER_ITEM])],
    ])

    # Every item commitment is to a polynomial of degree below 64:
    #     e(sum_k r^k K_k, [tau]_2) == e([1]_1, D)
    combined = g1_lincomb(item_commitments, r_powers[:n])
    bounded = bls.pairing_check([
        [bls.bytes48_to_G1(combined), bls.bytes96_to_G2(KZG_SETUP_G2_MONOMIAL[1])],
        [bls.neg(bls.G1()), degree_point],
    ])
    return placed and bounded
```

`bls.bytes96_to_G2` MUST reject a point that is not in the subgroup of order `BLS_MODULUS`, as BLS signature validation does.
An implementation MAY combine the two pairing checks into one with a random weight.

### 7. Block validity

#### 7.1 Execution layer

With `whole_blobs` the number of blob versioned hashes in the block's transactions, `items` the number of items they list, and `max_blobs_per_block` the maximum of the active blob schedule:

```python
item_blobs = (items + ITEMS_PER_BLOB - 1) // ITEMS_PER_BLOB
assert whole_blobs + item_blobs <= max_blobs_per_block
assert block.header.blob_gas_used == whole_blobs * GAS_PER_BLOB + items * GAS_PER_ITEM
```

The first check implies EIP-4844's check that `blob_gas_used` does not exceed the block's maximum blob gas.
`excess_blob_gas` is computed from `blob_gas_used` as before, and the [EIP-7918](./eip-7918.md) reserve applies unchanged.

`item_hashes(tx)` of the block's transactions, concatenated in block order, MUST equal the item versioned hashes the consensus layer passes in `NewPayloadRequest`.
The blob versioned hashes MUST equal its `versioned_hashes`, as before.

#### 7.2 Consensus layer

The payload envelope carries the item commitments and the proofs.

```python
class ItemKZGCommitments(ProgressiveList[KZGCommitment]):
    LIMIT = MAX_ITEM_COMMITMENTS_PER_BLOCK


class ItemVersionedHashes(List[VersionedHash]):
    LIMIT = MAX_ITEM_COMMITMENTS_PER_BLOCK


class ExecutionPayloadEnvelope(ProgressiveContainer):
    ACTIVE_FIELDS = active_fields(width=8)

    payload: ExecutionPayload
    execution_requests: ExecutionRequests
    builder_index: BuilderIndex
    beacon_block_root: Root
    parent_beacon_block_root: Root
    # [New in this EIP]
    item_kzg_commitments: ItemKZGCommitments
    item_placement_proofs: List[KZGProof, ITEMS_PER_BLOB]
    item_degree_proof: Bytes96


class NewPayloadRequest(ProgressiveContainer):
    ACTIVE_FIELDS = active_fields(width=5)

    execution_payload: ExecutionPayload
    versioned_hashes: VersionedHashes
    parent_beacon_block_root: Root
    execution_requests: ExecutionRequests
    # [New in this EIP]
    item_versioned_hashes: ItemVersionedHashes
```

`verify_execution_payload_envelope` splits the bid's commitments into whole blobs and item blobs, checks the placement, and passes both lists of versioned hashes to the execution layer.
Its versioned hash computation and its call to the execution engine become:

```python
    commitments = state.latest_execution_payload_bid.blob_kzg_commitments
    item_blob_count = (len(envelope.item_kzg_commitments) + ITEMS_PER_BLOB - 1) // ITEMS_PER_BLOB
    assert item_blob_count <= len(commitments)
    whole_blob_count = len(commitments) - item_blob_count

    # [New in this EIP]
    assert verify_item_placement(
        commitments[whole_blob_count:],
        envelope.item_kzg_commitments,
        envelope.item_placement_proofs,
        envelope.item_degree_proof,
    )

    versioned_hashes = VersionedHashes()
    for commitment in commitments[:whole_blob_count]:
        versioned_hashes.append(kzg_commitment_to_versioned_hash(commitment))
    item_versioned_hashes = ItemVersionedHashes()
    for commitment in envelope.item_kzg_commitments:
        item_versioned_hashes.append(kzg_commitment_to_versioned_hash(commitment))

    assert execution_engine.verify_and_notify_new_payload(
        NewPayloadRequest(
            execution_payload=payload,
            versioned_hashes=versioned_hashes,
            parent_beacon_block_root=envelope.parent_beacon_block_root,
            execution_requests=envelope.execution_requests,
            item_versioned_hashes=item_versioned_hashes,
        )
    )
```

`process_execution_payload_bid` is unchanged.
Its check that `len(bid.blob_kzg_commitments)` does not exceed `max_blobs_per_block` counts whole blobs and item blobs together.
`DataColumnSidecar`, custody, sampling, `is_data_available` and the payload attestation are unchanged.

#### 7.3 Engine API

The payload-building response gains, for the builder's consensus client:

- the item blobs, after the whole blobs in the blobs bundle, each with its commitment and its `CELLS_PER_EXT_BLOB` cell proofs, which the builder's execution client computes;
- the item commitments in block order, the 64 placement proofs and the degree proof.

The new-payload method gains `expectedItemVersionedHashes`.
The execution client returns `INVALID` if `item_hashes(tx)` of the payload's transactions, concatenated in block order, differ from it.
The method versions are left to the engine API specification.

An execution client SHOULD also offer `engine_getItemsV1`, which takes a list of item versioned hashes and returns, for each, the item and its commitment from a wrapper it holds, or `null` if it holds none, as `engine_getBlobsV3` does for blobs.
Its encoding and version are left to the engine API specification.

A consensus client that has received a block's envelope MAY rebuild the block's item blobs.
It computes the versioned hash of each item commitment in the envelope, retrieves every item with `engine_getItemsV1`, builds the item blobs from the items in block order, and computes their cells and cell proofs.
If every item blob's commitment equals the one the bid lists, and it holds every whole blob of the block, it MAY publish the block's data column sidecars as consensus-specs Fulu's distributed blob publishing does ([Distributed publishing](#distributed-publishing)).

### 8. Who checks what

| Party | Checks | Data it holds |
|---|---|---|
| Sender | computes each item's commitment and lists its versioned hash in an item frame | its items |
| Mempool node | the wrapper checks of section 5: each item against its commitment, each commitment against the signed versioned hash | the transaction's items |
| Builder | assembles item blobs; computes their commitments, cell proofs, the 64 placement proofs and the degree proof; publishes the sidecars of all rows | all items |
| Proposer | selects a bid, whose `blob_kzg_commitments` include the item blobs; checks nothing about items | no blob data |
| Payload timeliness committee | `payload_present` and `blob_data_available` as before; item blobs are blobs | its sampled columns |
| Every beacon node, including attesters that only sample columns | in `verify_execution_payload_envelope`: the row split, the placement equation and the degree bound; four pairings | no blob data |
| Every execution node | the item frame rules; `item_hashes(tx)` against the consensus layer's list; `blob_gas_used`; the row limit; per-transaction limits; fees | no blob data |
| Column custodians and samplers | their cells against the blob commitments, as before | their columns |

A node that holds a cell of an item blob MAY also check it against its item commitment with `verify_cell_kzg_proof_batch`, with the point at infinity as proof.
Validity does not depend on it.

An attester of a later slot builds on a payload only after `on_execution_payload_envelope` has run `verify_execution_payload_envelope`, so its vote covers the placement check, and `is_data_available` covers the item blobs' columns.

### 9. Mempool

- A node MUST NOT propagate a wrapper that fails the checks of section 5.
- A transaction with items propagates as a blob transaction does under EIP-4844: announced, and sent in full only on request.
  A node fetches its items in full with it; the cell sampling of [EIP-8070](./eip-8070.md) does not apply to items.
- A node SHOULD count an item as 1/64 of a blob against limits it keeps in blobs, and as 2,048 bytes against limits it keeps in bytes.
- A node SHOULD apply to a transaction with items the replacement and eviction rules it applies to blob transactions, with the transaction's item blob gas counted as blob gas.
- A node SHOULD keep a transaction's items for as long as it keeps the transaction, so that it can answer `engine_getItemsV1` when the transaction is included.
- An item frame executes nothing, so EIP-8141's public mempool rules for the validation prefix are unchanged.

### 10. Inclusion lists

[EIP-7805](./eip-7805.md), as written, skips every EIP-8141 frame transaction when it checks inclusion lists, so it never requires a transaction with items.
This EIP does not change that.
If inclusion lists come to cover frame transactions, only a builder that holds a transaction's items can satisfy a list that names it.
A list would then carry the transaction in its wrapper form.
Each item and its commitment take 2,096 bytes plus RLP framing, and `MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST` is 8 KiB, or 8,192 bytes.
Four items and their commitments alone take 4 × 2,096 = 8,384 bytes, so a list could carry a transaction with at most three items, and with three only if the rest of the transaction and its framing take at most 8,192 − 6,288 = 1,904 bytes.
No transaction with a whole blob fits, since a blob alone is 131,072 bytes.

## Rationale

### Scope

Items suit data that off-chain readers need and contracts do not read.
They leave out:

- Data that contracts read.
  Execution sees an item's versioned hash only, and a contract can open one field element with the point evaluation precompile for 50,000 gas.
  Validators execute what the block holds, so data that execution reads stays in calldata.
- Permanence.
  Item blobs are pruned with every other blob, after about 18 days ([Retention and pruning](#retention-and-pruning)).
  Readers fetch items within that window, or from an archive.
- Short data.
  One item in its own frame costs as much execution gas as about 110 non-zero bytes of frame data, or 89 bytes where the floor applies, before its blob gas ([Why items pay intrinsic gas for their commitment](#why-items-pay-intrinsic-gas-for-their-commitment)).
  Shorter data is cheaper as calldata.
- Long data.
  A transaction carries at most 64 items, 126,976 bytes at 31 bytes per field element.
  A whole blob carries as much for the same blob gas, without item commitments.
- Inclusion lists.
  EIP-7805, as written, skips frame transactions (section 10).
- Full blocks.
  At the blob maximum, the row of a lone item competes with whole blobs ([A sender alone in its block](#a-sender-alone-in-its-block)).
- A unified data fee.
  If calldata and blob data were priced as one resource, items would save history but not fees ([Under a unified data fee](#under-a-unified-data-fee)).

### Why an item is one cell

A cell is the unit of blob data with its own KZG proof, and the unit that nodes sample and custody.
On cell `j`'s coset, `x^64` is the constant `h_j^64`, with `h_j = coset_shift_for_cell(j)`.
A polynomial of degree below 64 can therefore be written into any cell and checked there with the cell's own proof equation.

A sender does not know where its data will land.
For a range of field elements that is not a cell, the sender could not sign a commitment that holds at every position, and each placement would need its own proof relating the signed commitment to the position.
A range longer than 64 field elements also cannot be opened with one pairing, since the setup has G2 powers up to 64 only (`KZG_SETUP_G2_LENGTH` = 65).

With fixed-size items the builder fills cells in block order.
With pieces of any size, packing is a knapsack problem, as ethresear.ch topic 22659 notes.

A payload that is not a multiple of 64 field elements pays for up to 63 unused ones.
An ERC-8441 ciphertext uses 51 of an item's 64 field elements, so it pays 2,048 blob gas where an exact range would pay 51 × 131,072 / 4,096 = 1,632, about 25% more.
A blob holds 64 such ciphertexts as items, where 4,096 // 51 = 80 would fit field element by field element.

A unit smaller than a cell would also have to be a coset on which `x^m` is constant, so its size `m` divides 64 and is a power of two.
With units of 32 or 16 field elements, the ciphertext still takes 64.
With units of 8 it takes 7 units, 56 field elements, and pays 12.5% less blob gas, 256 of 2,048.
It would then need 7 commitments: 7 × 80 = 560 bytes kept on-chain per payment instead of 80, and, at this EIP's charge, 6 × (512 + 768) = 7,680 more gas.
The builder would also compute proofs against `x^8 - h^8`, which EIP-7594's cell proofs do not provide.
One cell is the unit that suits ERC-8441 ciphertexts.

### Why a KZG commitment per item, and not a hash

A node that samples columns does not hold an item's cell, so it cannot check a hash of the item.
If only full-data holders or the custodians of a column could check placement, a block's validity would depend on which columns a node holds.
A KZG commitment enters the cell-proof equation, so every node can check placement from commitments and proofs alone.
The commitment also lets a contract open an item with the point evaluation precompile.

### Why the cell holds the item's polynomial

If a cell held an item's field elements verbatim, the cell's interpolating polynomial would differ from cell to cell.
The sender's commitment would then match the cell only in cell 0, and every other position would need a shift proof.
Holding the item's polynomial evaluated on the cell's coset makes the cell's interpolating polynomial the item's polynomial in every cell.
The existing proof equation then holds with the item commitment in place of the interpolant's commitment:

```
e(C_b - K, [1]_2) == e(proof_bj, [tau^64 - h_j^64]_2)
```

A reader converts a cell back with `cell_to_item`, two transforms of 64 points.
Cell 0 needs no conversion.

### Why an item frame, and not a payload field

EIP-8141 lets another EIP add a frame mode, and EIP-8288 uses that to declare dependencies that the block proves in aggregate.
Items follow the same pattern: a frame declares what the transaction needs, the data travels beside it, and the block carries one aggregate proof.
A mode leaves EIP-8141's payload, its signature hash and its encoding of frames unchanged, so a frame transaction without items is the same byte for byte.
A new payload field would change the encoding of every frame transaction.
Code reads item frames with EIP-8141's introspection instructions, so no instruction is added.
One item frame lists up to 64 versioned hashes, so EIP-8141's `MAX_FRAMES` does not bound items.
A frame costs `FRAME_TX_PER_FRAME_COST` = 475 gas and 9 to 13 bytes of encoding besides its hashes, so a transaction with several items saves by listing them in one frame.

### Why the transaction carries the versioned hash, not the item

A transaction could carry an item's bytes in a frame and leave them out of its signature hash, as EIP-8141 does for the proofs of proof frames, and the builder would then move them to a blob.
EIP-8141 leaves proofs out because a signature cannot commit to its own bytes.
EIP-8141's signature hash keeps a proof's claim and length.
An item does not sign the transaction, and the sender has to commit to its content, not only its length, so the signature hash would hold the item's versioned hash either way.
Moving the bytes would also need block bodies that hold frames with their data removed, which EIP-8141 leaves to a later EIP, since its transaction trie stores proofs in full, and a builder that rewrites transactions.
With the versioned hash in the transaction and the item in the wrapper, the transaction is the same object when signed, propagated, included and after pruning, as an EIP-4844 transaction is with its blobs.

Data can leave a transaction only if no execution reads it, since validators execute what the block holds.
EIP-8141 says the same of a contract verifier's proof, which stays in the transaction because the contract reads it.
Execution does not read an item, so the item can leave.

### Why placement follows block order

Every cell is interchangeable under this encoding, so a placement table would add bytes and a check that the table is complete and injective without adding a choice.
Block order fixes the placement from data every node has.
An item's position depends only on the transactions before it, so a reader can find it from them.
The builder chooses which transactions to include and in what order, as it does without items, and has no other choice to make about items.

### Why the item blobs go in the bid, and the commitments in the envelope

Under EIP-7732, the bid's `blob_kzg_commitments` is the list that sampling, custody and the payload timeliness committee use.
Item blobs are blobs, so their commitments go there.
They follow the whole blobs, so the whole blobs keep the order the execution layer checks against its transactions.

Item commitments are larger: at the maximum of 21 blobs per block that mainnet's blob schedule sets ([EIP-8135](./eip-8135.md)), up to 21 × 64 = 1,344 items take 64,512 bytes.
That does not suit a bid that many builders gossip.
The envelope carries the payload already, and the payload's block hash, which the bid commits to, binds the transactions' item versioned hashes.
The envelope can therefore carry the commitments, and the bid needs no new field.

Transactions carry versioned hashes rather than commitments, as for blobs, so that a later commitment scheme can take a new version byte.

### Why a degree proof

The placement equation says nothing about an item commitment's degree.
A sender and a builder can collude on a commitment `[Q(tau) + a tau^64]_1` to a polynomial of degree 64.
On coset `j` it agrees with `Q + a h_j^64`, of degree below 64.
The builder writes that into cell `j` and subtracts `a [1]_1` from the cell's proof, and the equation holds.
Read back, the item is `Q + a h_j^64`, so its content depends on where it lands.
The point evaluation precompile opens the commitment as `Q + a x^64`, which agrees with the cell's contents only on that cell's coset.

The degree proof stops this.
`D` is a G2 commitment to `tau` times the combined item polynomials, and the setup has G2 powers up to 64 only, so `D` exists only if each item polynomial has degree below 64.
It costs one G2 point and two pairings per block.
The wrapper check of section 5 bounds the degree for transactions from the public mempool, but a builder can include others, so the bound is part of validity.

### What happens to an item that is not placed

Placement is a condition of the payload's validity, and an invalid envelope leaves its slot without a payload.
If the item blobs' data is not available, the payload timeliness committee and sampling treat the payload as they treat any payload whose blobs are unavailable.
A transaction with items is therefore either included with every item placed and available, or not included.
No item is ever included without its data, and no transaction is included without its items.

### A sender alone in its block

An item's price is fixed at 2,048 blob gas, whoever else is in the block.
A sender does not wait for others to fill a blob, and its fee does not depend on them.

When a block holds few items, its last item blob is mostly padding.
A lone item takes a row of its own, and the network carries the row's 128 cells: the item's cell and the 64 extension cells are not zero, 65 in all (VI-13).
The padding is unpaid and bounded: at most 63 cells per block, all in the last item blob.

The row counts against the blob maximum, as [EIP-8142](./eip-8142.md) counts its own partly filled payload blob.
Below the maximum, a lone item costs the builder the item blob's cell proofs and the row's bandwidth.
At the maximum, its row is one that a whole blob could use, and it competes on priority fee as any transaction does.

This EIP fixes what an item pays in blob gas, not when a builder includes it.
The blob base fee is burnt, so the builder's revenue from an item is its priority fee.
The first item in an item blob costs the builder a row: the item blob's cell proofs, 0.205 s to 0.295 s on one thread ([Builder and verifier cost](#builder-and-verifier-cost)), and 128 cells with their proofs, 128 × (2,048 + 48) = 268,288 bytes spread over the columns.
Each further item in that item blob adds no proof and no bytes, since its cell would otherwise be zero padding.
A lone item is therefore included at once only if its priority fee covers a row, while items that share an item blob share that cost through their priority fees.
The blob gas an item pays does not depend on other senders, but how soon it is included can.
Whether lone items are included promptly at the priority fees senders are willing to pay depends on builders' costs, which this EIP does not set, and is open.

Three alternatives were not taken:

- Letting the one partly filled item blob go beyond the maximum.
  A lone item would always fit, but the worst case would rise by one row, from 21 to 22 at mainnet's maximum ([EIP-8135](./eip-8135.md)), about 4.8% more data.
- Charging the padding to the items in the last item blob.
  A sender's price would then depend on who else is in the block.
- Carrying a lone item's bytes in calldata.
  They would stay in history permanently and cost a different and higher price, and the builder would make a choice the sender cannot predict.

### Pricing per cell, padding and the fee market

An item pays `GAS_PER_BLOB / 64` = 2,048 blob gas, the price of 64 field elements in a blob.

`blob_gas_used` counts paid blob gas: whole blobs and items, not padding.
The block limit counts rows: whole blobs and item blobs, padding included.
The limit bounds what the network carries.
The fee market moves on what was paid, so a builder cannot raise the blob base fee with unpaid padding.

The target stays in blob gas.
At mainnet's target of 14 blobs (EIP-8135) it is 14 × 131,072 = 1,835,008 blob gas, the blob gas of 896 items.
Whole blobs and items pay the same blob base fee per unit of blob gas.

A block with `w` whole blobs and `n` items pays for `w + n / 64` blobs and carries `w + ceil(n / 64)` rows: its paid blob gas rounded up to a whole row.
A block therefore carries less than one row more than it pays for.
Blocks that pay the target on average leave the blob base fee where it is, and can still carry up to 63/64 of a row more than the target on average.
At mainnet's target of 14 blobs that is up to about 15 rows, about 7% more data than the fee market accounts for.
The maximum still bounds every block.
Computing `excess_blob_gas` from rows would close the gap, but would let a builder add up to 63 cells to the excess with one item; this EIP keeps it on paid blob gas.

EIP-7918 bounds the blob base fee from below at `BLOB_BASE_COST / GAS_PER_BLOB` = 1/16 of the execution base fee per unit of blob gas.
At that bound an item costs 2,048 / 16 = 128 units of the execution base fee.
That is an estimate of where the reserve sits, not a price.

### Under a unified data fee

Items save fees because calldata is priced in execution gas and blob data in blob gas, two markets with separate limits.
Ethresear.ch topic 24611 proposes one data fee per byte for calldata and blob data alike.
Under such a fee, the calldata form of an ERC-8441 announcement would pay for 1,536 more bytes than the item form.
An item would pay for its 2,048-byte cell and 80 bytes of versioned hash and commitment, so the calldata form would cost less.
That is an estimate, since the proposal defines no price for items.
Items would still keep 80 bytes per item in history where the calldata form keeps the 1,568-byte ciphertext.
Unless such a fee told pruned data from permanent data, items would save history but not fees.

### Why items pay intrinsic gas for their commitment

Each item leaves 80 bytes with the block that stay after its data is pruned: its versioned hash in an item frame and its commitment in the payload envelope.
EIP-8141 prices the versioned hash as frame data.
This EIP prices the commitment as 48 non-zero bytes of frame data: 768 gas in `frame_tx_intrinsic_gas`, and 3,072 gas in `calldata_floor_gas`.
One item in its own frame, with a versioned hash that has no zero byte, then costs 475 + 512 + 768 = 1,755 gas, or 41 × 64 + 3,072 = 5,696 gas where the floor applies, since the frame encodes to 41 bytes (VI-12).
64 items in one frame cost 82,395 gas, or 328,512 where the floor applies, about 1,287 and 5,133 per item.
EIP-4844 charges nothing for a blob's 80 bytes, but per unit of blob gas an item adds 64 times as many.
At 1,344 items per block they would come to 107,520 bytes per block.
The 64 placement proofs and the degree proof, 64 × 48 + 96 = 3,168 bytes per block with items, are not charged, as a blob's commitment and proofs are not.

### Why contracts see versioned hashes only

Code sees an item's versioned hash, which the sender fixed, and nothing that depends on the block.
An item's index among item blobs and its cell depend on the transactions before it, an item blob's commitment on the items after it, and its row in the blob list on the whole blobs of later transactions.
If execution could read any of them, a builder that added or reordered transactions would have to execute others again, and the public mempool would have to keep them out of the validation prefix.
A contract names an item by its versioned hash and can open it with the point evaluation precompile.

### Retention and pruning

Retention is unchanged.
Item blobs are kept for `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` = 4,096 epochs, 4,096 × 32 × 12 s = 1,572,864 s, about 18.2 days.
After that, the item's versioned hash and commitment remain in history.
Anyone with a copy of the item can show it is the item by recomputing its commitment.

### Reading items

A reader finds item `k` of a block, counted over `item_hashes(tx)` in block order, in item blob `k // 64`, cell `k % 64`, and the item blobs are the block's last `ceil(N / 64)` blobs.
`cell_to_item` turns the cell back into the item.
Within the retention window, a reader that checks the cell against its blob commitment with the cell's proof needs nothing more, since the block's placement check ties that cell to the item commitment.
A copy from anywhere else is checked by recomputing the item commitment ([Builder and verifier cost](#builder-and-verifier-cost)).

Some applications read every item.
An ERC-8441 view tag is derived from the payment's secret, which needs the ciphertext, so a scanner reads the item behind every announcement before it can tell which are its own, as ERC-BBBB notes for blobs.
Such a reader fetches all of a block's items, which also tells the node serving them nothing about which item it wanted.
How an application recovers data after pruning, e.g., ERC-BBBB's unresolved announcements, belongs to the application.

### What an item reveals

An item's bytes are public from the moment it enters the public mempool, as calldata is.
The transaction links its sender to the item, and the item's position shows the transaction's place in the block, which is public anyway.
The number of zero field elements at the end of an item can show the length of the data in it.
Items that carry data of one fixed length, e.g., ERC-8441 ciphertexts, all have the same shape.
No party learns more than the public mempool does.

### Comparison with an aggregator and ERC-8179

| | Aggregator with ERC-8179 | Items |
|---|---|---|
| who packs | an aggregator | the builder |
| who checks placement | readers, off-chain or with the point evaluation precompile per field element, about 50,000 gas each by ERC-8179's estimate | every node, as a validity condition |
| leaving a piece out | possible, and visible only to readers | possible only by leaving out its transaction |
| who learns the sender of each piece before inclusion | the aggregator, privately | everyone, through the public mempool |
| payment | outside the protocol | blob gas per item, burned |
| granularity | one field element | one cell, 64 field elements |
| on-chain declaration | about 3,500 gas per segment by ERC-8179's estimate | none: an item frame lists the item |
| protocol change | none | consensus and execution layers |

An aggregator can serve senders whose data is not cell-sized at field-element granularity, and needs no fork.
Items remove the aggregator and check placement in consensus, at cell granularity.

### Other designs

dapplion's note "Blob sharing protocol" (hackmd.io) has the publisher sign a KZG commitment to its own chunk, and the aggregator prove that the chunk's polynomial, shifted to its offset, agrees with the blob on that range.
Items need no shift proof, because the coset encoding makes the commitment hold at every position, and their range proofs are the blobs' own cell proofs, aggregated into 64 per block.

EIP-8142 has the builder pack payload transactions into blobs that a zkEVM proof binds.
Items share the idea of builder-side packing checked by consensus, with a pairing check in place of a zkEVM proof, and can move into its blobs ([Placement under EIP-8142](#placement-under-eip-8142)).

The dynamic blob sizing design of ethresear.ch topic 21846 gives each user a blob of its own size and changes sampling to match.
Items keep the blob size and the sampling unchanged.

EIP-8479, a draft outside the EIPs repository, would replace KZG with Merkle commitments and a STARK.
Its discussion thread describes blobs of variable size; its draft text fixes the blob at 131,072 bytes.
Items depend on KZG's algebra; see Security Considerations.

### Placement under EIP-8142

EIP-8142 packs a block's transactions into payload blobs, the first `payload_blob_count` blobs of the block, with one partly filled blob at the end.
The Hegotá meta EIP, [EIP-8081](./eip-8081.md), lists EIP-8142 as declined for inclusion and EIP-8141 as scheduled, so this EIP does not depend on EIP-8142.
If EIP-8142 activates, items can share its payload blobs, starting at the first cell boundary after the transactions.
A lone item would then take one cell of a blob the block publishes anyway, and item blobs would no longer be needed.
Only the placement map changes: item `k` goes to cell `c0 + k` of the payload blobs, where `c0` is the first cell boundary after EIP-8142's 8-byte length header, the block access list and the transactions.
The placement check of section 6.3 takes any blob commitments, so it applies to payload blobs unchanged.
EIP-8142's decoder, which accepts only padding after the transactions, would need a section for items, read with `cell_to_item`.
EIP-8142 charges payload blobs no blob fee; items would still pay theirs.

### Builder and verifier cost

The builder computes the cell proofs of each item blob, which EIP-7594 has a blob's sender compute for whole blobs.
With c-kzg-4844 2.1.8 on one thread of an Intel Xeon at 2.30 GHz, `compute_cells_and_kzg_proofs` took a median of 0.295 s per blob with precompute setting 0 and 0.205 s with setting 8, over 9 runs.
Item blobs are independent, so the work runs in parallel across them.
For the largest block, 21 item blobs, computing all their cell proofs took a median of 5.66 s in one process and 1.61 s across the machine's 4 logical CPUs with precompute setting 0, and 3.78 s and 1.10 s with setting 8, over 3 runs.
The placement proofs are 64 multi-scalar multiplications of `B` G1 points each, and the degree proof one of 64 G2 points.

The sender computes one commitment per item, and a reader with a copy of an item recomputes it.
`blob_to_kzg_commitment`, which can run on the item's replica blob, took a median of 0.047 s per blob in the same measurement.
`compute_item_commitment`, a multi-scalar multiplication of 64 points, gives the same commitment and was not timed.

Every node decodes `B + N + 64` G1 points and one G2 point with their subgroup checks, recomputes `N` versioned hashes, computes three G1 multi-scalar multiplications, of `B + N + 64`, 64 and `N` points, and runs four pairings.
Only the pairings are fixed in number.
The rest grows with `N` and `B`, which the row limit bounds: at 21 item blobs, `N` is at most 1,344, and the multi-scalar multiplications take 1,429, 64 and 1,344 points.
The reference implementation's `measure/verifier_cost.py` builds that block and runs the check with the arkworks BLS12-381 bindings, `py_arkworks_bls12381` 0.5.0, on one thread of the same machine.
It took a median of 0.162 s over 9 runs: 0.093 s to decode and subgroup-check the points, 0.052 s for the multi-scalar multiplications, 0.003 s for the four pairings, and 0.013 s for the challenges and scalars in Python.
It agrees with the reference model on that block and rejects the block with one proof changed.
Clients use their own libraries, so this shows the scale of the work, not a bound on it.

## Backwards Compatibility

EIP-8141 gains a frame mode.
Its payload, its signature hash and its encoding of frames are unchanged, so a frame transaction without items is the same byte for byte.
Before `FORK_TIMESTAMP`, a transaction with an item frame is invalid for its unknown mode.
Code that iterates over a transaction's frames with `FRAMEPARAM` can meet a mode it did not know before.

The network wrapper gains a version.
Wrappers of EIP-7594 are unchanged.

For blocks without items, `blob_gas_used`, the blob limit and the blob list are as before.
`BLOBHASH` and `TXPARAM_BLOB_COUNT` see whole blobs only.
The point evaluation precompile is unchanged and accepts item versioned hashes.

The payload envelope, `NewPayloadRequest` and the engine API change.

A reader that parses blobs sees an item blob's cells as its items' polynomials on each cell's coset.
The item blobs are the last `ceil(N / 64)` blobs of a block with `N` items, and `cell_to_item` reads each cell.

Other transaction types are unaffected.

## Test Cases

The vectors are in [`assets/eip-IIII/vectors/`](../assets/eip-IIII/vectors/manifest.json).
Each file states a claim, its inputs, the expected output and, where useful, the wrong outputs it tells apart.
Synthetic item `k` is the 1,984 bytes `SHAKE256("blob-items test vectors: item" || u16be(k))`, 31 bytes per field element with byte 0 zero.

| Id | Claim |
|---|---|
| VI-01 | bytes to an item: 31 bytes per field element, byte 0 zero, zero field elements after the data |
| VI-02 | an item's commitment and versioned hash, unlike the commitment of the item in cell 0 of an otherwise zero blob |
| VI-03 | an item in cells 0, 1 and 63, and back |
| VI-04 | placement in block order over item frames, each transaction's first item, and the rows that follow 3 whole blobs |
| VI-05 | a block of 3 transactions with 70 items in 2 item blobs passes the check |
| VI-06 | the same block with two items in each other's cells fails |
| VI-07 | the same block with a non-zero byte in a padding cell fails |
| VI-08 | 80 ERC-8441 ciphertexts from 80 transactions fill 2 item blobs and pass |
| VI-09 | blob gas per item, per block, and the row limit |
| VI-10 | the 65-byte ERC-8441 announcement for VI-08's first item |
| VI-11 | a commitment of degree 64 passes the placement equation and fails the degree check |
| VI-12 | an item frame's encoding and intrinsic gas, and the item frames that are invalid |
| VI-13 | a sender alone in its block: one item blob, placed and paid as any other, with 63 unpaid padding cells |
| VI-14 | errors in cell 2 of both item blobs that cancel in an unweighted sum fail; the same check with `r` fixed to 1 would accept |
| VI-15 | proofs chosen to hide a wrong commitment for item 66 fail; the same check with an `s` that does not hash the proofs would accept |

Selected values:

- The ERC-8441 ciphertext of VI-08's first item has item commitment `0x813514dcb141e5d42ddf6ba6dc6a7701d395c38e536a5d693509744498fc0a367538b5e2534a74d2ace758ea31d88e9a` and item versioned hash `0x01192d2896ea77aad5a156a27182c137909a402eba7d3bc070066d59fee0ee05`.
- VI-08's block has `blob_gas_used` 80 × 2,048 = 163,840, 2 rows and 48 unpaid padding cells.
- VI-09 checks 19 whole blobs with 128 items (21 rows) against a maximum of 21, which fits, and 19 whole blobs with 129 items (22 rows), which does not.
- VI-04's third transaction follows 67 items in earlier transactions, so its first item lands at item blob 1, cell 3.
- VI-12's item frame for VI-08's first item encodes to 41 bytes, `0xe8078080c2808080a0` followed by the versioned hash, and with the item's commitment adds 1,755 gas, or 5,696 where the floor applies.
- VI-13's lone item gives `blob_gas_used` 2,048, 1 row, 63 unpaid padding cells and 65 non-zero cells of 128; it fits beside 20 whole blobs under a maximum of 21, and not beside 21.

## Reference Implementation

A Python model is in [`assets/eip-IIII/`](../assets/eip-IIII/README.md).
It uses c-kzg-4844's Python bindings, `ckzg` 2.1.8, for commitments and cell proofs, and `py_ecc` 8.0.0 for group operations and the pairings of the placement check.
It covers the item encoding, item commitments computed two ways, the item frame and its rules, item blobs, the builder's proofs, the check of section 6.3, the custodian's and the mempool's checks with `verify_cell_kzg_proof_batch`, blob gas, intrinsic gas, and the ERC-8441 example.
Its tests include each rejection of the Test Cases section, the colluding degree-64 commitment, errors that cancel without the weights `r^b`, proofs chosen with `s` known in advance, and a sender alone in its block.
`measure/verifier_cost.py` times the placement check, the wrapper check and the rebuilding of item blobs for the largest block, with `py_arkworks_bls12381` 0.5.0 for the check.

## Security Considerations

### Soundness of the placement check

The argument below has not been reviewed independently, and should be before this EIP leaves Draft.

It assumes:

- the pairing of BLS12-381 is of type 3, with no efficient map between G1 and G2;
- the adversary, which may be the builder and any senders acting together, is algebraic as defined by Fuchsbauer, Kiltz and Loss, "The Algebraic Group Model and its Applications" (CRYPTO 2018, IACR ePrint 2017/620): with each group element it outputs, it gives that element as a linear combination of the elements of the same group it has received;
- given `[tau^i]_1` for `i` below 4,096 and `[tau^i]_2` for `i` up to 64, no efficient algorithm finds `tau`, a variant of the discrete logarithm assumption of the kind that paper reduces schemes to;
- `hash_to_bls_field` is a random oracle.

The other group elements the adversary sees, e.g., earlier blocks' commitments and proofs, or BLS keys and signatures, are combinations of setup elements or random oracle outputs that a reduction can simulate as known multiples of the generators, so every representation reduces to one over the setup.

1. From pairings to polynomials.
   The representations give each item commitment `K_k`, item blob commitment `C_b` and placement proof `P_j` as the value at `tau` of a polynomial of degree below 4,096, `k_k`, `c_b` and `p_j`, and `D` as the value of a polynomial `d` of degree at most 64.
   If a pairing equation of section 6.3 holds but the same equation between these polynomials does not, `tau` is a root of a known non-zero polynomial of degree at most 4,159, and factoring it gives `tau`.
   So both equations hold between the polynomials.
2. Degree.
   The degree check then gives `X · sum_k r^k k_k(X) = d(X)`, so `sum_k r^k k_k` has degree below 64.
   Every `k_k` is fixed before `r`, which hashes every `K_k`.
   If some `k_k` has a non-zero coefficient of degree 64 or more, the same coefficient of the sum is a non-zero polynomial in `r` of degree at most `N - 1`, which is zero for at most `N - 1` values of `r`.
3. Placement.
   The placement check gives `sum_j s^j T_j = 0`, where `T_j = sum_b r^b (c_b - k_{64b+j}) - p_j · (X^64 - h_j^64)` and `k_{64b+j}` is zero after the last item.
   Every `T_j` is fixed before `s`, which hashes `r` and the 64 proofs, so if some `T_j` is non-zero, the sum is zero for at most 63 values of `s`.
   Each `sum_b r^b (c_b - k_{64b+j})` is then divisible by `X^64 - h_j^64`, so it is zero at every point of coset `j`.
   Every `c_b` and `k_k` is fixed before `r`; if some `c_b - k_{64b+j}` is non-zero at a point of coset `j`, the weighted sum is zero there for at most `B - 1` values of `r`.

Outside these events, each item polynomial has degree below 64 and equals its item blob's polynomial on its cell's coset, and the cells after the last item are zero.
A polynomial of degree below 64 is fixed by its values at the 64 points of a coset, so each cell fixes its item, and `cell_to_item` returns the same item from whichever cell holds it.

The builder and the senders may choose items, commitments and proofs together and adaptively, and the item blob commitments depend on the items.
The argument needs no independence between them, only that each polynomial is fixed before the challenge that weights it.
Each new attempt costs a hash query.
`hash_to_bls_field` reduces a 256-bit hash modulo `BLS_MODULUS`, so it returns any one value with probability at most 3 / 2^256.
An adversary making `Q` queries therefore passes a block that breaks the conclusion with probability at most `Q · (N + B + 61) · 3 / 2^256`, beyond that of breaking the assumptions.
With `Q = 2^80`, `N = 1,344` and `B = 21`, that is below `2^-163`.

Two choices are needed for the argument:

- the weights `r^b`, since errors in the same cell of two item blobs can cancel in an unweighted sum (VI-14);
- `s` hashing the proofs, since the vanishing polynomials of two cosets differ by a constant, so a builder that knew `s` before choosing the proofs could absorb a wrong item's error into two of them (VI-15).

### The degree bound and the setup

The degree check relies on no one knowing `[tau^i]_2` for any `i` above 64, which the assumptions above imply.
The EIP-4844 ceremony published 65 G2 powers, and `tau` is unknown if any contributor discarded its share.
A setup with more G2 powers would need the degree proof to change.

### Item frames

An item frame that breaks a rule of section 4.2 makes its transaction invalid, as EIP-8141's other static constraints do.
Item frames execute no code and read no state, so they add no execution path.

### Availability

The placement check shows that each item blob's polynomial agrees with each item's polynomial on the item's coset.
Sampling shows that each item blob is available, as for any blob.
Together they show each item is available at its position.
Neither holds without the other, and the payload is valid only with both.

### Builder load

The builder computes cell proofs it did not compute before, 0.205 s to 0.295 s per item blob on one thread in the measurement above.
For the largest block, 21 item blobs, that took 3.78 s to 5.66 s in one process and 1.10 s to 1.61 s across 4 logical CPUs ([Builder and verifier cost](#builder-and-verifier-cost)).
A builder that cannot compute them in time can leave out transactions with items, as it can leave out any transaction.

### Distributed publishing

Under EIP-7594, a consensus client that receives a block can take its blobs, each with its cell proofs, from its own execution client's blobpool with `engine_getBlobsV2`, and publish their columns itself.
It does so only if it retrieves all of the block's blobs, and `engine_getBlobsV2` returns `null` if any is missing (execution-apis `src/engine/osaka.md` at commit `074c220c`; consensus-specs Fulu `p2p-interface.md` at `518f3954`, "Distributed blob publishing using blobs retrieved from local execution-layer client").
Item blobs are never in a blobpool, so under that rule a block with items gets no distributed publishing, and all its columns depend on the builder publishing them.
A block with a blob transaction that reached the builder without passing through the public mempool is in the same position, since `engine_getBlobsV2` then returns `null` as well.
A data column sidecar holds one column of every blob in the block, so the whole blobs alone do not complete a sidecar either.

Items sent through the public mempool reach other nodes, and section 7.3 lets a node that holds them all rebuild the item blobs once it has the envelope, which carries the item commitments.
It then computes the item blobs' cell proofs, as the builder did, which for the largest block took 1.10 s to 1.61 s across 4 logical CPUs ([Builder and verifier cost](#builder-and-verifier-cost)).
A node that rebuilds therefore publishes later than a builder that publishes at once, but does not depend on it.

If the builder publishes at least half of the columns, nodes reconstruct the rest as for any blob: consensus-specs Fulu `das-core.md` at `518f3954` has a node that "obtains 50%+ of all the columns" reconstruct the full data matrix.
A builder that publishes less, and whose items no node can rebuild, leaves its payload unavailable, and the payload timeliness committee and sampling treat it as any payload whose blobs are unavailable ([What happens to an item that is not placed](#what-happens-to-an-item-that-is-not-placed)).
`engine_getBlobsV3` returns the blobs a node has and `null` for the others; whether nodes could publish partial columns from it is left to the networking specification.
None of these paths has been measured on a network.

### Validator load

The placement check is bounded by the row limit: at most `max_blobs_per_block` item blobs and 64 times as many items.
It needs no blob data and has a fixed number of pairings; its point decoding and multi-scalar multiplications grow with the item count, and took 0.162 s on one thread for the largest block ([Builder and verifier cost](#builder-and-verifier-cost)).

### Mempool load

Items are fetched in full, up to `MAX_ITEMS_PER_TX` × 2,048 = 131,072 bytes per transaction, the size of one blob.
Checking a wrapper's items is one batched cell verification.
For 64 items it took a median of 0.0076 s with c-kzg-4844 2.1.8 on one thread, against 0.0174 s for the 128 cell proofs of one blob in an EIP-7594 wrapper, which EIP-7594 has nodes verify (`measure/verifier_cost.py`).
Nodes bound items with the limits they keep for blobs.

### Reliance on KZG

The encoding, the placement check and the degree proof all use KZG's algebra and the EIP-4844 setup.
A data availability layer that replaces KZG, e.g., with Merkle commitments as EIP-8479 proposes, would need a different placement check.
Item versioned hashes carry a version byte, so a later scheme can take a new one.

### Copies of an item

Anyone can put an item with the same versioned hash in a later transaction.
An item versioned hash identifies data, not a sender or a first appearance.
A contract that needs the sender's identity reads it from the transaction, not from the item.

### Canonical encodings

`verify_cell_kzg_proof_batch` rejects field elements not below `BLS_MODULUS`, and the commitment and proof decodings reject points off the curve or outside the subgroup.
The challenges hash compressed points after these checks, so each input has one encoding.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
