# Blob items: sub-blob data packed by the builder and checked by every node

We propose a way for a transaction to carry a small piece of data, an item, that the builder packs into a blob shared with other transactions, and that every node can check was packed correctly without holding any blob data.
There is a draft EIP and a Python reference model with test vectors.
We would like feedback on the design before we take it further.

## TL;DR

- an item is one cell: 64 field elements, 2,048 bytes, at most 1,984 bytes of payload with the usual 31 bytes per field element
- an EIP-8141 frame transaction lists up to 64 items by the versioned hashes of KZG commitments to each item's polynomial of degree below 64
- the builder packs the block's items in block order into item blobs, and writes each item into its cell as the item's polynomial evaluated on that cell's coset
- that makes the cell's existing KZG proof against the blob commitment a proof of the item, wherever the item lands, with no shift proof
- each block carries 64 aggregated cell proofs and one G2 degree proof, which every node checks with four pairings and no blob data
- an item pays 2,048 blob gas, 1/64 of a blob, and item blobs are ordinary blobs for sampling, custody and retention
- a builder that leaves an item out cannot include its transaction

## The problem

Blob space is sold by the blob.
A blob is 4,096 field elements and pays 131,072 blob gas (EIP-4844) however much of it is used.

Our motivating case is post-quantum stealth payments.
An ERC-8441 payment with `schemeId` 3 announces a 1,568-byte ML-KEM-1024 ciphertext.
ERC-BBBB moves the ciphertext into a blob, which cuts the announcement from 88,170 to 29,169 gas at Prague.
But the ciphertext uses 51 of the blob's 4,096 field elements, about 1.2%, and a sender alone pays for all of them.

Sharing a blob today means an aggregator.
The aggregator learns which sender submitted which piece, can drop or delay any piece, and has to be paid outside the protocol.
The designs we found leave placement unchecked:

- the ERC-8179 draft says its declarations "should be treated as claims, not guarantees"
- the Blob Aggregation post (topic 21624) says "there is no guarantee that the Blob Aggregator actually includes the blob shard in the blob" and lists protocol support, "potentially as a new transaction type", as one option
- the based-rollup blob sharing post (topic 22659) sketches builder commitments with slashing as future work

The closest design we know of is dapplion's "Blob sharing protocol" note.
The publisher signs a KZG commitment to its chunk, and the aggregator proves the chunk's polynomial, shifted to its offset, is part of the blob.

## The idea

### Write the item's polynomial, not its bytes

PeerDAS splits each extended blob into 128 cells of 64 field elements.
Cells 0 to 63 are the blob itself: cell `j` is blob field elements `64j` to `64j + 63`.
Cell `j` sits on the coset `h_j * H_64`, where `H_64` is the 64th roots of unity, so on that coset `x^64` is the constant `h_j^64`.

The sender commits to its item's polynomial `Q`, of degree below 64, interpolated over `H_64` (cell 0's coset):

```
K = [Q(tau)]_1
```

When the builder places the item in cell `j`, it writes `Q` evaluated on coset `j`.
The cell's interpolating polynomial is then `Q` in every cell, so the cell-proof equation that PeerDAS uses already proves the item:

```
e(C_b - K, [1]_2) == e(proof_bj, [tau^64 - h_j^64]_2)
```

No shift proof is needed, and the proof is the cell proof the builder computes anyway.
Cell 0 holds the item verbatim; a reader of any other cell converts it back with two 64-point FFTs.

`K` is also the ordinary blob commitment of the item's replica blob, the blob whose every cell holds `Q` on its own coset.
So the sender can compute it with `blob_to_kzg_commitment`, and the point evaluation precompile opens it unchanged.

### Placement by block order

Every free cell is interchangeable under this encoding, so we do not need a placement table.
The block's `k`-th item, counting transactions in block order and each transaction's items in order, goes to item blob `k / 64`, cell `k % 64`.
Item blobs follow the whole blobs in the block's blob list, and the cells after the last item are zero.

An item's position depends only on the transactions before it, so execution can read it.
An `ITEMPARAM` instruction returns an item's versioned hash, its item blob index and its cell.
It does not return the item blob's versioned hash, which depends on items later in the block.

### One check per block, with no data

Checking every cell proof would take one pairing equation per item.
The builder combines them instead: with `r` a hash of all the item blob commitments and item commitments,

```
P_j = sum_b r^b * proof_bj        for j in 0..63
```

and every node checks, with `s` a second challenge,

```
e(sum_j s^j (X_j + h_j^64 P_j), [1]_2) == e(sum_j s^j P_j, [tau^64]_2)
where X_j = sum_b r^b (C_b - K_{64b+j}),  K = 0 past the last item
```

That is two pairings and two MSMs, the larger over at most `N + B + 64` points for `N` items in `B` item blobs.
A non-zero padding cell fails it, as does an item in the wrong cell.

### The degree proof

The equation above says nothing about the degree of `K`, and that matters.
A sender and builder can collude on `K = [Q(tau) + a tau^64]_1`.
On coset `j` that polynomial agrees with `Q + a h_j^64`, so the builder writes that into the cell, subtracts `a [1]_1` from the cell's proof, and the equation holds.
The item then reads back differently depending on where it lands, and the point evaluation precompile opens `K` to values the cell does not hold.

The fix is one G2 point per block:

```
D = [tau * sum_k r^k Q_k(tau)]_2,    checked by    e(sum_k r^k K_k, [tau]_2) == e([1]_1, D)
```

The EIP-4844 setup has G2 powers up to `tau^64` only, so `D` exists only if every `Q_k` has degree below 64.
That is two more pairings and one MSM over the `N` item commitments.
The reference model has this attack as a test, where the placement equation passes and the degree check fails (vector VI-11).

## Who checks what

We assume ePBS (EIP-7732).

| Party | Checks | Holds |
|---|---|---|
| sender | computes `K` and signs its versioned hash | its items |
| mempool node | each item against `K` with `verify_cell_kzg_proof_batch` as cell 0 of its replica, proof the point at infinity; `K` against the signed versioned hash | the transaction's items |
| builder | builds item blobs and their cell proofs, the 64 aggregated proofs and `D`; publishes all sidecars | all items |
| proposer | picks a bid whose `blob_kzg_commitments` includes the item blobs; nothing item-specific | no blob data |
| PTC | `payload_present` and `blob_data_available` as today | its columns |
| every node, sampling only | in `verify_execution_payload_envelope`: the placement equation and the degree check | no blob data |
| EL | item versioned hashes against the list the CL passes; `blob_gas_used`; the row limit | no blob data |
| column custodians | their cells against the blob commitments, as today | their columns |

The item commitments travel in the payload envelope, which the bid's block hash already binds through the transactions' versioned hashes.
At 21 blobs per block that is up to 1,344 commitments, 64,512 bytes, which we did not want in every bid.

A transaction is either included with every item placed and available, or not included at all.

## Pricing

- an item pays `GAS_PER_BLOB / 64` = 2,048 blob gas, from the EIP-8141 `max_fee` budget at the blob base fee
- `blob_gas_used` counts paid gas (whole blobs plus items), so padding neither pays nor moves the base fee
- the block limit counts rows (whole blobs plus item blobs, padding included), so it bounds what the network carries
- padding is at most 63 cells per block, all in the last item blob
- the target stays in blob gas: 14 blobs is 1,835,008 blob gas, i.e. 896 items' worth
- each item leaves 80 bytes onchain after its data is pruned (a 32-byte versioned hash and a 48-byte commitment), which we price as 80 bytes of frame data: 1,280 gas, or 5,120 at the calldata floor

## The stealth payment, worked

For the ERC-8441 payment in our fixture, the announcement's `ephemeralPubKey` becomes `epk || item_versioned_hash`, 65 bytes, distinct from the 1,601-byte calldata form and ERC-BBBB's 67-byte blob form.

Blob gas per payment:

| Way | Blob gas | At the EIP-7918 reserve, in base-fee units (estimate) |
|---|---|---|
| one item | 2,048 | 128 |
| 51 field elements, if sold by the field element | 1,632 | 102 |
| alone in a blob | 131,072 | 8,192 |

Eighty payments fill two item blobs (64 and 16) and pay 163,840 blob gas.
Packed by the field element they would fit one blob, since 80 × 51 = 4,080, but only through an aggregator.
The announcement measured 29,169 gas at Prague as a type-2 transaction, the same as ERC-BBBB's blob form, since ABI encoding pads 65 and 67 bytes to the same three words.

## How this compares

| | aggregator with ERC-8179 | items |
|---|---|---|
| who packs | an aggregator | the builder |
| who checks placement | readers, offchain or with point evaluations at about 50,000 gas per field element | every node, as a validity condition |
| leaving a piece out | possible, visible to readers only | only by leaving out the transaction |
| who learns each piece's sender before inclusion | the aggregator, privately | everyone, through the public mempool |
| payment | outside the protocol | blob gas, burned |
| granularity | one field element | one cell |
| needs a fork | no | yes |

## Costs and open questions

- cell granularity costs a payload of 51 field elements about 25% more than an exact range (2,048 vs 1,632 blob gas), and fits 64 per blob where 80 would fit; is one cell the right unit, or is there a cheap way to go below it
- the builder computes the cell proofs of item blobs, which EIP-7594 has senders compute for whole blobs; we measured 0.205 to 0.295 s per item blob on one thread of a 2.3 GHz Xeon with c-kzg 2.1.8, independent across blobs; is that acceptable within ePBS deadlines at 21 item blobs
- validators run three MSMs (up to about 1,400 points) and four pairings per block with items; we have not measured this with a production library
- items are fetched in full in the mempool (up to 131,072 bytes per transaction), not sampled as EIP-8070 samples blobs
- inclusion lists (FOCIL, EIP-7805) skip frame transactions today; if it covered them, an inclusion list of 8 KiB could carry a transaction with at most three items in wrapper form, which no blob transaction fits
- everything here leans on KZG: the coset encoding, the aggregated cell proofs, and the degree bound from the setup's 65 G2 powers; a post-quantum DA layer such as EIP-8479 would need a different placement check, and we would like to know how one could look
- is `ITEMPARAM`'s placement useful to contracts, or is the item's versioned hash enough

## Links

- the EIP draft: `spec/EIP-IIII-blob-items.md`
- reference model, tests and vectors: `ref/`
- worked example: `examples/stealth-payment.md`
- survey of related work: `survey/SURVEY.md`
