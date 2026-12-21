# Blob items: sub-blob data packed by the builder and checked by every node

We propose a way for a transaction to carry a small piece of data, an item, that the builder packs into a blob shared with other transactions, and that every node can check was packed correctly without holding any blob data.
There is a draft EIP and a Python reference model with test vectors.
We would like feedback on the design before we take it further.

## TL;DR

- an item is one cell: 64 field elements, 2,048 bytes, at most 1,984 bytes of payload with the usual 31 bytes per field element
- an EIP-8141 frame transaction lists up to 64 items in item frames, a new frame mode, by the versioned hashes of KZG commitments to each item's polynomial of degree below 64
- the network wrapper carries the items, as it carries blobs, and the transaction itself only ever holds the versioned hashes
- the builder packs the block's items in block order into item blobs, and writes each item into its cell as the item's polynomial evaluated on that cell's coset
- that makes the cell's existing KZG proof against the blob commitment a proof of the item, wherever the item lands, with no shift proof
- each block carries 64 aggregated cell proofs and one G2 degree proof, which every node checks with four pairings and no blob data
- an item pays 2,048 blob gas, 1/64 of a blob, whoever else is in the block, so a sender alone in its block pays the same as one among hundreds
- senders do not coordinate and there is no aggregator: the builder packs items when it builds the block
- a builder that leaves an item out cannot include its transaction

## The problem

Blob space is sold by the blob.
A blob is 4,096 field elements and pays 131,072 blob gas (EIP-4844) however much of it is used.
A transaction with a few kilobytes that offchain readers need and no contract reads has three options today:

- calldata, priced as execution gas and kept in history forever
- a blob of its own, paid for in full
- an aggregator that packs pieces from many senders into one blob

Our motivating case is post-quantum stealth payments.
An ERC-8441 payment with `schemeId` 3 announces a 1,568-byte ML-KEM-1024 ciphertext.
ERC-BBBB moves the ciphertext into a blob, which cuts the announcement from 88,170 to 29,169 gas at Prague.
But the ciphertext uses 51 of the blob's 4,096 field elements, about 1.2%, and a sender alone pays for all of them.

An aggregator learns which sender submitted which piece, can drop or delay any piece, and has to be paid outside the protocol.
The designs we found leave placement unchecked:

- the ERC-8179 draft says its declarations "should be treated as claims, not guarantees"
- the Blob Aggregation post (topic 21624) says "there is no guarantee that the Blob Aggregator actually includes the blob shard in the blob" and lists protocol support, "potentially as a new transaction type", as one option
- the based-rollup blob sharing post (topic 22659) sketches builder commitments with slashing as future work

The closest design we know of is dapplion's "Blob sharing protocol" note.
The publisher signs a KZG commitment to its chunk, and the aggregator proves the chunk's polynomial, shifted to its offset, is part of the blob.

## The idea

### An item frame, like EIP-8288's dependency frames

EIP-8141 lets another EIP add a frame mode.
EIP-8288 uses that for proof aggregation: a frame declares the proofs a transaction depends on, and the block carries one aggregate proof for all of them.
Items follow the same pattern.
An item frame declares the items a transaction needs, by their versioned hashes, the items travel beside the transaction in its network wrapper, and the block carries one aggregate placement proof.

An item frame is never executed.
Its data is a list of 32-byte versioned hashes, it has no target, value or gas limits, and its receipt says status 1 with no gas used.
Contracts can read the hashes with EIP-8141's `FRAMEPARAM` and `FRAMEDATALOAD`, so there is no new opcode, and the EIP-8141 payload and signature hash are unchanged.

For a stealth payment, one frame transaction does everything:

| Frame | Mode | Does |
|---|---|---|
| proof, if the signature scheme uses one | `PROOF` | proves the sender's signature |
| validation | `VERIFY` | approves the sender and payer |
| item | `ITEM` (7, provisional) | lists the ciphertext's item versioned hash |
| payment | `SENDER` | sends value to the stealth address |
| announcement | `SENDER` | calls the ERC-5564 Announcer with `epk || item_versioned_hash`, 65 bytes |

The wallet computes one KZG commitment (0.047 s with c-kzg on one thread), puts the versioned hash in both frames, and sends the wrapper.
Nothing else happens until the builder includes the transaction and places the item.

### Why the transaction holds the hash, not the bytes

We considered letting the transaction carry the item's bytes in a frame and having the builder strip them, as EIP-8141 allows for proofs.
EIP-8141 elides proofs from the signature hash because a signature cannot commit to its own bytes.
An item does not sign anything, and the sender must commit to its content, so the signature would cover the item's versioned hash either way.
Stripping bytes would also need block bodies with frames whose data is removed, which EIP-8141 leaves to a later EIP.
With the hash in the transaction and the item in the wrapper, the transaction is the same object when signed, propagated, included and after pruning, as a blob transaction is.

The general rule is that data can leave a transaction only if no execution reads it.
Contracts never read an item, so items can leave.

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
The block's `k`-th item, counting transactions in block order and each transaction's item frames in order, goes to item blob `k / 64`, cell `k % 64`.
Item blobs follow the whole blobs in the block's blob list, and the cells after the last item are zero.

An item's position depends only on the transactions before it, so a reader can find it from the block alone.
Contracts see only the versioned hash, which the sender fixed.
The position, the item blob's commitment and its row all depend on the rest of the block, and exposing any of them to execution would make builders re-execute transactions after reordering.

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
| sender | computes `K` and lists its versioned hash in an item frame | its items |
| mempool node | each item against `K` with `verify_cell_kzg_proof_batch` as cell 0 of its replica, proof the point at infinity; `K` against the signed versioned hash | the transaction's items |
| builder | builds item blobs and their cell proofs, the 64 aggregated proofs and `D`; publishes all sidecars | all items |
| proposer | picks a bid whose `blob_kzg_commitments` includes the item blobs; nothing item-specific | no blob data |
| PTC | `payload_present` and `blob_data_available` as today | its columns |
| every node, sampling only | in `verify_execution_payload_envelope`: the placement equation and the degree check | no blob data |
| EL | the item frame rules; the block's item versioned hashes against the list the CL passes; `blob_gas_used`; the row limit | no blob data |
| column custodians | their cells against the blob commitments, as today | their columns |

The item commitments travel in the payload envelope, which the bid's block hash already binds through the transactions' item frames.
At 21 blobs per block that is up to 1,344 commitments, 64,512 bytes, which we did not want in every bid.

A transaction is either included with every item placed and available, or not included at all.

## Pricing

- an item pays `GAS_PER_BLOB / 64` = 2,048 blob gas, from the EIP-8141 `max_fee` budget at the blob base fee
- `blob_gas_used` counts paid gas (whole blobs plus items), so padding neither pays nor moves the base fee
- the block limit counts rows (whole blobs plus item blobs, padding included), so it bounds what the network carries
- padding is at most 63 cells per block, all in the last item blob
- the target stays in blob gas: 14 blobs is 1,835,008 blob gas, i.e. 896 items' worth
- padding is not paid, so blocks that pay the target on average can carry up to 63/64 of a row more without moving the fee: about 15 rows at a target of 14, about 7% more data than the fee market sees
- each item leaves 80 bytes onchain after its data is pruned, a 32-byte versioned hash and a 48-byte commitment; the hash pays as frame data and we charge the commitment as 48 more non-zero bytes
- one item in its own frame costs 475 + 512 + 768 = 1,755 gas, or 5,696 at the calldata floor; 64 items in one frame cost 82,395 gas, about 1,287 per item

## A sender alone in its block

The case we care most about is a sender with nobody to share with.
Its item takes cell 0 of an item blob of its own, and the other 63 cells are zero padding that nobody pays for.
It pays 2,048 blob gas, as it would among hundreds.

The network still carries a full row: the item's cell plus the 64 extension cells are non-zero, 65 of 128 (vector VI-13).
The row counts against the blob maximum, as EIP-8142 counts its own partly filled payload blob.
Below the maximum, the builder pays for the row in proving time and bandwidth.
At the maximum, the lone item's row is one a whole blob could use: it fits beside 20 whole blobs at a maximum of 21, not beside 21, and it competes on priority fee.

We considered three other rules and did not take them:

- letting the last item blob go past the maximum, so a lone item always fits; the worst case rises by one row, 21 to 22, about 4.8%
- charging the padding to the items in the last item blob; a sender's price would depend on who else showed up
- carrying a lone item in calldata; it would stay in history forever at a different price, chosen by the builder

## The stealth payment, worked

For the ERC-8441 payment in our fixture, the announcement's `ephemeralPubKey` becomes `epk || item_versioned_hash`, 65 bytes, distinct from the 1,601-byte calldata form and ERC-BBBB's 67-byte blob form.
The item form needs no index, since the versioned hash names the ciphertext itself.

Blob gas per payment:

| Way | Blob gas | At the EIP-7918 reserve, in base-fee units (estimate) |
|---|---|---|
| one item | 2,048 | 128 |
| 51 field elements, if sold by the field element | 1,632 | 102 |
| alone in a blob | 131,072 | 8,192 |

Eighty payments fill two item blobs (64 and 16) and pay 163,840 blob gas.
Packed by the field element they would fit one blob, since 80 × 51 = 4,080, but only through an aggregator.
The announcement measured 29,169 gas at Prague as a type-2 transaction, the same as ERC-BBBB's blob form, since ABI encoding pads 65 and 67 bytes to the same three words.
We have not measured the full frame transaction.

Scanning works as it does for ERC-BBBB's blob form.
The ERC-8441 view tag needs the shared secret, which needs the ciphertext, so a scanner reads the item behind every announcement before it knows which payments are its own.
Reading every item also hides which one a wallet wanted from the node serving it.
Within the roughly 18-day retention window, a cell checked against its blob commitment is enough, because the block's placement check ties that cell to the item commitment.
After pruning, a copy from anywhere can be checked by recomputing the commitment, and what an app does when nobody has a copy is up to the app (ERC-BBBB defines an unresolved state for this).

## What this does not solve

Items are for data that offchain readers need and contracts do not read, from about a hundred bytes to 126,976 bytes per transaction.
They do not help with:

- data that contracts read, since execution sees only the versioned hash (a point evaluation costs 50,000 gas per field element)
- permanence, since item blobs are pruned with every other blob after about 18 days
- short data: one item in its own frame costs as much execution gas as about 110 non-zero calldata bytes, or 89 at the floor, before its blob gas
- long data: 64 items is the size and blob gas of a whole blob, which needs no item commitments
- inclusion lists, which skip frame transactions as EIP-7805 is written today
- full blocks, where a lone item's row competes with a whole blob
- a unified data fee, under which items would save history but probably not fees (see below)

## BiB and a unified data fee

Toni Wahrstätter's "Blocks are dead, long live blobs" (topic 24611) describes EIP-8142, which puts the block's transactions into payload blobs, and sketches a unified data gas.
We do not depend on either.
EIP-8081, the Hegotá meta EIP, lists EIP-8142 as declined and EIP-8141 as scheduled.

If EIP-8142 does ship, items fit it well.
Items could start at the first cell boundary after the transactions in the payload blobs, so a lone item would take one cell of a blob the block publishes anyway and item blobs would go away.
Only the placement map changes, since the placement check takes any blob commitments.
EIP-8142's decoder would need an items section after the transactions, and items would still pay a blob fee, which EIP-8142 does not ask of payload blobs.

A unified data fee is harder.
Items save fees because calldata and blobs are priced in two markets.
With one per-byte fee, the calldata form of a stealth announcement pays for 1,536 more bytes than the item form, and an item pays for a 2,048-byte cell plus 80 bytes, so calldata would win.
That is our estimate; the proposal does not cover items.
Items would still keep 80 bytes in history where calldata keeps 1,568, so a unified fee that charged permanent bytes more than pruned ones would keep them useful.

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

- cell granularity costs a payload of 51 field elements about 25% more than an exact range (2,048 vs 1,632 blob gas), and fits 64 per blob where 80 would fit
- smaller units do not pay for ERC-8441: a unit has to be a coset of power-of-two size, so 32- and 16-element units still round 51 up to 64, and 8-element units reach 56, saving 12.5% of the blob gas for 7 commitments instead of 1 (560 bytes kept onchain instead of 80, and 7,680 more gas), plus proofs the builder would compute outside PeerDAS
- the builder computes the cell proofs of item blobs, which EIP-7594 has senders compute for whole blobs; we measured 0.205 to 0.295 s per item blob on one thread of a 2.3 GHz Xeon with c-kzg 2.1.8, independent across blobs; is that acceptable within ePBS deadlines at 21 item blobs
- validators run three MSMs (up to about 1,400 points) and four pairings per block with items; we have not measured this with a production library
- items are fetched in full in the mempool (up to 131,072 bytes per transaction), not sampled as EIP-8070 samples blobs
- PeerDAS nodes publish columns themselves when `engine_getBlobsV2` returns all of a block's blobs from their own blobpool, and it returns nothing if one is missing; item blobs are never in a blobpool, so a block with items depends on the builder for all its columns, and a node that holds all the items would still need 0.205 to 0.295 s per item blob for the cell proofs; how much does that matter for liveness, and should item blobs get their own publishing path
- inclusion lists (FOCIL, EIP-7805) skip frame transactions today; if they covered them, an inclusion list of 8 KiB could carry a transaction with at most three items in wrapper form, which no blob transaction fits
- everything here leans on KZG: the coset encoding, the aggregated cell proofs, and the degree bound from the setup's 65 G2 powers; a post-quantum DA layer such as EIP-8479 would need a different placement check, and we would like to know how one could look
- at a full block, should a lone item's row be allowed past the maximum, or is competing on tip the right answer
- frame mode 7 is a placeholder: drafts already claim 4 (EIP-7906), 5 (both EIP-8288 and EIP-8209), 6 (EIP-8209) and 8 (EIP-8425), and EIP-8141 may want a registry of modes

## Links

- the EIP draft: `spec/EIP-IIII-blob-items.md`
- reference model, tests and vectors: `ref/`
- worked example: `examples/stealth-payment.md`
- survey of related work: `survey/SURVEY.md`
