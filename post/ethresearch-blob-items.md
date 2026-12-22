# Blob items: sharing blobs without an aggregator

## TLDR;

[ERC-8441](https://ercs.ethereum.org/ERCS/erc-8441), i.e. `schemeId` 3 of [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564), announces a 1,568-byte ML-KEM ciphertext with every payment. [ERC-BBBB](https://github.com/namnc/pq-stealth-scheme5-public/blob/main/spec/ERC-BBBB-erc8441-blobs.md) moves the ciphertext into a blob, which cuts the announcement from 88,170 to 29,169 gas, but a sender alone then pays for a whole blob of 131,072 bytes to post 1,568. In this post we propose blob items, a way for transactions to share blobs with no aggregator and no coordination between senders.

We TL;DR:
- let an [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transaction list up to 64 items in a new item frame, each item a cell of 64 field elements named by the versioned hash of its KZG commitment
- have the builder pack the block's items into shared blobs in block order, writing each item into its cell as a polynomial so that the cell's own KZG proof also proves the item
- have every node check the packing from 64 aggregated cell proofs and one degree proof, with four pairings and no blob data
- charge each item 2,048 blob gas, 1/64 of a blob, whoever else is in the block, so a sender alone in its block pays the same as one among hundreds

A builder that leaves an item out cannot include its transaction, and transactions without items stay as they are.

> We have an accompanying [repo](<repo link>) with the EIP draft, a Python reference model with 56 tests and 15 test vectors, and the stealth payment worked through. This post follows [PQ SAP - PQ Anonymity](https://ethresear.ch/t/pq-anonymity-for-stealth-address-protocol/26094), which introduces `schemeId` 3.

## Introduction

Blob space is sold by the blob. A blob holds 4,096 field elements and pays 131,072 blob gas ([EIP-4844](https://eips.ethereum.org/EIPS/eip-4844)) however little of it is used. A transaction with a few kilobytes that offchain readers need, and that no contract reads, has three options today: 1) calldata, priced as execution gas and kept in history forever, 2) a blob of its own, paid for in full, or 3) an aggregator that packs pieces from many senders into one blob.

The ERC-8441 ciphertext fills 51 of a blob's 4,096 field elements, about 1.2%. An aggregator would remove the waste, but it learns which sender submitted which piece, it can drop or delay any piece, and it has to be paid outside the protocol. The designs we found also leave the placement unchecked.

> Reality check: the [ERC-8179](https://ercs.ethereum.org/ERCS/erc-8179) draft says its declarations "should be treated as claims, not guarantees". The [Blob Aggregation](https://ethresear.ch/t/blob-aggregation-step-towards-more-efficient-blobs/21624) post says "there is no guarantee that the Blob Aggregator actually includes the blob shard in the blob", and lists support in the protocol, "potentially as a new transaction type", as one option. [Blob Sharing for Based Rollups](https://ethresear.ch/t/blob-sharing-for-based-rollups/22659) leaves builder commitments with slashing to future work.

The closest design we know of is dapplion's [Blob sharing protocol](https://hackmd.io/@dapplion/blob_sharing) note, where the publisher signs a KZG commitment to its chunk and the aggregator proves that the chunk's polynomial, shifted to its offset, is part of the blob. Blob items keep a commitment per piece, but the builder packs and every node checks, so neither the aggregator nor the shift proof is needed.

We describe the design in Part 1, and its costs and limits in Part 2.

## Part 1: the design

### Item frames

EIP-8141 lets another EIP add a frame mode, and [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) does so for proof aggregation: a frame declares the proofs a transaction depends on, and the block carries one proof for all of them. Items follow the same pattern. An item frame lists the items a transaction needs by their versioned hashes, the items travel beside the transaction in its network wrapper as blobs do, and the block carries one placement proof for all of them.

An item frame is never executed. Its data is a list of 32-byte versioned hashes, it has no target, value or gas limit, and its receipt has status 1 and no gas used. Contracts read the hashes with EIP-8141's `FRAMEPARAM` and `FRAMEDATALOAD`, so there is no new opcode, and the EIP-8141 payload, signature hash and frame encoding stay as they are.

> Here is a stealth payment as one frame transaction:

```
[0] PROOF    the scheme's verifier   the sender's signature, if its scheme uses a proof frame
[1] VERIFY   the sender              approves execution and payment
[2] ITEM     (none)                  the ciphertext's item versioned hash, 32 bytes
[3] SENDER   the stealth address     the payment, as the frame's value
[4] SENDER   the ERC-5564 Announcer  announce(3, stealthAddress, epk || item_versioned_hash, metadata)
wrapper:     the item (2,048 bytes) and its commitment (48 bytes)
```

The wallet computes one KZG commitment (0.047 s with c-kzg on one thread), puts its versioned hash in frames [2] and [4], and sends the wrapper. Nothing else happens until a builder includes the transaction and places the item.

### Why the transaction holds the hash and not the item

EIP-8141 already lets a transaction leave some bytes out of its signature hash: it elides the proofs of proof frames, since a signature cannot commit to its own bytes. We considered doing the same with an item, so that the transaction carries the item and the builder moves it to a blob. An item does not sign anything, and the sender has to commit to what the item holds, so the signature would cover its versioned hash either way. Moving the bytes out would also need block bodies whose frames have their data removed, which EIP-8141 leaves to a later EIP. With the hash in the transaction and the item in the wrapper, the transaction is the same object when it is signed, propagated, included and after pruning, as a blob transaction is today.

> The rule we follow: data can leave a transaction only if no execution reads it. Contracts never read an item, so items can leave.

### The item's polynomial, not its bytes

PeerDAS splits each extended blob into 128 cells of 64 field elements ([EIP-7594](https://eips.ethereum.org/EIPS/eip-7594)). Cells 0 to 63 are the blob itself, cell $j$ being field elements $64j$ to $64j + 63$. Cell $j$ sits on the coset $h_j H_{64}$, where $H_{64}$ is the group of 64th roots of unity, so on that coset $x^{64}$ is the constant $h_j^{64}$.

The sender commits to its item's polynomial $Q$, of degree below 64, interpolated over $H_{64}$, cell 0's coset:

$$K = [Q(\tau)]_1$$

When the builder places the item in cell $j$, it writes $Q$ evaluated on coset $j$. The cell's interpolating polynomial is then $Q$ wherever the item lands, so the cell-proof equation that PeerDAS already uses also proves the item, with $C_b$ the item blob's commitment and $\pi_{b,j}$ the cell's proof:

$$e(C_b - K, [1]_2) = e(\pi_{b,j}, [\tau^{64} - h_j^{64}]_2)$$

No shift proof is needed, and $\pi_{b,j}$ is a cell proof the builder computes anyway. Cell 0 holds the item as it is, and a reader of any other cell converts it back with two 64-point FFTs.

$K$ is also the ordinary blob commitment of the item's replica blob, the blob whose every cell holds $Q$ on that cell's coset. So the sender can compute it with `blob_to_kzg_commitment`, and the point evaluation precompile opens it unchanged.

### Placement by block order

Under this encoding every free cell is as good as any other, so we need no placement table. The block's $k$-th item, counting transactions in block order and each transaction's item frames in order, goes to item blob $\lfloor k/64 \rfloor$, cell $k \bmod 64$. Item blobs follow the whole blobs in the block's blob list, and the cells after the last item are zero.

An item's position depends only on the transactions before it, so a reader finds it from the block alone. Contracts see only the versioned hash, which the sender fixed. The position, the item blob's commitment and its row all depend on the rest of the block, and if execution could read any of them, a builder that reorders transactions would have to execute them again.

### One check per block, with no data

Checking every cell proof would take one pairing equation per item, so the builder combines them. With $r$ a hash of all the item blob commitments and item commitments, it publishes 64 proofs

$$P_j = \sum_b r^b \pi_{b,j}, \quad j = 0, \dots, 63$$

and every node checks, with $s$ a second challenge and $K_{64b+j} = 0$ past the last item,

$$e\Big(\sum_j s^j (X_j + h_j^{64} P_j), [1]_2\Big) = e\Big(\sum_j s^j P_j, [\tau^{64}]_2\Big), \quad X_j = \sum_b r^b (C_b - K_{64b+j})$$

That is two pairings and two MSMs, the larger over at most $N + B + 64$ points for $N$ items in $B$ item blobs. A non-zero padding cell fails it, and so does an item in the wrong cell. The weights $r^b$ matter: without them, errors in the same cell of two item blobs could cancel, as test vector VI-14 shows. So does hashing the proofs into $s$: since $X^{64} - h_j^{64}$ and $X^{64} - h_i^{64}$ differ by a constant, a builder that knew $s$ in advance could hide a wrong item by moving its error into two of the 64 proofs (test vector VI-15).

### The degree proof

The equation above says nothing about the degree of $K$, and a sender and a builder can use that. They collude on $K = [Q(\tau) + a\tau^{64}]_1$. On coset $j$ that polynomial agrees with $Q + a h_j^{64}$, so the builder writes that into the cell, subtracts $a[1]_1$ from the cell's proof, and the equation holds. The item then reads back differently depending on where it lands, and the point evaluation precompile opens $K$ to values the cell does not hold.

One G2 point per block stops this:

$$D = \Big[\tau \sum_k r^k Q_k(\tau)\Big]_2, \qquad e\Big(\sum_k r^k K_k, [\tau]_2\Big) = e([1]_1, D)$$

The EIP-4844 setup has G2 powers up to $\tau^{64}$ only, so $D$ exists only if every $Q_k$ has degree below 64. That is two more pairings and one MSM over the $N$ item commitments. The reference model has the attack as a test, where the placement equation passes and the degree check fails (test vector VI-11).

The EIP's Security Considerations sketch why the two checks together are sound: an algebraic adversary, a discrete-log assumption over the setup's 4,096 G1 and 65 G2 powers, and the hash as a random oracle, giving at most $Q \cdot (N + B + 61) \cdot 3 / 2^{256}$ for $Q$ hash queries. We have not had the argument reviewed, and would welcome that.

At the largest block, 21 item blobs and 1,344 items, the check took 0.162 s on one thread with the arkworks BLS12-381 bindings, most of it decoding and subgroup-checking the 1,429 points (0.093 s) and the MSMs (0.052 s); the four pairings took 0.003 s.

### Who checks what

We assume ePBS ([EIP-7732](https://eips.ethereum.org/EIPS/eip-7732)).

| Party | Checks | Holds |
|---|---|---|
| sender | computes $K$ and lists its versioned hash in an item frame | its items |
| mempool node | each item against $K$ with `verify_cell_kzg_proof_batch`, as cell 0 of its replica with the point at infinity as proof; $K$ against the signed versioned hash | the transaction's items |
| builder | builds the item blobs and their cell proofs, the 64 aggregated proofs and $D$; publishes all sidecars | all items |
| proposer | picks a bid whose `blob_kzg_commitments` include the item blobs; nothing specific to items | no blob data |
| PTC | `payload_present` and `blob_data_available` as today | its columns |
| every node, sampling only | the placement equation and the degree check, in `verify_execution_payload_envelope` | no blob data |
| EL | the item frame rules; the block's item versioned hashes against the list the CL passes; `blob_gas_used`; the row limit | no blob data |
| column custodians | their cells against the blob commitments, as today | their columns |

The item commitments travel in the payload envelope, which the bid's block hash already binds through the transactions' item frames. At 21 blobs per block that is up to 1,344 commitments, 64,512 bytes, which we did not want in every bid. A transaction is either included with every item placed and available, or not included at all.

## Part 2: costs and limits

### Pricing

- an item pays `GAS_PER_BLOB / 64` = 2,048 blob gas, from the EIP-8141 `max_fee` budget at the blob base fee
- `blob_gas_used` counts paid gas, i.e. whole blobs and items, so padding neither pays nor moves the base fee
- the block limit counts rows, i.e. whole blobs and item blobs with their padding, so it bounds what the network carries
- padding is at most 63 cells per block, all in the last item blob
- the target stays in blob gas: 14 blobs is 1,835,008 blob gas, or 896 items
- each item leaves 80 bytes onchain after its data is pruned, a 32-byte versioned hash and a 48-byte commitment; the hash pays as frame data, and we charge the commitment as 48 more non-zero bytes
- one item in its own frame costs 475 + 512 + 768 = 1,755 gas, or 5,696 at the calldata floor, and 64 items in one frame cost 82,395 gas, about 1,287 per item

> Since padding is not paid, blocks that pay the target on average can carry up to 63/64 of a row more without moving the fee. At a target of 14 that is about 15 rows, about 7% more data than the fee market sees. Counting padding in the excess would close the gap, but a builder could then add 63 cells to it with one item.

### Why one cell

Cell granularity costs a 51-field-element ciphertext about 25% more than an exact range, 2,048 against 1,632 blob gas, and a blob holds 64 such items where 80 ciphertexts would fit field element by field element. Smaller units do not help here. A unit has to be a coset of power-of-two size, so with 32- or 16-element units the ciphertext still takes 64, and with 8-element units it takes 56. That saves 12.5% of the blob gas but needs 7 commitments instead of 1, i.e. 560 bytes kept onchain instead of 80 and 7,680 more gas, plus proofs the builder would compute outside PeerDAS.

### A sender alone in its block

This is the case we care most about: a sender with nobody to share a blob with. Its item takes cell 0 of an item blob of its own, the other 63 cells are zero padding that nobody pays for, and it pays 2,048 blob gas as it would among hundreds.

The network still carries a full row, since the item's cell and the 64 extension cells are non-zero, 65 of 128 (test vector VI-13). The row counts against the blob maximum, as [EIP-8142](https://eips.ethereum.org/EIPS/eip-8142) counts its own partly filled payload blob. Below the maximum, the builder pays for the row in proving time and bandwidth. At the maximum, the lone item's row is one a whole blob could use: it fits beside 20 whole blobs under a maximum of 21 but not beside 21, and it competes on priority fee.

> Reality check: a fixed blob gas price does not get a lone item included. The blob base fee is burned, so the builder earns only the priority fee, and the first item of an item blob costs it a whole row, 0.205 to 0.295 s of proofs and 268,288 bytes of cells and proofs, while the next 63 items in that blob cost it nothing more. A lone item gets in at once only if its tip covers a row. How that plays out at the tips senders actually pay is something we cannot know without data.

We considered three other rules and did not take them:
- letting the last item blob go past the maximum, so a lone item always fits; the worst case rises by one row, from 21 to 22, about 4.8%
- charging the padding to the items in the last item blob; a sender's price would then depend on who else showed up
- carrying a lone item in calldata; it would stay in history forever, at a different price, chosen by the builder

### The stealth payment, worked

For the ERC-8441 payment in our fixture, the announcement's `ephemeralPubKey` becomes `epk || item_versioned_hash`, 65 bytes, which a scanner tells apart by length from the 1,601-byte calldata form and ERC-BBBB's 67-byte blob form. The item form needs no index, since the versioned hash names the ciphertext itself.

| Way | Blob gas per payment | At the EIP-7918 reserve, in base-fee units (estimate) |
|---|---|---|
| one item | 2,048 | 128 |
| 51 field elements, if sold by the field element | 1,632 | 102 |
| alone in a blob | 131,072 | 8,192 |

Eighty payments fill two item blobs, of 64 and 16 items, and pay 163,840 blob gas. Packed by the field element they would fit one blob, since 80 × 51 = 4,080, but only through an aggregator. The announcement measured 29,169 gas at Prague as a type-2 transaction, the same as ERC-BBBB's blob form, since ABI encoding pads 65 and 67 bytes to the same three words. We have not measured the full frame transaction.

Scanning works as it does for ERC-BBBB's blob form. The ERC-8441 view tag is derived from the shared secret, which needs the ciphertext, so a scanner reads the item behind every announcement before it knows which payments are its own. Reading every item also hides from the serving node which one the wallet wanted. Within the retention window of about 18 days, a cell checked against its blob commitment is enough, because the block's placement check ties that cell to the item commitment. After pruning, a copy from anywhere can be checked by recomputing the commitment, and when nobody has a copy the app decides what to do (ERC-BBBB defines an unresolved state for this).

### What this does not solve

Items are for data that offchain readers need and contracts do not read, from about a hundred bytes to 126,976 bytes per transaction. They do not help with:
- data that contracts read, since execution sees only the versioned hash, and a point evaluation costs 50,000 gas per field element
- permanence, since item blobs are pruned with every other blob after about 18 days
- short data, since one item in its own frame costs as much execution gas as about 110 non-zero calldata bytes, or 89 at the floor, before its blob gas
- long data, since 64 items have the size and blob gas of a whole blob, which needs no item commitments
- inclusion lists, which skip frame transactions as [EIP-7805](https://eips.ethereum.org/EIPS/eip-7805) is written today
- full blocks, where a lone item's row competes with a whole blob
- a unified data fee, under which items would save history but probably not fees, as below

### BiB and a unified data fee

Toni's [Blocks are dead, long live blobs](https://ethresear.ch/t/blocks-are-dead-long-live-blobs/24611) describes EIP-8142, which puts the block's transactions into payload blobs, and sketches a unified data gas. We do not depend on either: [EIP-8081](https://eips.ethereum.org/EIPS/eip-8081), the Hegota meta EIP, lists EIP-8142 as declined and EIP-8141 as scheduled.

If EIP-8142 does ship, items fit it well. Items could start at the first cell boundary after the transactions in the payload blobs, so a lone item would take one cell of a blob the block publishes anyway, and item blobs would go away. Only the placement map changes, since the placement check takes any blob commitments. EIP-8142's decoder would need an items section after the transactions, and items would still pay a blob fee, which EIP-8142 does not ask of payload blobs.

A unified data fee is harder. Items save fees because calldata and blobs are priced in two markets. With one fee per byte, the calldata form of a stealth announcement pays for 1,536 more bytes than the item form, while an item pays for a 2,048-byte cell plus 80 bytes, so calldata would win. That is our estimate, as the proposal does not cover items. Items would still keep 80 bytes in history where calldata keeps 1,568, so a unified fee that charged permanent bytes more than pruned ones would keep them useful.

### Compared with an aggregator

| | aggregator with ERC-8179 | items |
|---|---|---|
| who packs | an aggregator | the builder |
| who checks placement | readers, offchain or with point evaluations at about 50,000 gas per field element | every node, as a validity condition |
| leaving a piece out | possible, visible to readers only | only by leaving out the transaction |
| who learns each piece's sender before inclusion | the aggregator, privately | everyone, through the public mempool |
| payment | outside the protocol | blob gas, burned |
| granularity | one field element | one cell |
| needs a fork | no | yes |

## Open questions

We would like feedback on these in particular:
- a review of the soundness argument in the EIP's Security Considerations
- whether builders can compute the cell proofs of item blobs within ePBS deadlines; we measured 0.205 to 0.295 s per item blob on one thread of a 2.3 GHz Xeon with c-kzg 2.1.8, and 1.10 to 1.61 s for all 21 item blobs of the largest block across 4 CPUs, where EIP-7594 has senders compute these proofs for whole blobs
- whether lone items get included promptly at the tips senders pay, since the first item of an item blob costs the builder a row
- distributed publishing: PeerDAS nodes publish columns themselves when `engine_getBlobsV2` returns all of a block's blobs from their own blobpool, and it returns nothing if one is missing; item blobs are never in a blobpool, so we let a node rebuild them from the items in its mempool through a new `engine_getItemsV1`, at the cost of recomputing the cell proofs once the envelope arrives
- whether a lone item's row at a full block should go past the maximum, or compete on tip as it does now
- inclusion lists: if they covered frame transactions, an 8 KiB list could carry a transaction with at most three items in wrapper form, which no blob transaction fits
- the mempool, where items are fetched in full, up to 131,072 bytes per transaction, rather than sampled as [EIP-8070](https://eips.ethereum.org/EIPS/eip-8070) samples blobs
- a post-quantum DA layer: the coset encoding, the aggregated cell proofs and the degree bound all lean on KZG, and a design such as [EIP-8479](https://ethereum-magicians.org/t/eip-8479-post-quantum-peerdas-and-variable-size-blobs/30167) would need a different placement check
- the frame mode: 7 is a placeholder, since drafts already claim 4 ([EIP-7906](https://eips.ethereum.org/EIPS/eip-7906)), 5 (both EIP-8288 and [EIP-8209](https://eips.ethereum.org/EIPS/eip-8209)), 6 (EIP-8209) and 8 ([EIP-8425](https://eips.ethereum.org/EIPS/eip-8425)), and EIP-8141 may want a registry of modes
