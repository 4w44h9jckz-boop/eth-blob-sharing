# Blob items: sharing blobs without an aggregator

## TLDR;

In this repository we draft an EIP for blob items: a transaction lists small pieces of data, the builder packs them into blobs shared with other transactions, and every node checks the packing without holding blob data. Our motivating case is [ERC-8441](https://ercs.ethereum.org/ERCS/erc-8441), i.e. `schemeId` 3 of [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564), whose every announcement carries a 1,568-byte ML-KEM ciphertext. The draft comes with a Python reference model, 56 tests, 15 test vectors, gas measured on real transactions, and the check timed at the largest block.

We TL;DR:
- let an [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transaction list up to 64 items in an item frame, each a 2,048-byte cell named by the versioned hash of its KZG commitment
- have the builder place the block's items in shared item blobs in block order, so that each cell's own KZG proof also proves its item
- have every node check the placement with 64 aggregated proofs, one degree proof and four pairings, without blob data
- charge each item 2,048 blob gas, 1/64 of a blob, whoever else is in the block, so a sender alone pays the same as one among hundreds

Transactions without items stay as they are. The EIP changes both the execution and the consensus layer, and assumes ePBS ([EIP-7732](https://eips.ethereum.org/EIPS/eip-7732)).

## Sizes and gas

| What | Bytes or gas |
|---|---|
| an item | one cell: 64 field elements, 2,048 B, up to 1,984 B of data at 31 B per field element |
| blob gas per item | 2,048, i.e. `GAS_PER_BLOB / 64` |
| an item frame with one item | 41 B; with the item's commitment, 1,755 gas, or 5,696 at the calldata floor |
| an item frame with 64 items | 2,061 B; 82,395 gas, or 328,512 at the floor |
| an ERC-8441 announcement's `ephemeralPubKey` | 1,601 B as calldata, 67 B in ERC-BBBB's blob form, 65 B as an item |
| announcement gas, Prague, before blob gas | 88,470 as calldata, 29,169 in the blob form and as an item |
| blob gas per stealth payment | 2,048 as an item, 131,072 alone in a blob |
| per block with items | 64 placement proofs and one degree proof, 3,168 B, checked with four pairings |
| the check at the largest block, 1,344 items | 0.162 s on one thread with the arkworks BLS12-381 bindings |

The announcement gas and the check's time are our measurements, in `ref/measure/`. ERC-BBBB publishes 88,170 for its own calldata fixture, which has 10 more zero bytes than ours.

## What is here

| Path | What it is |
|---|---|
| `spec/EIP-IIII-blob-items.md` | the EIP draft |
| `post/ethresearch-blob-items.md` | the ethresear.ch post |
| `examples/stealth-payment.md` | one ERC-8441 payment carried as an item, from its ciphertext to its announcement, priced three ways |
| `ref/` | the Python reference model, its tests, the test vectors and the measurements; see `ref/README.md` |
| `survey/SURVEY.md` | related work, and the constants the EIP rests on, with sources |
| `PLAN.md` | the design decisions, and what changed from the starting design |

## Running

From `ref/`:

```bash
pip install -r requirements.txt
```

```bash
python3 -m unittest discover -s tests
```

```bash
python3 gen_vectors.py --check
```

The tests take about 90 seconds and the vector check about 70 seconds on one core.

## Status

Everything here is a draft. The EIP number, ERC-BBBB's number and the item frame mode (7) are placeholders, and the EIP has no discussion thread yet.
