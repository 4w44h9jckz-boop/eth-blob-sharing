# Worked example: an ERC-8441 payment carried as a blob item

This example follows one ERC-8441 `schemeId` 3 payment from its ciphertext to its announcement, and prices it three ways.
Every value comes from the reference model in `../ref/` and can be rebuilt with the commands at the end.

## 1. The payment

The payment is the opening of vector V5-14 in pq-stealth-scheme5-public at commit `eae09a95e02cff7a820be00d0193608799f61e0b`, file `vectors/section-5.json`, vector VB-02, `given.calldata_form`.
It is copied to `../ref/fixtures/erc8441-opening.json`.

| Field | Value |
|---|---|
| `schemeId` | 3 |
| `stealthAddress` | `0x6b22737460657d298afef09fcd8a714fa65f6150` |
| ephemeral public key `epk` | `0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27`, 33 bytes, compressed secp256k1 |
| ciphertext `ct` | 1,568 bytes of ML-KEM-1024 ciphertext, starting `0xc4e814b15ccf149b` |
| `metadata` | `0xb0` |

## 2. The item

The ciphertext is laid out as ERC-BBBB lays it in a blob: 31 bytes in bytes 1 to 31 of each field element, byte 0 zero.

- 1,568 bytes take 51 field elements: 50 full ones and one holding the last 1,568 − 50 × 31 = 18 bytes, followed by 13 zero bytes.
- The item's other 13 field elements are zero.
- The item starts `0x00c4e814b15ccf149bb203c71c9a645e65ef681c682ee9fad35419e219ca5d91`.

Its commitment is the KZG commitment to its polynomial of degree below 64, which the sender computes with `blob_to_kzg_commitment` on the item's replica blob, or with a 64-term multi-scalar multiplication.

| | Value |
|---|---|
| item commitment | `0x813514dcb141e5d42ddf6ba6dc6a7701d395c38e536a5d693509744498fc0a367538b5e2534a74d2ace758ea31d88e9a` |
| item versioned hash | `0x01192d2896ea77aad5a156a27182c137909a402eba7d3bc070066d59fee0ee05` |

The sender's frame transaction lists the item versioned hash in `item_versioned_hashes`, and its network wrapper carries the item and its commitment.

## 3. The announcement

The announcement's `ephemeralPubKey` names the ciphertext by the item's versioned hash:

```
epk(33) || item_versioned_hash(32)  =  65 bytes
0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f2701192d2896ea77aad5a156a27182c137909a402eba7d3bc070066d59fee0ee05
```

| Form | `ephemeralPubKey` | Source |
|---|---|---|
| calldata | `epk(33) \|\| ct(1,568)` = 1,601 bytes | ERC-8441 |
| blob | `epk(33) \|\| versioned_hash(32) \|\| index(2)` = 67 bytes | ERC-BBBB |
| item | `epk(33) \|\| item_versioned_hash(32)` = 65 bytes | this example |

The three lengths differ, so a scanner tells the forms apart by length, as ERC-BBBB does for two of them.
The item form needs no index: the item versioned hash names the ciphertext itself, not the blob it sits in.

A scanner that sees the item form looks for the item in the same block.
The block's item commitments, in the payload envelope, give each item's position `k`.
The item is in item blob `k // 64`, cell `k % 64`, and `cell_to_item` turns the cell back into the item.
A scanner can also compute the versioned hash of every item it reads and match.
Either way the versioned hash authenticates what it reads, so after the blob is pruned the ciphertext can come from any source, e.g., the sender sending it again.

## 4. Announcement gas

Measured with the method of the pq-stealth-scheme5-public gas harness: Anvil 1.5.1 at the Prague hardfork, the canonical ERC-5564 announcer runtime at its mainnet address, one type-2 `announce()` transaction per row, and the receipt's `gasUsed`.
The script is `../ref/measure/announce_gas.py` and the results are in `../ref/measure/measured.json`.

| Form | Calldata bytes | Zero bytes | Gas used |
|---|---|---|---|
| calldata | 1,860 | 231 | 88,470 |
| blob | 324 | 229 | 29,169 |
| item | 324 | 229 | 29,169 |

- The blob row reproduces ERC-BBBB's published 29,169.
- ERC-BBBB publishes 88,170 for the calldata form, from a fixture with 241 zero bytes in 1,860.
  This payment has 231, and 10 bytes moving from zero to non-zero cost 30 gas each at the EIP-7623 floor, 300 gas in all.
- The item form is 2 bytes shorter than the blob form, but ABI encoding pads both to three 32-byte words, so the calldata and the gas are the same.

These rows are type-2 transactions at Prague.
As an EIP-8141 frame transaction, the announcement pays frame-transaction intrinsic gas instead, and the item adds 1,280 gas, or 5,120 where the calldata floor applies (section 4.3 of the EIP).
That frame-transaction total has not been measured.

## 5. Blob gas per payment, three ways

| Way | Blob gas | Derivation | At the EIP-7918 reserve, in units of execution base fee (estimate) |
|---|---|---|---|
| one item (one cell) | 2,048 | `GAS_PER_BLOB / 64` | 2,048 × 8,192 / 131,072 = 128 |
| a range of 51 field elements | 1,632 | `51 × GAS_PER_BLOB / 4,096` | 1,632 × 8,192 / 131,072 = 102 |
| alone in a blob | 131,072 | `GAS_PER_BLOB` | 8,192 |

`GAS_PER_BLOB` = 131,072 and `FIELD_ELEMENTS_PER_BLOB` = 4,096 are EIP-4844's.
`BLOB_BASE_COST` = 8,192 is EIP-7918's, under which the blob base fee is kept at or above `BLOB_BASE_COST / GAS_PER_BLOB` = 1/16 of the execution base fee per unit of blob gas.
The last column is where that reserve sits, an estimate and not a price: the market sets the blob base fee, and the reserve bounds it from below.

The range of 51 field elements is for comparison only.
No protocol sells blob space by the field element, and an aggregator that packed ranges would have to be paid and trusted on top.
An item costs 2,048 / 1,632 ≈ 1.25 times the range, and 1/64 of a blob.

## 6. Eighty payments in one block

Eighty senders each send one such payment in one transaction with one item.
Item 0 is the ciphertext above; items 1 to 79 are stand-ins of the same length, `SHAKE256("blob-items test vectors: stand-in ciphertext" || u16be(i), 1568)`, since packing never reads them.

| | Items | Field elements per payment | Blobs | Blob gas paid |
|---|---|---|---|---|
| items | 80 | 64 | 2 item blobs, 64 items and 16 | 80 × 2,048 = 163,840 |
| packed by the field element | | 51 | 1, since 80 × 51 = 4,080 ≤ 4,096 | 80 × 1,632 = 130,560 |
| one blob each | | 4,096 | 80 | 80 × 131,072 = 10,485,760 |

- The second item blob has 48 zero padding cells, which no one pays for and `blob_gas_used` does not count.
- 80 blobs exceed the maximum of 21 per block, so one payment per blob would take four blocks.
- Packing by the field element needs an aggregator and gives no placement check in the protocol.

The block's 64 placement proofs and its degree proof pass the check of section 6.3 of the EIP: vector VI-08 in `../ref/vectors/`.

## 7. Reproducing

From `../ref/`:

```bash
pip install -r requirements.txt
```

```bash
python3 -m unittest discover -s tests
```

```bash
python3 gen_vectors.py --check
```

```bash
PATH=/path/to/foundry-1.5.1:$PATH python3 measure/announce_gas.py --check
```

The tests `EightyPayments` and `Gas` in `../ref/tests/test_blob_items.py` check the values of sections 2, 5 and 6, and vectors VI-08 and VI-10 record them.
