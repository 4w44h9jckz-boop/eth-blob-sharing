# Survey: sub-blob data in Ethereum

Retrieved 2026-12-21.
EIPs and ERCs were read as raw text from `ethereum/EIPs` and `ethereum/ERCs` master, ethresear.ch threads as raw text (`/raw/<id>`), and consensus-specs at the commits named below.
The GitHub REST API was blocked from this session, so the states of pull requests and commit histories are not confirmed.
Items marked "not confirmed" are reported as their source states them.

## 1. Findings

- No EIP, ERC or forum thread found here proposes what the EIP draft in `../spec/` does: sub-blob items in transactions, packed by the builder, with the packing checked by consensus.
  The search covered the title indexes of eips.ethereum.org/all and ercs.ethereum.org/all, and Discourse searches on ethresear.ch and ethereum-magicians.org for blob sharing, blob aggregation, shared blob, sub-blob, blob segment, partial blob, variable size blob, blob packing, cell level, blob tickets, small blobs, blob items and frame transaction blob.
- The nearest prior work is:
  - ERC-8179 and ERC-8180, application-level declarations;
  - dapplion's note "Blob sharing protocol", a per-chunk KZG commitment with a shift proof;
  - the future-work section of ethresear.ch topic 22659, the builder committing to segments;
  - the open question of ethresear.ch topic 21624, which names a new transaction type as one option.
- Every application-level design leaves placement unchecked by the protocol, and leaves the aggregator able to drop pieces.
- EIP-8288 adds an EIP-8141 frame mode, 5, whose frames declare dependencies that the block proves in aggregate and that no EVM code executes.
  The EIP draft's item frame follows that pattern with mode 7, which is provisional: at commit `9d3f9505` of `ethereum/EIPs` (2026-12-20), drafts claim modes 4 (EIP-7906), 5 (EIP-8288 and EIP-8209), 6 (EIP-8209) and 8 (EIP-8425), and none claims 7.
- EIP-8142 (Block-in-Blobs) and the unified data gas of ethresear.ch topic 24611 are the nearest designs that would change where items could go and what they save; EIP-8081 lists EIP-8142 as declined for Hegotá.
- EIP-7805 (FOCIL) skips every frame transaction and every blob-carrying transaction when it checks inclusion lists, and the Hegotá meta EIP lists it as declined for inclusion while EIP-8141 is scheduled.

## 2. Constants confirmed

| Constant | Value | Source |
|---|---|---|
| `BYTES_PER_FIELD_ELEMENT` | 32 | EIP-4844 (Final) |
| `FIELD_ELEMENTS_PER_BLOB` | 4,096 | EIP-4844 |
| `GAS_PER_BLOB` | `2**17` = 131,072 | EIP-4844 |
| `VERSIONED_HASH_VERSION_KZG` | `0x01` | EIP-4844 |
| `POINT_EVALUATION_PRECOMPILE_GAS` | 50,000 | EIP-4844 |
| `MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS` | 4,096, "around 18 days" | EIP-4844 |
| blobs per transaction | at most 6: "a limit of 6 blobs per transaction is introduced" | EIP-7594 (Final) |
| network wrapper | `rlp([tx_payload_body, wrapper_version, blobs, commitments, cell_proofs])`, `wrapper_version` 1, `CELLS_PER_EXT_BLOB` proofs per blob | EIP-7594 |
| `FIELD_ELEMENTS_PER_CELL` | 64 | consensus-specs Fulu `polynomial-commitments-sampling.md` at `9d377fd5`, the commit EIP-7594 pins; the file is not on master |
| `BYTES_PER_CELL` | 2,048 | same |
| `FIELD_ELEMENTS_PER_EXT_BLOB` | 8,192 | same |
| `CELLS_PER_EXT_BLOB` | 128 | same |
| `Cell` | "The unit of blob data that can come with its own KZG proof" | same |
| `KZG_SETUP_G2_LENGTH` | 65 | consensus-specs Deneb `polynomial-commitments.md` at `9d377fd5` |
| `NUMBER_OF_COLUMNS`, `SAMPLES_PER_SLOT`, `NUMBER_OF_CUSTODY_GROUPS`, `CUSTODY_REQUIREMENT` | 128, 8, 128, 4 | consensus-specs Fulu `das-core.md`, master |
| `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` | 4,096 | consensus-specs mainnet config |
| `BLOB_BASE_COST` | `2**13` = 8,192; reserve when `BLOB_BASE_COST * base_fee_per_gas > GAS_PER_BLOB * base_fee_per_blob_gas` | EIP-7918 (Final) |
| `FRAME_TX_TYPE` | `0x06` | EIP-8141 (Draft, created 2026-01-29) |
| frame payload | `[chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes]` | EIP-8141 |
| `FRAME_TX_INTRINSIC_COST`, `FRAME_TX_PER_FRAME_COST` | 9,000, 475 | EIP-8141 |
| `STANDARD_TOKEN_COST`, `FLOOR_GAS_PER_BYTE` | 4, 64 | EIP-8141's table, from EIP-7976 |
| blob fees in frame transactions | paid from `max_fee` at `blob_base_fee`, "there is no separate per-blob-gas fee cap"; the payer is the blob-fee payer | EIP-8141 |
| `BLOBHASH` | works in every frame but proof frames, where it halts | EIP-8141 |
| frame encoding | `[mode, flags, target, limits, value, data]`; `MAX_FRAMES` 64; `ATOMIC_BATCH_FLAG` `0x4`; `ELIDED_FLAG` `0x40`, valid with no mode | EIP-8141 |
| frame modes | `DEFAULT` 0, `VERIFY` 1, `SENDER` 2, `PROOF` 3: "These are the only valid `mode` values. An EIP that extends frame transactions with a new mode adds its value to this set" | EIP-8141 |
| proof elision | the signature hash replaces a proof frame's `data` with its claim and `uint32be(len(proof))`; "The EIP-2718 transaction trie stores the type byte followed by the full transaction payload, proofs included" | EIP-8141 |
| frame data gas | `tokens_in` is 1 per zero byte and 4 per non-zero byte, times `STANDARD_TOKEN_COST`; the floor charges `FLOOR_GAS_PER_BYTE` per byte of the encoded frame | EIP-8141 |
| frame receipt | `[status, gas_used, logs]`, with `gas_used` mirroring `limits` (execution, state) | EIP-8141 |
| introspection | `FRAMEDATALOAD` `0xb1`, `FRAMEDATACOPY` `0xb2`, `FRAMEPARAM` `0xb3`; `FRAMEPARAM_MODE` `0x02`, `FRAMEPARAM_DATA_LENGTH` `0x04` | EIP-8141 |
| value to another account | `TX_VALUE_COST` 6,000 when a frame sends value to a target other than the sender (EIP-2780) | EIP-8141 |
| frame modes claimed by drafts | `ASSERT` 4 (EIP-7906, created 2025-02-21); `COMMIT` 0x05 and `REVEAL` 0x06 (EIP-8209, created 2026-04-01); `RECOVER` 0x08 (EIP-8425, created 2026-09-27); none claims 7 | `ethereum/EIPs` at `9d3f9505`, 2026-12-20, all Draft |
| `DEP_VERIFY_FRAME_MODE` | 5; `data` is `96*k` bytes of `(scheme, data_hash, verification_key_hash)` triples, "not executed as EVM code"; `AGGREGATION_INTERVAL` 1,000 ms | EIP-8288 (Draft, created 2026-06-03) |
| instructions | `APPROVE` `0xaa`, `TXPARAM` `0xb0` to `HASCLAIM` `0xb4`; `TXPARAM` parameters `0x00` to `0x04`, `0x07` (`TXPARAM_BLOB_COUNT`), `0x09` to `0x0B` | EIP-8141 |
| pure context | "An instruction introduced by a later EIP results in an exceptional halt unless that EIP permits it in the pure context" | EIP-8141 |
| public mempool | "admits only frame transactions in which the sender approves both execution and payment in one frame" | EIP-8141 |
| FOCIL skip rule | "If `T` carries blobs (a type 3 transaction, or any transaction with non-empty `blob_versioned_hashes`), or `T` is an EIP-8141 frame transaction, continue to the next transaction." | EIP-7805 (Draft), inclusion list validation step 2 |
| `MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST` | 8 KiB | EIP-7805 |
| ePBS bid | `ExecutionPayloadBid` carries `blob_kzg_commitments` and `execution_requests_root` | consensus-specs Gloas `beacon-chain.md` at `518f3954` |
| ePBS envelope | `ExecutionPayloadEnvelope(payload, execution_requests, builder_index, beacon_block_root, parent_beacon_block_root)` | same |
| new-payload request | `NewPayloadRequest(execution_payload, versioned_hashes, parent_beacon_block_root, execution_requests)`, built in `verify_execution_payload_envelope` from the bid's commitments | consensus-specs Gloas `beacon-chain.md` and `fork-choice.md` at `518f3954` |
| `PTC_SIZE` | 512; `PayloadAttestationData` has `payload_present` and `blob_data_available` | EIP-7732 (Last Call) |
| `GLOAS_FORK_EPOCH` | 505,600, "January 26, 2027, 02:40:23pm UTC" | consensus-specs mainnet config, master |
| `EIP7805_FORK_EPOCH` | unscheduled (`2**64 - 1`) | same |
| mainnet blob schedule | Prague 6 / 9 (EIP-7691); BPO1 10 / 15 (EIP-8134); BPO2 14 / 21 from 2026-01-07 (EIP-8135); BPO3 values are TODO in EIP-8138 | EIP-7607, EIP-8134, EIP-8135, geth mainnet chainspec |
| Hegotá | EIP-8141 "Scheduled for Inclusion", EIP-7805 and EIP-8142 "Declined for Inclusion" | EIP-8081 (Draft) |
| Glamsterdam | EIP-7732 and EIP-7928 among "EIPs Scheduled for Inclusion" | EIP-7773 |
| payload blobs | the first `payload_blob_count` blob commitments; an 8-byte header `[4 bytes BAL length][4 bytes tx length]`, then the BAL and the transactions; "no trailing data allowed" after them | EIP-8142 (Draft, created 2026-01-29) |
| payload blob limits and fees | `MAX_BLOBS_PER_BLOCK` counts "both payload-blobs and type-3 transaction blobs"; "This EIP does not mandate that payload-blobs pay a per-blob fee"; "payload blobs consume blob gas" | EIP-8142 |
| `engine_getBlobsV2` | consensus layer clients MAY use it "to fetch blobs from the execution layer blob pool"; returns each blob with `CELLS_PER_EXT_BLOB` cell proofs, or `null` "in case of any missing" blob; `engine_getBlobsV3` returns partial results | execution-apis `src/engine/osaka.md` at `074c220c` |
| distributed blob publishing | "Honest nodes SHOULD query `engine_getBlobsV2` as soon as they receive a valid `beacon_block` or `data_column_sidecar`"; "If ALL blobs matching `kzg_commitments` are retrieved, they should convert the response to data columns" and publish them | consensus-specs Fulu `p2p-interface.md` at `518f3954` |
| sparse blobpool | full fetch with probability 0.15, otherwise sampling; builders "SHOULD permanently act in eager mode" | EIP-8070 (Last Call) |
| trusted setup | 4,096 G1 Lagrange, 65 G2 and 4,096 G1 monomial points; c-kzg-4844 v2.1.8 `src/trusted_setup.txt`, sha256 `d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7` | c-kzg-4844, checked on load in `../ref/blob_items/kzg.py` |

Derived here and checked with c-kzg-4844 2.1.8 in `../ref/tests/`:

- For `j` below 64, cell `j` of a blob's extension is the blob's bytes `2048j` to `2048j + 2047`, so an unextended blob is 64 cells.
- Cell `j`'s coset is `h_j` times the 64th roots of unity in bit-reversed order, with `h_0 = 1`, so `x^64` is the constant `h_j^64` on it.
- A polynomial of degree below 64 has every cell proof equal to the point at infinity, and its commitment is `blob_to_kzg_commitment` of the blob whose cell `j` holds its values on coset `j`.
- `GAS_PER_BLOB / 64` = 2,048 blob gas per cell, and 64 cells of 31 usable bytes per field element hold 1,984 bytes.

## 3. Prior work

### ERC-8179, Blob Space Segments

https://ercs.ethereum.org/ERCS/erc-8179 (Draft, created 2026-02-08, requires 4844); thread https://ethereum-magicians.org/t/erc-8179-blob-space-segments-bss/27867.

- A contract emits `BlobSegmentDeclared(versionedHash, declarer, startFE, endFE, contentTag)` for a range of field elements of a blob attached to the executing transaction.
- "Declarations should be treated as claims, not guarantees", and "The ERC does not define verification. It provides the anchor."
- Gas estimates in the ERC: "~3,500 gas" per declaration; verification with the point evaluation precompile at "~50,000 gas per field element".
- Only the sender of the blob transaction can declare, so the data owner does not know the blob in advance; negotiation and fee splitting are out of scope.
- The ERC's "80-99%" savings figure paraphrases arXiv:2410.04111, whose abstract says "cost reductions in USD exceeding 85% for most of the rollups".
- The state of its pull request, ERCs #1577, is not confirmed.

### ERC-8180, Blob Authenticated Messaging

https://ercs.ethereum.org/ERCS/erc-8180 (Draft, created 2026-02-21, requires 4844 and 8179).

- Registers batches of signed messages in a blob segment, with a decoder and a signature registry.
- "Registration is a claim that a batch exists, not a guarantee of its validity."
- `registerBlobBatch` "costs approximately 5,900 gas".
- The aggregator's power to censor is not addressed.
- Open pull request ERCs #1799, which would bind `contentTag` into the signed hash, is reported in the thread; whether it merged is not confirmed.

### Blob Aggregation (ethresear.ch topic 21624)

https://ethresear.ch/t/blob-aggregation-step-towards-more-efficient-blobs/21624, kustrun and others, 2025-01-29.

- An aggregator collects signed "blob shards" and posts a blob transaction to a `SharedBlobRegistry`.
- "Currently, there is no guarantee that the Blob Aggregator actually includes the blob shard in the blob, as the execution client cannot read detailed data about blob contents."
- Options listed: reputation, restaking, and support in the protocol, "potentially as a new transaction type".
- Prototype: https://github.com/Blobsy-xyz/blobsy-aggregator.
- The post dates Pectra to March 2025; it activated on 2025-05-07.

### Blob Sharing for Based Rollups (ethresear.ch topic 22659)

https://ethresear.ch/t/blob-sharing-for-based-rollups/22659, Anshu Jalan and Lin Oshitani (Nethermind), 2025-06-23.

- The shared proposer aggregates rollup batches and submits them through an EIP-7702 batcher.
- Reports Taiko fill rates of "approximately 7%, 33%, and 55%".
- Future work: a builder that commits to include segments and is slashed otherwise; packing is "essentially the Knapsack problem, which is NP-complete".

### Dynamic Blob Sizing (ethresear.ch topic 21846)

https://ethresear.ch/t/dynamic-blob-sizing-reducing-zero-padding-overhead-in-small-rollups/21846, 2025-02-27.

- Variable-length blobs, each priced by the fraction used; changes the sampling layout.
- No sharing, so no aggregator; no security or bandwidth analysis.

### Potential impact of blob sharing (ethresear.ch topic 20619)

https://ethresear.ch/t/potential-impact-of-blob-sharing-for-rollups/20619, Suhyeon Lee, 2024-10-12; paper arXiv:2410.04111.

- Simulation: "all rollups (not only small ones) get at least 85% cost savings in DA".
- The simulation's end block, 24,848,485, is inconsistent with the paper's date and is probably a typo; not resolved.

### dapplion, "Blob sharing protocol"

https://hackmd.io/@dapplion/blob_sharing, undated (it cites ETHGlobal Istanbul 2023, so late 2023 or later; not confirmed).

- The publisher signs a KZG commitment to its chunk; the aggregator proves the chunk's polynomial, shifted to its offset, is part of the blob.
- The closest prior art to an item commitment with a placement proof.
- Its trustless section is marked work in progress.

## 4. Newer and related work

| Item | Source | Relevance |
|---|---|---|
| EIP-8479, Post-Quantum PeerDAS | https://ethereum-magicians.org/t/eip-8479-post-quantum-peerdas-and-variable-size-blobs/30167; text on the author's branch, not in `ethereum/EIPs` | Replaces KZG with Merkle roots over 128 cells and a STARK. The thread describes blobs from 2 KiB to 512 KiB; the draft text fixes `BYTES_PER_BLOB` at 131,072 and rejects other sizes. Its frame transaction layout differs from the live EIP-8141. |
| EIP-8142, Block-in-Blobs | EIP-8142 (Draft) | The builder packs payload transactions into blobs bound by a zkEVM proof. Uses 31 usable bytes per field element. Declined for Hegotá. Items could share its payload blobs after the transactions; see the EIP draft's Rationale. |
| EIP-8288, In-mempool signature and proof aggregation | EIP-8288 (Draft) | A frame mode declares a transaction's dependencies, a mempool wrapper carries the proofs, and the block carries one recursive STARK. The pattern the item frame follows. |
| Blocks Are Dead. Long Live Blobs. | https://ethresear.ch/t/blocks-are-dead-long-live-blobs/24611, Nero_eth (Toni Wahrstätter), 2026-04-07 | Explains EIP-8142 and, in an appendix, a unified data gas: "one dimension for all DA", with its own EIP-1559-style market. Reply 5 asks whether type-3 transactions keep any economic interest under it; unanswered. Reply 6 reports a prototype of EIP-8142 on ethrex and Lighthouse: KZG work in the engine API "adds latency", the BAL "cannot be serialized incrementally", and payload blobs and the blob fee market are "an open research question". |
| EIP-8256, Blob Streaming | EIP-8256 (Draft) | Ahead-of-time and just-in-time blobs; whole blobs only. |
| EIP-8070, Sparse Blobpool | EIP-8070 (Last Call) | Cell-level sampling in the blobpool. |
| EIP-8136, EIP-8371, EIP-8408 | https://eips.ethereum.org/EIPS/eip-8136 and the others | Cell-level networking; none prices or assigns sub-blob data. |
| On the future of the blob mempool | https://ethresear.ch/t/on-the-future-of-the-blob-mempool/22613 | Blobpool tickets; "80% of blob transactions go through the public blobpool". |
| Blob analysis after Fusaka and BPO updates | https://ethresear.ch/t/blob-analysis-after-fusaka-and-bpo-updates/23853 | "The network is not reaching the target blob count (14)." |
| Unstoppable Sequencing | https://ethresear.ch/t/unstoppable-sequencing-permissionless-batching-for-rollup-resilience/23194 | Readers scan all blobs for tagged batches; "blobs are all-or-nothing purchases". |
| Spire, shared blob compression and Shapley fees | https://paragraph.com/@spire/shared-blob-compression | Aggregator designs; read only through a summariser, not confirmed verbatim. |
| Ephema BlobFusion | https://github.com/ephema/blobfusion | A trusted server builds shared blobs from bids. |
| arXiv:2411.03892 | https://arxiv.org/abs/2411.03892 | "29.48% of blob-containing blocks are built sub-optimally". |

## 5. Discrepancies and gaps

1. EIP-7732's note under `BeaconBlockBody` says the removed `blob_kzg_commitments` live in `ExecutionPayloadEnvelope`, but the containers put them in `ExecutionPayloadBid`. The EIP draft follows the containers and the consensus-specs.
2. EIP-8479's thread and draft text disagree on blob sizes, and the draft is not in `ethereum/EIPs`.
3. EIP-7805 gives no rationale for skipping blob and frame transactions; only the rule is reported.
4. Not confirmed: the states of ERCs pull requests #1577, #1578 and #1799; the date of dapplion's note; the Spire posts verbatim.
5. EIP-8141 gives a leanSPHINCS public key as 40 bytes, a 20-byte `PK.seed` and a 20-byte `PK.root`; EIP-8288 lays the key out as `PK.seed (16 bytes) || PK.root (16 bytes)`, 32 bytes. Not resolved here; items do not depend on it.
6. Two drafts claim EIP-8141 frame mode 5: EIP-8288 (`DEP_VERIFY_FRAME_MODE`) and EIP-8209 (`COMMIT`). Not resolved here; items use 7.
7. The ERC-8441 calldata form measured here costs 88,470 gas, where ERC-BBBB reports 88,170. The payment measured here, V5-14 of pq-stealth-scheme5-public (https://github.com/namnc/pq-stealth-scheme5-public, commit `eae09a9`), has 10 fewer zero bytes than ERC-BBBB's harness fixture, and 10 bytes × 30 gas at the EIP-7623 floor account for the 300 gas. The blob form reproduces ERC-BBBB's 29,169 exactly. See `../ref/measure/`.
