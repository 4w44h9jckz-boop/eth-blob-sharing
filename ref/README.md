# Blob items: reference model

A Python model of the EIP in `../spec/EIP-IIII-blob-items.md`: the item encoding, item commitments, the item frame, canonical placement, the builder's placement proofs and degree proof, the check every node runs without blob data, the checks a column custodian and a mempool node run with c-kzg, and blob gas.

The EIP links to this directory as `../assets/eip-IIII/`, where it would sit in the EIPs repository.

| Path | What it is |
|---|---|
| `blob_items/constants.py` | constants, each with its source |
| `blob_items/field.py` | the BLS12-381 scalar field, roots of unity, each cell's coset |
| `blob_items/encoding.py` | bytes to an item, an item to the cell it lands in and back, the item's replica blob |
| `blob_items/commitment.py` | the item commitment, with c-kzg on the replica blob and as a 64-term MSM; versioned hashes |
| `blob_items/kzg.py` | the trusted setup, G1 and G2 encodings with subgroup checks, linear combinations, pairings |
| `blob_items/frames.py` | the item frame: its encoding, its rules, the EIP's `item_hashes(tx)` (here `transaction_items`), its intrinsic gas, and the mempool's wrapper check |
| `blob_items/packing.py` | canonical placement, where each transaction's items land, and the item blobs a builder assembles |
| `blob_items/placement.py` | the aggregated proofs, the degree proof, the no-data check (four pairings), the custodian's check |
| `blob_items/gas.py` | blob gas per item, `blob_gas_used`, rows, EIP-8141's `required_max_fee` with items |
| `blob_items/stealth.py` | an ERC-8441 ciphertext as one item, the payment's item frame, and the 65-byte item form of its announcement |
| `blob_items/examples.py` | the 80-payment block used by the tests, the vectors and `../examples/stealth-payment.md` |
| `blob_items/trusted_setup.txt` | c-kzg-4844 v2.1.8 `src/trusted_setup.txt`, sha256 `d39b9f2d...26b7`, checked on load |
| `fixtures/erc8441-opening.json` | a real ERC-8441 payment and ERC-BBBB's measured gas, from [pq-stealth-scheme5-public](https://github.com/namnc/pq-stealth-scheme5-public) at `eae09a9` |
| `tests/test_blob_items.py` | 56 tests, including a colluding sender and builder with a commitment of degree 64, errors that cancel without the weights `r^b`, proofs chosen with `s` known in advance, and a sender alone in its block |
| `gen_vectors.py`, `vectors/` | VI-01 to VI-15 and their manifest |
| `measure/announce_gas.py`, `measure/measured.json` | announcement gas of the three forms on Anvil at Prague |
| `measure/builder_cost.py`, `measure/builder_cost.json` | the builder's c-kzg time per item blob, with precompute 0 and 8 |
| `measure/verifier_cost.py`, `measure/verifier_cost.json` | the largest block, 21 item blobs: the check every node runs, timed with arkworks; the rebuild of its item blobs on one and on all CPUs; a mempool wrapper check |

## Backends

Commitments and cell proofs use c-kzg-4844's Python bindings, `ckzg` 2.1.8. The pairing check uses `py_ecc` 8.0.0, which is pure Python, so it shows that the check is correct but says nothing about how fast it is. `measure/verifier_cost.py` times the same check with `py_arkworks_bls12381` 0.5.0, which runs on one thread, and checks that it agrees with the model.

## Running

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

```bash
python3 measure/builder_cost.py
```

```bash
pip install py-arkworks-bls12381==0.5.0
```

```bash
python3 measure/verifier_cost.py
```

The tests take about 2 minutes and the vector check about 100 seconds on one core, and `verifier_cost.py` about 2 minutes on 4. The tests also pass under `python3 -O`, since the model checks its inputs with exceptions, not `assert`. `announce_gas.py` needs Foundry 1.5.1 on the `PATH`.
