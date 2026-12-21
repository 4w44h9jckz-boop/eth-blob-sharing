# Blob items: reference model

A Python model of the EIP in `../spec/EIP-IIII-blob-items.md`: the item encoding, item commitments, canonical placement, the builder's placement proofs, the check every node runs without blob data, the check a column custodian runs with c-kzg, and blob gas.

| Path | What it is |
|---|---|
| `blob_items/constants.py` | constants, each with its source |
| `blob_items/field.py` | the BLS12-381 scalar field, roots of unity, each cell's coset |
| `blob_items/encoding.py` | bytes to an item, an item to the cell it lands in and back, the item's replica blob |
| `blob_items/commitment.py` | the item commitment, with c-kzg on the replica blob and as a 64-term MSM; versioned hashes |
| `blob_items/packing.py` | canonical placement and the item blobs a builder assembles |
| `blob_items/placement.py` | the aggregated proofs, the no-data check (two pairings), the custodian's check |
| `blob_items/gas.py` | blob gas per item, `blob_gas_used`, rows, EIP-8141's `required_max_fee` with items |
| `blob_items/stealth.py` | an ERC-8441 ciphertext as one item, and the 65-byte item form of its announcement |
| `blob_items/examples.py` | the 80-payment block used by the tests, the vectors and `../examples/stealth-payment.md` |
| `blob_items/trusted_setup.txt` | c-kzg-4844 v2.1.8 `src/trusted_setup.txt`, sha256 `d39b9f2d...26b7`, checked on load |
| `fixtures/erc8441-opening.json` | a real ERC-8441 payment and ERC-BBBB's measured gas, from pq-stealth-scheme5-public at `eae09a9` |
| `tests/test_blob_items.py` | 36 tests |
| `gen_vectors.py`, `vectors/` | VI-01 to VI-10 and their manifest |
| `measure/announce_gas.py`, `measure/measured.json` | announcement gas of the three forms on Anvil at Prague |

## Backends

Commitments and cell proofs use c-kzg-4844's Python bindings, `ckzg` 2.1.8, which consensus-specs also uses. The pairing check uses `py_ecc` 8.0.0, which is pure Python: it shows the check is correct, not how fast it is. Both installed with pip without trouble.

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

The tests take about 30 seconds and the vectors about 30 seconds on one core.
