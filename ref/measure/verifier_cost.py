"""Time the checks of the largest block of items, and the rebuilding of its item blobs.

The block has 21 item blobs, mainnet's maximum (EIP-8135), filled with 1,344 random items, and no whole
blobs. The builder's side is the reference model's: item blobs, their commitments and cell proofs
(c-kzg-4844), the 64 placement proofs and the degree proof.

The verifier is the placement check of the EIP's section 6.3, written with py_arkworks_bls12381 in
place of py_ecc, whose pure-Python arithmetic is not indicative of a client. The arkworks bindings
run on one thread. The check's steps, timed one by one:

- decode every item blob commitment, item commitment and placement proof, and the degree proof,
  with the curve and subgroup checks;
- recompute each item commitment's versioned hash, which the execution layer compares with the
  transactions' item frames;
- compute the challenges r and s;
- compute the three G1 multi-scalar multiplications, of B + N + 64, 64 and N points;
- run the two pairing checks, of two pairings each.

It must agree with the model's `verify_item_placement` on the block and reject the block with one
placement proof changed.

The rebuild is what a node does to publish the block's columns from items it holds: compute every item
blob's cells and cell proofs, once in one process and once across all logical CPUs.

The wrapper check is a mempool node's check of one transaction with 64 items (the EIP's section 5), one
`verify_cell_kzg_proof_batch` call over 64 cells, beside EIP-7594's check of one blob's 128 cell proofs.

    pip install py-arkworks-bls12381==0.5.0
    python3 measure/verifier_cost.py        # print and write measure/verifier_cost.json
"""

import hashlib
import json
import os
import platform
import random
import statistics
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from importlib.metadata import version
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import ckzg  # noqa: E402
from py_arkworks_bls12381 import G1Point, G2Point, GT, Scalar  # noqa: E402

from blob_items import constants as K  # noqa: E402
from blob_items import placement as PL  # noqa: E402
from blob_items.commitment import compute_item_commitment  # noqa: E402
from blob_items.encoding import field_elements_to_bytes, item_to_cell  # noqa: E402
from blob_items.field import vanishing_constant  # noqa: E402
from blob_items.kzg import TRUSTED_SETUP_PATH, g2_power, g2_to_bytes  # noqa: E402
from blob_items.packing import build_item_blobs, item_blob_count  # noqa: E402

ITEM_BLOBS = 21
RUNS = 9
REBUILD_RUNS = 3

G2_ONE = G2Point.from_compressed_bytes(g2_to_bytes(g2_power(0)))
G2_TAU = G2Point.from_compressed_bytes(g2_to_bytes(g2_power(1)))
G2_TAU_64 = G2Point.from_compressed_bytes(g2_to_bytes(g2_power(64)))
G1_ONE = G1Point()
VANISHING = [vanishing_constant(j) for j in range(K.CELLS_PER_BLOB)]


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def powers(x: int, n: int) -> list:
    out, acc = [], 1
    for _ in range(n):
        out.append(acc)
        acc = acc * x % K.BLS_MODULUS
    return out


def fast_verify(item_blob_commitments: list, item_commitments: list, proofs: list, degree_proof: bytes, timer=None) -> bool:
    """The model's `verify_item_placement` with arkworks arithmetic; `timer` collects stage times."""
    stage = timer if timer is not None else {}
    t = time.perf_counter()

    def mark(name):
        nonlocal t
        now = time.perf_counter()
        stage[name] = stage.get(name, 0.0) + now - t
        t = now

    n, b_count = len(item_commitments), len(item_blob_commitments)
    if n == 0 or b_count != item_blob_count(n) or len(proofs) != K.CELLS_PER_BLOB:
        return False
    try:
        blob_points = [G1Point.from_compressed_bytes(c) for c in item_blob_commitments]
        item_points = [G1Point.from_compressed_bytes(c) for c in item_commitments]
        proof_points = [G1Point.from_compressed_bytes(p) for p in proofs]
        d = G2Point.from_compressed_bytes(degree_proof)
    except Exception:
        return False
    mark("decode_s")

    for c in item_commitments:
        K.VERSIONED_HASH_VERSION_KZG + hashlib.sha256(c).digest()[1:]
    mark("versioned_hashes_s")

    r = PL.compute_placement_challenge(item_blob_commitments, item_commitments)
    s = PL.compute_placement_batch_challenge(r, proofs)
    r_pows = powers(r, max(b_count, n))
    s_pows = powers(s, K.CELLS_PER_BLOB)
    s_sum = sum(s_pows) % K.BLS_MODULUS
    lhs_scalars = [r_pows[b] * s_sum % K.BLS_MODULUS for b in range(b_count)]
    lhs_scalars += [-r_pows[k // K.CELLS_PER_BLOB] * s_pows[k % K.CELLS_PER_BLOB] % K.BLS_MODULUS for k in range(n)]
    lhs_scalars += [s_pows[j] * VANISHING[j] % K.BLS_MODULUS for j in range(K.CELLS_PER_BLOB)]
    lhs_scalars = [Scalar(x) for x in lhs_scalars]
    rhs_scalars = [Scalar(x) for x in s_pows]
    degree_scalars = [Scalar(x) for x in r_pows[:n]]
    mark("challenges_s")

    lhs = G1Point.multiexp_unchecked(blob_points + item_points + proof_points, lhs_scalars)
    rhs = G1Point.multiexp_unchecked(proof_points, rhs_scalars)
    a = G1Point.multiexp_unchecked(item_points, degree_scalars)
    mark("msm_s")

    ok = GT.pairing_check([lhs, -rhs], [G2_ONE, G2_TAU_64]) and GT.pairing_check([a, -G1_ONE], [G2_TAU, d])
    mark("pairings_s")
    return ok


_SETUP = None


def _init_worker(precompute: int) -> None:
    global _SETUP
    _SETUP = ckzg.load_trusted_setup(str(TRUSTED_SETUP_PATH), precompute)


def _cells_and_proofs(blob: bytes):
    return ckzg.compute_cells_and_kzg_proofs(blob, _SETUP)


def _commitment(item: list) -> bytes:
    return compute_item_commitment(item)


def build_block(rng: random.Random, pool: ProcessPoolExecutor) -> dict:
    items = [[rng.randrange(K.BLS_MODULUS) for _ in range(K.FIELD_ELEMENTS_PER_ITEM)] for _ in range(ITEM_BLOBS * K.CELLS_PER_BLOB)]
    blobs = build_item_blobs(items)
    setup = ckzg.load_trusted_setup(str(TRUSTED_SETUP_PATH), 0)
    blob_commitments = [ckzg.blob_to_kzg_commitment(b, setup) for b in blobs]
    cell_proofs = [list(proofs) for _, proofs in pool.map(_cells_and_proofs, blobs)]
    item_commitments = list(pool.map(_commitment, items, chunksize=32))
    proofs = PL.aggregate_placement_proofs(blob_commitments, item_commitments, cell_proofs)
    degree_proof = PL.compute_item_degree_proof(blob_commitments, item_commitments, items)
    return {"items": items, "blobs": blobs, "blob_commitments": blob_commitments, "item_commitments": item_commitments, "proofs": proofs, "degree_proof": degree_proof}


def median_seconds(fn, runs: int) -> float:
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t)
    return statistics.median(times)


def main() -> int:
    cpus = os.cpu_count() or 1
    with ProcessPoolExecutor(cpus, initializer=_init_worker, initargs=(0,)) as pool:
        block = build_block(random.Random(3), pool)
    args = (block["blob_commitments"], block["item_commitments"], block["proofs"], block["degree_proof"])
    n = len(block["item_commitments"])

    model_ok = PL.verify_item_placement(*args)
    fast_ok = fast_verify(*args)
    changed = list(block["proofs"])
    changed[5] = block["proofs"][6]
    rejects = not fast_verify(args[0], args[1], changed, args[3]) and not PL.verify_placement_equation(args[0], args[1], changed)
    if not (model_ok and fast_ok and rejects):
        print("verifier disagreement", model_ok, fast_ok, rejects)
        return 1

    stages = [dict() for _ in range(RUNS)]
    totals = []
    for i in range(RUNS):
        t = time.perf_counter()
        fast_verify(*args, timer=stages[i])
        totals.append(time.perf_counter() - t)
    verifier = {name: round(statistics.median(st[name] for st in stages), 4) for name in stages[0]}
    verifier["total_s"] = round(statistics.median(totals), 4)

    setup = ckzg.load_trusted_setup(str(TRUSTED_SETUP_PATH), 0)
    k = K.CELLS_PER_BLOB
    item_cells = [field_elements_to_bytes(item_to_cell(item, 0)) for item in block["items"][:k]]
    item_args = (block["item_commitments"][:k], [0] * k, item_cells, [K.G1_POINT_AT_INFINITY] * k, setup)
    blob_cells, blob_proofs = ckzg.compute_cells_and_kzg_proofs(block["blobs"][0], setup)
    blob_args = ([block["blob_commitments"][0]] * K.CELLS_PER_EXT_BLOB, list(range(K.CELLS_PER_EXT_BLOB)), list(blob_cells), list(blob_proofs), setup)
    if not (ckzg.verify_cell_kzg_proof_batch(*item_args) and ckzg.verify_cell_kzg_proof_batch(*blob_args)):
        print("wrapper check failed")
        return 1
    wrapper = {
        "items_64_s": round(median_seconds(lambda: ckzg.verify_cell_kzg_proof_batch(*item_args), RUNS), 4),
        "blob_128_cells_s": round(median_seconds(lambda: ckzg.verify_cell_kzg_proof_batch(*blob_args), RUNS), 4),
    }

    rebuild = {}
    for precompute in (0, 8):
        _init_worker(precompute)
        one = median_seconds(lambda: [_cells_and_proofs(b) for b in block["blobs"]], REBUILD_RUNS)
        with ProcessPoolExecutor(cpus, initializer=_init_worker, initargs=(precompute,)) as pool:
            list(pool.map(_cells_and_proofs, block["blobs"][:cpus]))  # load the setup in every worker
            many = median_seconds(lambda: list(pool.map(_cells_and_proofs, block["blobs"])), REBUILD_RUNS)
        rebuild[f"precompute_{precompute}"] = {"one_process_s": round(one, 3), "all_cpus_s": round(many, 3)}

    out = {
        "what": "the largest block of items: its placement check and a mempool wrapper check (median of " + str(RUNS) + " runs), and the rebuild of its item blobs' cells and cell proofs (median of " + str(REBUILD_RUNS) + " runs)",
        "item_blobs": ITEM_BLOBS,
        "items": n,
        "msm_points": [ITEM_BLOBS + n + K.CELLS_PER_BLOB, K.CELLS_PER_BLOB, n],
        "pairings": 4,
        "model_agrees": model_ok and fast_ok,
        "rejects_changed_proof": rejects,
        "py_arkworks_bls12381": version("py-arkworks-bls12381"),
        "ckzg": version("ckzg"),
        "cpu": cpu_model(),
        "logical_cpus": cpus,
        "python": platform.python_version(),
        "verifier_one_thread": verifier,
        "rebuild_item_blobs": rebuild,
        "wrapper_check_one_thread": wrapper,
    }
    text = json.dumps(out, indent=1) + "\n"
    (HERE / "verifier_cost.json").write_text(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
