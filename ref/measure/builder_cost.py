"""Time the builder's new work per item blob with c-kzg-4844: the commitment and the 128 cell proofs.

Under EIP-7594 a blob's sender computes its cell proofs. An item blob has no single sender, so its
builder computes them. This script times `blob_to_kzg_commitment` and `compute_cells_and_kzg_proofs`
on a full item blob of 64 random items, with c-kzg's precompute setting 0 (the default) and 8.

    python3 measure/builder_cost.py            # print and write measure/builder_cost.json
"""

import json
import os
import platform
import random
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import ckzg  # noqa: E402

from blob_items import constants as K  # noqa: E402
from blob_items.kzg import TRUSTED_SETUP_PATH  # noqa: E402
from blob_items.packing import build_item_blobs  # noqa: E402

RUNS = 9


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def median_seconds(fn, runs: int) -> float:
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t)
    return statistics.median(times)


def main() -> int:
    rng = random.Random(1)
    items = [[rng.randrange(K.BLS_MODULUS) for _ in range(K.FIELD_ELEMENTS_PER_ITEM)] for _ in range(K.CELLS_PER_BLOB)]
    (blob,) = build_item_blobs(items)
    rows = {}
    for precompute in (0, 8):
        setup = ckzg.load_trusted_setup(str(TRUSTED_SETUP_PATH), precompute)
        rows[f"precompute_{precompute}"] = {
            "blob_to_kzg_commitment_s": round(median_seconds(lambda: ckzg.blob_to_kzg_commitment(blob, setup), RUNS), 4),
            "compute_cells_and_kzg_proofs_s": round(median_seconds(lambda: ckzg.compute_cells_and_kzg_proofs(blob, setup), RUNS), 4),
        }
    out = {
        "what": "median seconds per item blob, one thread, over " + str(RUNS) + " runs",
        "ckzg": "2.1.8",
        "cpu": cpu_model(),
        "logical_cpus": os.cpu_count(),
        "python": platform.python_version(),
        "rows": rows,
    }
    text = json.dumps(out, indent=1) + "\n"
    (HERE / "builder_cost.json").write_text(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
