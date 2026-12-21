"""Measure the gas of an ERC-5564 announcement in three forms of the same ERC-8441 payment.

The method is the pq-stealth-scheme5-public gas harness's: a fresh Anvil at the Prague hardfork, the
canonical ERC-5564 announcer runtime installed at its mainnet address, one standalone `announce()`
transaction per row, and the receipt's gasUsed. The payment is that repository's V5-14 opening
(fixtures/erc8441-opening.json).

Rows:
- calldata form: ephemeralPubKey = epk || ct, 1,601 bytes (ERC-8441)
- blob form: epk || versioned_hash || u16be(0), 67 bytes (ERC-BBBB), with the harness's placeholder hash
- item form: epk || item_versioned_hash, 65 bytes, with the real versioned hash of ct's item

The announcement's gas is all that is measured: no blob or item is sent, since Anvil runs neither.

    python3 measure/announce_gas.py --update   # rewrite measure/measured.json
    python3 measure/announce_gas.py --check    # rerun and compare

Needs anvil and cast on PATH; this file was run with Foundry 1.5.1 (commit b0a9dd9c).
"""

import argparse
import hashlib
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from blob_items.commitment import item_versioned_hash  # noqa: E402
from blob_items.stealth import ciphertext_to_item, item_form  # noqa: E402

ANNOUNCER = "0x55649E01B5Df198D18D95b5cc5051630cfD45564"
ANNOUNCER_CODE_SHA256 = "97b1a2b6e83d4d2d1184c28bfafe24df2463fcaec94e655b2b56ba5fc52a1b17"
ANNOUNCE_SIG = "announce(uint256,address,bytes,bytes)"
DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
HARDFORK = "prague"
PLACEHOLDER_VERSIONED_HASH = b"\x01" + hashlib.sha256(b"harness: a placeholder, not a KZG commitment").digest()[1:]


def run(cmd: list) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()


class Anvil:
    def __enter__(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        self.url = f"http://127.0.0.1:{port}"
        self.proc = subprocess.Popen(
            ["anvil", "--hardfork", HARDFORK, "--port", str(port), "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                run(["cast", "block-number", "--rpc-url", self.url])
                return self
            except subprocess.CalledProcessError:
                time.sleep(0.1)
        raise RuntimeError("anvil did not come up")

    def __exit__(self, *_):
        self.proc.terminate()
        self.proc.wait(timeout=5)


def install_announcer(url: str) -> None:
    code = (HERE / "erc5564_announcer_runtime.hex").read_text().strip()
    assert hashlib.sha256(bytes.fromhex(code[2:])).hexdigest() == ANNOUNCER_CODE_SHA256
    run(["cast", "rpc", "--rpc-url", url, "anvil_setCode", ANNOUNCER, code])
    assert run(["cast", "code", "--rpc-url", url, ANNOUNCER]).lower() == code.lower()


def announce(url: str, scheme_id: int, stealth: str, epk: bytes, metadata: bytes) -> dict:
    calldata = run(["cast", "calldata", ANNOUNCE_SIG, str(scheme_id), stealth, "0x" + epk.hex(), "0x" + metadata.hex()])
    receipt = json.loads(
        run(["cast", "send", "--rpc-url", url, "--private-key", DEV_KEY, "--json", ANNOUNCER, calldata])
    )
    assert int(receipt["status"], 16) == 1, "announce reverted"
    assert len(receipt["logs"]) == 1 and receipt["logs"][0]["address"].lower() == ANNOUNCER.lower()
    data = bytes.fromhex(calldata[2:])
    return {
        "ephemeral_pub_key_bytes": len(epk),
        "calldata_bytes": len(data),
        "zero_bytes": data.count(0),
        "gas_used": int(receipt["gasUsed"], 16),
    }


def measure() -> dict:
    fx = json.loads((HERE.parent / "fixtures" / "erc8441-opening.json").read_text())
    epk, ct = bytes.fromhex(fx["epk"]), bytes.fromhex(fx["ct"])
    metadata = bytes.fromhex(fx["metadata"])
    stealth = "0x" + fx["stealthAddress"]
    item_vh = item_versioned_hash(ciphertext_to_item(ct))
    forms = {
        "calldata_form": epk + ct,
        "blob_form": epk + PLACEHOLDER_VERSIONED_HASH + (0).to_bytes(2, "big"),
        "item_form": item_form(epk, item_vh),
    }
    rows = {}
    with Anvil() as node:
        install_announcer(node.url)
        for name, e in forms.items():
            rows[name] = announce(node.url, fx["schemeId"], stealth, e, metadata)
    return {
        "hardfork": HARDFORK,
        "tool": "anvil and cast, Foundry 1.5.1",
        "announcer": ANNOUNCER,
        "announcer_code_sha256": ANNOUNCER_CODE_SHA256,
        "fixture": "fixtures/erc8441-opening.json",
        "item_versioned_hash": item_vh.hex(),
        "blob_form_versioned_hash": PLACEHOLDER_VERSIONED_HASH.hex(),
        "rows": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    result = measure()
    path = HERE / "measured.json"
    if args.update:
        path.write_text(json.dumps(result, indent=1) + "\n")
    if args.check:
        if json.loads(path.read_text()) != result:
            print("measured.json differs from this run", file=sys.stderr)
            return 1
    print(json.dumps(result["rows"], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
