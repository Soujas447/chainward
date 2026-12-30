"""Check an exported CHAINWARD report without the application or its database.

    python verify_report.py report.json --key <control plane public key, hex>

Get the key from Settings through a channel you trust; the copy inside the report proves nothing.
"""
import argparse
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--key", required=True)
    args = ap.parse_args()
    with open(args.report, encoding="utf-8") as fh:
        doc = json.load(fh)
    content, integrity = doc["content"], doc["integrity"]
    results = {"content hash": hashlib.sha256(canonical(content)).hexdigest() == integrity["content_sha256"]}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.key)).verify(bytes.fromhex(integrity["signature"]), canonical(content))
        results["signature"] = True
    except (InvalidSignature, ValueError):
        results["signature"] = False
    prev, linked = content["event_chain"][0]["prev_hash"], True
    for r in content["event_chain"]:
        linked &= r["prev_hash"] == prev and hashlib.sha256(prev.encode() + canonical(r["body"])).hexdigest() == r["hash"]
        prev = r["hash"]
    results["event chain"] = linked
    for name, ok in results.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    print("Final status in report:", content["final_status"])
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
