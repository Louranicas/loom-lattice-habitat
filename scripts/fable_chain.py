#!/usr/bin/env python3
"""fable_chain.py — the ONE fable.receipt.v1 mint+verify helper for the P8 seal.

The LoomLattice gate lineage (P0-P7) is a hand-minted `fable.receipt.v1` hash
chain, NOT the `lattice.receipt.v1` runtime system (crates/ll-core, verified by
`lattice receipt verify --chain`). Its documented, mechanically-reproducible
method (recorded in every gate receipt's own `hash_method` field) is:

    hash_self = sha256_hex( json.dumps(receipt_without_hash_self,
                                       indent=2, ensure_ascii=False) )   # no trailing newline
    hash_prev = the predecessor's hash_self, or the literal "genesis" for a root.

The lineage is a FOREST, not one linear chain: GATE-LL-0 carries its own
genesis-rooted sub-chain, the main spine runs GATE-LL-2..7, and GATE-LL-RECEPTION
branches off GATE-LL-3. The integrity invariant is therefore per-receipt +
linkage-closure, NOT single-chain-from-genesis: every receipt must recompute its
own hash_self, and every hash_prev must be "genesis" or some receipt's hash_self.

Validated in-session against all 40 on-disk gate receipts (40/40 recompute,
0 dangling). This helper keeps the method in exactly one place (mirrors the
corpus ONE-writer discipline, in the fable schema Luke ratified for the
canonical P8 seal — S1009370 Path C). `just seal` (scripts/seal.sh) calls
`verify` for step (d) and `mint` for the GATE-LL-SEAL step; a hand mint of
GATE-LL-9 / GATE-LL-8 calls `mint` the same way.
"""
import argparse
import glob
import hashlib
import json
import os
import sys

GENESIS = "genesis"
# Field order is hash-significant: json.dumps serializes in insertion order, so a
# minted receipt MUST carry these keys in this exact order (matches GATE-LL-7).
FIELD_ORDER = [
    "schema", "id", "ts", "actor", "action", "permission_class",
    "verdict", "gate", "phase", "hash_method", "evidence", "links", "hash_prev",
]


def canonical_bytes(receipt):
    """The exact bytes the fable hash is taken over: the receipt minus hash_self,
    json.dumps(indent=2, ensure_ascii=False), no trailing newline."""
    obj = {k: v for k, v in receipt.items() if k != "hash_self"}
    return json.dumps(obj, indent=2, ensure_ascii=False).encode("utf-8")


def compute_hash_self(receipt):
    return hashlib.sha256(canonical_bytes(receipt)).hexdigest()


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def gate_receipt_files(root):
    return sorted(glob.glob(os.path.join(root, "gate-ll-*", "[A-Z]*.json")))


def cmd_verify(args):
    files = gate_receipt_files(args.root)
    if not files:
        print(f"fable-verify: FAIL — no gate receipts under {args.root}", file=sys.stderr)
        return 2
    receipts = [(f, load(f)) for f in files]
    selfs = {r.get("hash_self") for _, r in receipts}
    defects = 0
    for f, r in receipts:
        stored = r.get("hash_self")
        recomputed = compute_hash_self(r)
        if stored != recomputed:
            print(f"fable-verify: TAMPER — {f}: stored {str(stored)[:16]} != recomputed {recomputed[:16]}",
                  file=sys.stderr)
            defects += 1
        prev = r.get("hash_prev")
        if prev != GENESIS and prev not in selfs:
            print(f"fable-verify: DANGLING — {f}: hash_prev {str(prev)[:16]} resolves to no receipt",
                  file=sys.stderr)
            defects += 1
    if defects:
        print(f"fable-verify: FAIL — {defects} defect(s) across {len(receipts)} receipts", file=sys.stderr)
        return 2
    print(f"fable-verify: PASS — {len(receipts)} fable receipts; every hash_self recomputes and every "
          f"hash_prev is genesis or a real receipt (linkage closed)")
    return 0


def kv_pairs(items):
    """Turn ['kind=value', ...] into [{'kind':..,'value':..}, ...] (value may contain '=')."""
    out = []
    for item in items or []:
        kind, sep, value = item.partition("=")
        if not sep:
            raise SystemExit(f"fable-mint: bad --evidence/--link '{item}' (expected KIND=VALUE)")
        out.append({"kind": kind, "value": value})
    return out


def cmd_mint(args):
    if args.hash_prev is not None and args.hash_prev_from is not None:
        print("fable-mint: REFUSED — pass exactly one of --hash-prev / --hash-prev-from", file=sys.stderr)
        return 2
    if args.hash_prev_from is not None:
        pred = load(args.hash_prev_from)
        hash_prev = pred.get("hash_self")
        # the predecessor we chain onto must itself be intact
        if hash_prev != compute_hash_self(pred):
            print(f"fable-mint: REFUSED — predecessor {args.hash_prev_from} fails its own recompute",
                  file=sys.stderr)
            return 2
    else:
        hash_prev = args.hash_prev
    if not hash_prev:
        print("fable-mint: REFUSED — no hash_prev (use --hash-prev <hex|genesis> or --hash-prev-from <file>)",
              file=sys.stderr)
        return 2

    receipt = {
        "schema": "fable.receipt.v1",
        "id": args.id,
        "ts": args.ts,
        "actor": args.actor,
        "action": args.action,
        "permission_class": args.permission_class,
        "verdict": args.verdict,
        "gate": args.gate,
        "phase": args.phase,
        "hash_method": args.hash_method,
        "evidence": kv_pairs(args.evidence),
        "links": kv_pairs(args.link),
        "hash_prev": hash_prev,
    }
    if list(receipt.keys()) != FIELD_ORDER:  # guard against future field drift
        print("fable-mint: REFUSED — field order drift", file=sys.stderr)
        return 2
    receipt["hash_self"] = compute_hash_self(receipt)
    rendered = json.dumps(receipt, indent=2, ensure_ascii=False)

    if args.out:
        if os.path.exists(args.out):
            print(f"fable-mint: REFUSED — {args.out} already exists (never overwrite a receipt)", file=sys.stderr)
            return 2
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
        roundtrip = load(args.out)
        if compute_hash_self(roundtrip) != roundtrip.get("hash_self"):
            os.remove(args.out)
            print("fable-mint: REFUSED — freshly-minted receipt failed its own recompute (removed)", file=sys.stderr)
            return 2
        print(receipt["hash_self"])
    else:
        print(rendered)
    return 0


def build_parser():
    p = argparse.ArgumentParser(description="fable.receipt.v1 mint+verify (the ONE P8-seal fable writer)")
    sub = p.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="verify every fable gate receipt under a receipts root")
    v.add_argument("root", help="receipts root (e.g. gates/receipts)")
    v.set_defaults(func=cmd_verify)

    m = sub.add_parser("mint", help="mint one fable.receipt.v1 receipt")
    m.add_argument("--id", required=True)
    m.add_argument("--ts", required=True, help="RFC3339, e.g. 2026-07-09T12:00:00Z (caller supplies)")
    m.add_argument("--actor", required=True)
    m.add_argument("--action", required=True)
    m.add_argument("--permission-class", default="read", dest="permission_class")
    m.add_argument("--verdict", required=True)
    m.add_argument("--gate", required=True)
    m.add_argument("--phase", required=True)
    m.add_argument("--hash-method", required=True, dest="hash_method")
    m.add_argument("--hash-prev", default=None, dest="hash_prev")
    m.add_argument("--hash-prev-from", default=None, dest="hash_prev_from",
                   help="read hash_self from this predecessor receipt and use it as hash_prev")
    m.add_argument("--evidence", action="append", default=[], help="KIND=VALUE (repeatable)")
    m.add_argument("--link", action="append", default=[], help="KIND=VALUE (repeatable)")
    m.add_argument("--out", default=None, help="write to this path (refuses to overwrite); prints hash_self")
    m.set_defaults(func=cmd_mint)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
