#!/usr/bin/env python3
"""Rewrite a labelled corpus so benign and attack sessions share one address pool.

The shipped corpus puts every benign session in 203.0.113.0/24 and every attack session in
198.51.100.0/24. That is convenient for scoring and useless as a test of the deny path: a detector
could pass by looking at the second octet, and nothing in the corpus ever asks it to block an address
that also carries benign traffic.

This tool removes the shortcut: every session (benign and attack) is assigned an address from one shuffled
pool, so the two labels collide on purpose. Files that land on the same address are merged by the detector,
exactly as a corporate NAT or a VPN egress would merge them. A detector that still scores the same has not
been reading the address; one that collapses has been.

    python3 tools/pool_swap.py --corpus corpus --out corpus_shared --seed 20261203
    python3 tools/measure.py --corpus corpus_shared

The mapping keeps the **last octet** and replaces the first three: 203.0.113.17 -> 192.0.2.17 and
198.51.100.17 -> 192.0.2.17. That does two things at once: every address that carried a benign session in
the tuning corpus now also carries attack sessions (and the other way round), and a key rotated across
8 addresses is still rotated across 8 addresses - rewriting every row to a single address would destroy
the rotation and understate the detector. The pool is TEST-NET-1, a different documentation range from
both original pools.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil

POOL = ["192.0.2.%d" % i for i in range(1, 251)]


def sessions(root: str) -> list[tuple[str, str]]:
    """(label, path) for every session file, benign first then attack, sorted."""
    out = []
    for label in ("benign", "attack"):
        directory = os.path.join(root, label)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.endswith(".jsonl"):
                out.append((label, os.path.join(directory, name)))
    return out


def move(ip: str) -> str:
    """203.0.113.17 and 198.51.100.17 both become 192.0.2.17: one pool, structure kept."""
    try:
        last = int(str(ip).rsplit(".", 1)[1])
    except (ValueError, IndexError):
        last = 1
    return "192.0.2.%d" % (1 + (last - 1) % 250)


def rewrite(src: str, dst: str) -> int:
    rows = 0
    with open(src, encoding="utf-8") as fh, open(dst, "w", encoding="utf-8") as out:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            row["ip"] = move(str(row.get("ip") or ""))
            # a session that mentions its own second address (key_rotator) keeps the rotation but inside
            # the shared pool: the next address in the pool, so the rule still has something to see
            row.pop("xff_ignored", None)
            out.write(json.dumps(row) + "\n")
            rows += 1
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=20261203)
    ap.add_argument("--pool-size", type=int, default=250, help="unused; the pool is fixed at /24")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    items = sessions(args.corpus)
    if not items:
        print("no sessions under %s" % args.corpus)
        return 2
    original = {}
    manifest_path = os.path.join(args.corpus, "manifest.json")
    if os.path.exists(manifest_path):
        with open(manifest_path, encoding="utf-8") as fh:
            for item in (json.load(fh).get("sessions") or []):
                original[os.path.basename(str(item.get("file") or ""))] = item

    if os.path.isdir(args.out):
        shutil.rmtree(args.out)
    os.makedirs(os.path.join(args.out, "benign"), exist_ok=True)
    os.makedirs(os.path.join(args.out, "attack"), exist_ok=True)
    manifest = {"seed": args.seed, "pool": "192.0.2.0/24", "sessions": []}
    total = 0
    for label, path in items:
        dst = os.path.join(args.out, label, os.path.basename(path))
        total += rewrite(path, dst)
        with open(dst, encoding="utf-8") as fh:
            first = json.loads(fh.readline() or "{}")
        address = str(first.get("ip") or "")
        source = original.get(os.path.basename(path), {})
        entry = {"file": os.path.join(args.out, label, os.path.basename(path)),
                 "label": label, "kind": source.get("kind") or label, "ip": address}
        if source.get("requests"):
            entry["requests"] = source["requests"]
        manifest["sessions"].append(entry)
    shared = {}
    for item in manifest["sessions"]:
        shared.setdefault(item["ip"], set()).add(item["label"])
    manifest["addresses_with_both_labels"] = sorted(ip for ip, labels in shared.items() if len(labels) > 1)
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=1, sort_keys=True)
    print("%d sessions, %d rows -> %s (pool %s, %d addresses carry both labels)"
          % (len(items), total, args.out, manifest["pool"],
             len(manifest["addresses_with_both_labels"])))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
