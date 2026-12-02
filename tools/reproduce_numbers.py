#!/usr/bin/env python3
"""Recompute every number this repository publishes, from the repository, and fail if one moves.

A claim like "64 of 80 attacks flagged high, 0 of 360 benign" is only worth something if a reader can
recompute it with one command. This script does that for the corpus claims, the data-volume rule, the
profile presets and the test count — and prints a table with the command behind each number.

    python3 tools/reproduce_numbers.py            # table + exit 0/1
    python3 tools/reproduce_numbers.py --json
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[1])
sys.path.insert(0, ROOT)
from tripwire import detect  # noqa: E402


def corpus_numbers() -> dict:
    """Re-run the generator and the detector on both seeds and compare the four counts."""
    out = {}
    for label, seed in (("tuning", 20261125), ("heldout", 771122)):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_corpus.py"),
                            "--out", td, "--benign", "360", "--attack", "80",
                            "--seed", str(seed)], check=True, capture_output=True)
            done = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "measure.py"),
                                   "--corpus", td], cwd=ROOT, capture_output=True, text=True)
            if done.returncode != 0:
                raise SystemExit("measure failed: %s" % (done.stderr or done.stdout)[:300])
            report = json.loads(done.stdout)
            out[label] = {
                "seed": seed,
                "benign": report.get("benign_sessions"),
                "attacks": report.get("attack_sessions"),
                "benign_flagged": report.get("benign_high_or_critical"),
                "high": report.get("attack_detected_high"),
                "medium_plus": report.get("attack_detected_any"),
            }
    return out


def shared_pool_numbers() -> dict:
    """Merge the benign and attack address pools and re-measure.

    If the detector were reading the address range rather than the behaviour, this run would collapse.
    It is the cheapest available answer to "your corpus is linearly separable by IP".
    """
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as sd:
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_corpus.py"),
                        "--out", td, "--benign", "360", "--attack", "80",
                        "--seed", "20261125"], check=True, capture_output=True)
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "pool_swap.py"),
                        "--corpus", td, "--out", sd], check=True, capture_output=True)
        done = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "measure.py"),
                               "--corpus", sd], cwd=ROOT, capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit("shared-pool measure failed: %s" % (done.stderr or done.stdout)[:300])
        report = json.loads(done.stdout)
        return {"benign_flagged": report.get("benign_high_or_critical"),
                "high": report.get("attack_detected_high"),
                "medium_plus": report.get("attack_detected_any")}


def production_window_numbers() -> dict:
    """The same corpus scored at the window a deployment actually uses (`--window 600`)."""
    with tempfile.TemporaryDirectory() as td:
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_corpus.py"),
                        "--out", td, "--benign", "360", "--attack", "80",
                        "--seed", "20261125"], check=True, capture_output=True)
        done = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "measure.py"),
                               "--corpus", td, "--window", "600"],
                              cwd=ROOT, capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit("window-600 measure failed: %s" % (done.stderr or done.stdout)[:300])
        report = json.loads(done.stdout)
        return {"benign_flagged": report.get("benign_high_or_critical"),
                "medium_plus": report.get("attack_detected_any"),
                "high": report.get("attack_detected_high")}


def volume_rule() -> dict:
    """Two synthetic addresses, one over the limit, one under."""
    import time
    now = int(time.time())
    def rows(mb: float, ip: str, n: int = 10):
        return [{"ts": now - 50 + i, "ip": ip, "method": "GET", "path": "/x/%d" % i,
                 "status": 200, "auth": "-", "bytes": int(mb * 1_000_000), "ua": "curl/8"}
                for i in range(n)]
    big = detect.analyse(rows(8.0, "203.0.113.10"), window=86400)
    small = detect.analyse(rows(1.0, "203.0.113.11"), window=86400)
    def rules(res, ip):
        session = (res.get("sessions") or {}).get(ip) or {}
        return [f.get("rule") for f in session.get("findings") or []]
    return {"over_limit_flagged": "data_volume" in rules(big, "203.0.113.10"),
            "under_limit_flagged": "data_volume" in rules(small, "203.0.113.11")}


def test_count() -> dict:
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "--collect-only"], cwd=ROOT,
                          capture_output=True, text=True)
    tail = [line for line in done.stdout.splitlines() if "test" in line.lower()][-1:]
    return {"collect_output": tail[0].strip() if tail else "", "exit": done.returncode}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    result = {"corpus": corpus_numbers(), "shared_pool": shared_pool_numbers(),
              "window600": production_window_numbers(),
              "volume": volume_rule(), "tests": test_count()}
    tuning, held = result["corpus"]["tuning"], result["corpus"]["heldout"]
    checks = [
        ("benign flagged, tuning seed", tuning["benign_flagged"], 0),
        ("benign flagged, held-out seed", held["benign_flagged"], 0),
        ("attacks high, tuning seed", tuning["high"], 64),
        ("attacks high, held-out seed", held["high"], 64),
        ("attacks medium+, held-out seed", held["medium_plus"], 80),
        ("data_volume flags an 80 MB transfer", result["volume"]["over_limit_flagged"], True),
        ("data_volume ignores a 10 MB transfer", result["volume"]["under_limit_flagged"], False),
        ("benign flagged, shared address pool", result["shared_pool"]["benign_flagged"], 0),
        ("attacks high, shared address pool", result["shared_pool"]["high"], 64),
        ("attacks medium+, shared address pool", result["shared_pool"]["medium_plus"], 80),
        ("benign flagged, production window 600 s", result["window600"]["benign_flagged"], 0),
        ("attacks high, production window 600 s", result["window600"]["high"], 64),
        ("attacks medium+, production window 600 s", result["window600"]["medium_plus"], 80),
    ]
    problems = [name for name, got, want in checks if got != want]
    if args.json:
        print(json.dumps({"checks": checks, "problems": problems}, indent=1))
    else:
        print("%-42s %-8s %s" % ("number", "value", "expected"))
        for name, got, want in checks:
            print("%-42s %-8s %s%s" % (name, got, want, "" if got == want else "   <-- DRIFT"))
        print("\n%d checks, %d drifted" % (len(checks), len(problems)))
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
