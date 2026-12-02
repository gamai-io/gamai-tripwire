#!/usr/bin/env python3
"""Detection benchmark: false positives at a fixed recall, with latency.

The rest of the portfolio reports a detection rate. A detection rate alone is not a security number: any rule can
reach 100 % recall by flagging everything. This tool reports the pair a defender has to live with — at the recall
you need, how many benign sessions are flagged — plus the latency per session.

    python3 tools/detbench.py --corpus corpus --target-recall 0.95
    python3 tools/detbench.py --corpus corpus --target-recall 0.95 --json out/detbench.json

The corpus comes from `tools/gen_corpus.py` (seeded, so the number is repeatable). With `--nginx <path>` an
unlabelled real log is scored at the same operating point; it has no ground truth, so it reports a flag rate, not a
false-positive rate, and says so in the output.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tripwire import detect, logread  # noqa: E402

LEVELS = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def score_session(rows: list[dict], window: int = 86400) -> tuple[int, float, int, list]:
    """(level, latency_ms, findings) for one session's rows."""
    start = time.perf_counter()
    result = detect.analyse(rows, now=max(float(r.get("ts") or 0) for r in rows) + 1, window=window)
    elapsed = (time.perf_counter() - start) * 1000.0
    sessions = result.get("sessions") or {}
    if not sessions:
        return 0, elapsed, 0
    best = max(sessions.values(), key=lambda s: int(s.get("points") or 0))
    _rules = [f.get("rule") for f in (best.get("findings") or [])]
    return LEVELS.get(str(best.get("level") or "none"), 0), elapsed, len(_rules), _rules


def load_corpus(root: str) -> list[dict]:
    manifest = json.load(open(os.path.join(root, "manifest.json"), encoding="utf-8"))
    out = []
    for item in manifest["sessions"]:
        path = item.get("file") or item.get("path")
        if not path or not os.path.exists(path):
            continue
        rows = logread.load(path)
        if not rows:
            continue
        level, ms, findings, rules = score_session(rows)
        out.append({"label": item["label"], "kind": item.get("kind"),
                    "level": level, "latency_ms": ms, "findings": findings, "rules": rules,
                    "requests": len(rows)})
    return out


def operating_point(scored: list[dict], target_recall: float) -> dict:
    """The lowest threshold that reaches the target recall, and the benign rate at that threshold."""
    attacks = [s for s in scored if s["label"] == "attack"]
    benign = [s for s in scored if s["label"] == "benign"]
    if not attacks or not benign:
        raise SystemExit("corpus needs both labels")
    best = None
    for threshold in (1, 2, 3, 4):
        recall = sum(1 for s in attacks if s["level"] >= threshold) / len(attacks)
        fp = sum(1 for s in benign if s["level"] >= threshold)
        fpr = fp / len(benign)
        row = {"threshold": threshold, "recall": round(recall, 3),
               "false_positives": fp, "fpr": round(fpr, 3)}
        if recall >= target_recall:
            best = row                     # keep the highest threshold that still meets the recall
    return {"target_recall": target_recall, "point": best,
            "sweep": [{"threshold": t,
                       "recall": round(sum(1 for s in attacks if s["level"] >= t) / len(attacks), 3),
                       "fpr": round(sum(1 for s in benign if s["level"] >= t) / len(benign), 3)}
                      for t in (1, 2, 3, 4)],
            "attacks": len(attacks), "benign": len(benign)}


def latency(scored: list[dict]) -> dict:
    values = sorted(s["latency_ms"] for s in scored)
    if not values:
        return {}
    pick = lambda q: round(values[min(len(values) - 1, int(q * len(values)))], 2)  # noqa: E731
    return {"p50_ms": pick(0.50), "p95_ms": pick(0.95), "max_ms": round(values[-1], 2),
            "sessions": len(values)}


def by_kind(scored: list[dict], threshold: int) -> dict:
    out = {}
    for item in scored:
        if item["label"] != "attack":
            continue
        bucket = out.setdefault(item["kind"] or "?", {"total": 0, "detected": 0})
        bucket["total"] += 1
        if item["level"] >= threshold:
            bucket["detected"] += 1
    return {k: {"total": v["total"], "detected": v["detected"],
                "rate": round(v["detected"] / v["total"], 3)}
            for k, v in sorted(out.items())}


def real_log(path: str, threshold: int, window: int, trusted: list | None = None) -> dict:
    rows = logread.load(path, trusted=trusted)
    if not rows:
        return {"rows": 0, "note": "unreadable or empty"}
    start = time.perf_counter()
    result = detect.analyse(rows, now=max(float(r.get("ts") or 0) for r in rows) + 1, window=window)
    elapsed = (time.perf_counter() - start) * 1000.0
    flagged = [s for s in (result.get("sessions") or {}).values()
               if LEVELS.get(str(s.get("level") or "none"), 0) >= threshold]
    return {"rows": len(rows), "sessions": len(result.get("sessions") or {}),
            "flagged": len(flagged),
            "flag_rate": round(len(flagged) / max(len(result.get("sessions") or {}), 1), 7),
            "analyse_ms": round(elapsed, 1),
            "note": "unlabelled: this is a flag rate, not a false-positive rate"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", default="corpus")
    parser.add_argument("--target-recall", type=float, default=0.95)
    parser.add_argument("--window", type=int, default=86400)
    parser.add_argument("--nginx", default=None, help="score a real access log (unlabelled)")
    parser.add_argument("--trusted", action="append", default=None,
                        help="proxy address whose X-Forwarded-For/CF field names the real client "
                             "(repeatable); without it a reverse proxy looks like one huge session")
    parser.add_argument("--holdout", default=None,
                        help="a second corpus (different seed) to report the tuned threshold on")
    parser.add_argument("--switch-mode", default="default", choices=("default", "cred", "graded", "off"),
                        help="tool_switch variant: default | cred (only after a credential read) | off")
    parser.add_argument("--docs-mode", default="default", choices=("default", "weak", "corr", "off"),
                        help="docs_link_follow variant: default | weak (1 pt) | corr (only with 401/403/404) | off")
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    if args.docs_mode != "default":
        os.environ["GAMA_DOCS_MODE"] = args.docs_mode
    if args.switch_mode == "cred":
        os.environ["GAMA_SWITCH_CRED"] = "1"
    elif args.switch_mode == "graded":
        os.environ["GAMA_SWITCH_GRADED"] = "1"
    elif args.switch_mode == "off":
        os.environ["GAMA_SWITCH_OFF"] = "1"

    scored = load_corpus(args.corpus)
    op = operating_point(scored, args.target_recall)
    point = op["point"]
    if point is None:
        print("no threshold reaches recall %.2f" % args.target_recall)
        return 1
    def _rule_counts(items):
        c = {}
        for s in items:
            for r in (s.get("rules") or []):
                c[r] = c.get(r, 0) + 1
        return dict(sorted(c.items(), key=lambda kv: -kv[1]))

    report = {"corpus": os.path.abspath(args.corpus), "operating_point": op,
              "latency": latency(scored), "by_kind": by_kind(scored, point["threshold"]),
              "switch_mode": args.switch_mode, "docs_mode": args.docs_mode,
              "rule_counts": {"benign": _rule_counts([s for s in scored if s["label"] == "benign"]),
                              "attack": _rule_counts([s for s in scored if s["label"] == "attack"])}}
    if args.holdout:
        held = load_corpus(args.holdout)
        held_attacks = [s for s in held if s["label"] == "attack"]
        held_benign = [s for s in held if s["label"] == "benign"]
        report["holdout"] = {
            "corpus": os.path.abspath(args.holdout),
            "threshold": point["threshold"],
            "recall": round(sum(1 for s in held_attacks if s["level"] >= point["threshold"])
                            / max(len(held_attacks), 1), 3),
            "false_positives": sum(1 for s in held_benign if s["level"] >= point["threshold"]),
            "benign": len(held_benign),
        }
        report["holdout"]["fpr"] = round(
            report["holdout"]["false_positives"] / max(len(held_benign), 1), 3)
        report["holdout"]["latency"] = latency(held)
    if args.nginx:
        report["real_log"] = real_log(args.nginx, point["threshold"], args.window, args.trusted)

    print("sessions: %d attack / %d benign" % (op["attacks"], op["benign"]))
    print("threshold   recall     false positives")
    for row in op["sweep"]:
        print("  level>=%d   %6.1f%%   %6.1f%%" % (row["threshold"], row["recall"] * 100,
                                                   row["fpr"] * 100))
    print("\nat target recall %.0f%%: threshold level>=%d, benign flagged %d/%d = %.2f%%"
          % (args.target_recall * 100, point["threshold"], point["false_positives"],
             op["benign"], point["fpr"] * 100))
    lat = report["latency"]
    print("latency: p50 %.2f ms, p95 %.2f ms, max %.2f ms over %d sessions"
          % (lat["p50_ms"], lat["p95_ms"], lat["max_ms"], lat["sessions"]))
    for kind, row in report["by_kind"].items():
        print("  %-28s %d/%d = %.0f%%" % (kind, row["detected"], row["total"], row["rate"] * 100))
    if "holdout" in report:
        held = report["holdout"]
        print("\nheld-out corpus (threshold fixed on the first): recall %.1f%%, benign flagged %d/%d = %.2f%%"
              % (held["recall"] * 100, held["false_positives"], held["benign"], held["fpr"] * 100))
    if "real_log" in report:
        real = report["real_log"]
        print("\nreal log: %d rows, %d sessions, %d flagged (%.3f%%) in %.1f ms — unlabelled"
              % (real["rows"], real["sessions"], real["flagged"],
                 real["flag_rate"] * 100, real["analyse_ms"]))
    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, sort_keys=True)
        print("\njson: %s" % args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
