# Reproducible builds

The published wheel and sdist can be rebuilt byte-for-byte from the tagged
source, given the pinned build toolchain and the commit timestamp.

## How

```bash
git checkout v0.68.7
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
python -m build
python3 tools/normalize_sdist.py dist/*.tar.gz
```

`pyproject.toml` pins `setuptools==78.1.0` in `[build-system]`, so an isolated
build installs the same backend. `tools/normalize_sdist.py` rewrites the sdist's
tar/gzip headers with that timestamp (build backends still stamp directories and
`PKG-INFO` with the wall clock).

## Check against PyPI

```bash
python3 tools/verify_pypi.py --tag v0.68.7
```

It rebuilds, normalizes, downloads the PyPI JSON and compares SHA-256 per file.
Exit 0 means every published file is byte-identical to this rebuild.

## What this does and does not prove

- Proves: the artifact on PyPI matches this source tree, not just its version.
- Does not prove who built it: that is the PEP 740 attestation
  (`https://pypi.org/integrity/<project>/<version>/<file>/provenance`).
- A different Python or setuptools version can still change the bytes; the pin
  and the documented command are the contract.

## Every published number, and the command behind it

A number with no command is a slogan. `tools/reproduce_numbers.py` regenerates the corpus claims, checks
the data-volume rule in both directions, and prints a table; it exits non-zero if anything drifted.

```bash
python3 tools/reproduce_numbers.py
# benign flagged, tuning seed     0     (expected 0)
# benign flagged, held-out seed   0     (expected 0)
# attacks high, tuning seed       64    (expected 64)
# attacks high, held-out seed     64    (expected 64)
# attacks medium+, held-out       80    (expected 80)
# data_volume flags 80 MB         True
# data_volume ignores 10 MB       False
# 7 checks, 0 drifted
```

| claim | command |
|---|---|
| benign sessions flagged (0/360) | `tools/gen_corpus.py --benign 360 --attack 80 --seed 771122` then `tools/measure.py --corpus <dir>` |
| attacks high (64/80) | same two commands, `attack_detected_high` |
| attacks medium+ (80/80) | same, `attack_detected_any` |
| test count | `python -m pytest --collect-only -q` |
| canary is decisive | `python -m pytest tests/test_canary.py -q` (10 points, identity rule) |
| volume never denies alone | `python -m pytest tests/test_volume.py -q` |
| profile presets | `python -m pytest tests/test_profiles.py -q` |

The nginx-snapshot line in `README.md` (4,048 requests, 5 flagged) is a **dated observation of one
server**, not a corpus claim; its date is in the sentence and it is not reproducible from this repository.
Kept, because removing a measurement because it is inconvenient is how a project starts lying.

## What a profile changes (and what it cannot)

`--profile prod` documents the defaults for a cron; `--profile strict` lowers `TRIPWIRE_DATA_VOLUME_MB`
to 20 and `--min-level` to `low`. Neither can be verified as "better" without the operator's own traffic:
the corpus is synthetic, and a stricter profile on a shared-egress network will produce false positives
this repository cannot predict. The honest instruction is: start on `prod`, measure a week, then move.
