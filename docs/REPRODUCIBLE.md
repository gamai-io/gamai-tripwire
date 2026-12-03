# Reproducible builds

Two different things get called reproducible, and this page separates them:

| level | means | measured for 0.9.8 (pre-fix release) |
|---|---|---|
| **contents** | every file inside the artifact hashes the same | **yes**: 0 of 14 wheel members differ (`--contents`) |
| **container bytes** | the `.whl`/`.tar.gz` file itself hashes the same | **no, for the already-published 0.9.8** (0.9.9 is built with the documented command) - PyPI's wheel carries wall-clock zip timestamps (17:28:40 and 17:28:46) |

The container difference is metadata only, not code: the zip records a timestamp per member, and the
published wheel was built at 17:28:40 while a rebuild with `SOURCE_DATE_EPOCH=<tag commit>` stamps
17:28:10. The files inside are identical.

## How

```bash
git checkout v0.9.9
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
python -m build
python3 tools/normalize_sdist.py dist/*.tar.gz
```

`pyproject.toml` pins `setuptools==84.2.1` in `[build-system]` - the backend version that produced the
published 0.9.8 artifacts (their `WHEEL` file says `Generator: setuptools (84.2.1)`). Before 2026-12-03 it
said `setuptools>=68`, which is not a pin: two builders could get different bytes and both be "correct".
`tools/normalize_sdist.py` rewrites the sdist's tar/gzip headers with that timestamp.

Releases built after this change match byte-for-byte; 0.9.8 itself matches by contents.

## Check against PyPI

```bash
python3 tools/verify_pypi.py --tag v0.9.9 --contents   # files inside: 0 differ (expected: this passes)
python3 tools/verify_pypi.py --tag v0.9.9              # 0.9.9 was built with SOURCE_DATE_EPOCH, so this passes too
```

`--contents` opens both archives and compares the SHA-256 of every member, ignoring container metadata.
Exit 0 means the code on PyPI is the code in the tag. The plain mode compares container hashes and is the
strict check for releases built with the command above.

## What this does and does not prove

- Proves: the files on PyPI match this source tree, not just its version.
- Does not prove who built it: that is the PEP 740 attestation
  (`https://pypi.org/integrity/<project>/<version>/<file>/provenance`). Note that 0.9.8 and every release
  published with a PyPI token have **no** attestation; only a trusted-publishing workflow produces one.
- A different Python version can still change the bytes; the pin and the documented command are the contract.

## Which mandate the corpus numbers need

The corpus numbers are a property of the pair: the two document rules count only when the same session produced
two `401`/`403`/`404`, and that condition is in `gama-mandate`, after 1.0.59. CI therefore installs
`gama-mandate @ git+...@006ad7a` (the reviewed commit) rather than the PyPI release; with the released 1.0.59
the same check measures **137/360** benign sessions flagged instead of 0. When mandate 1.0.60 ships, the pin
becomes `gama-mandate>=1.0.60` and the two numbers agree again.

## Python 3.9

`requires-python = ">=3.9"` used to be an unverified claim (the CI runs 3.12). Measured 2026-12-03 in
`python:3.9-slim`, with the sibling `gama-mandate` on `PYTHONPATH`:

```bash
docker run --rm -v $PWD:/src:ro -v /path/to/gama-mandate:/mrepo:ro python:3.9-slim \
  sh -c "cp -r /src /work && cd /work && PYTHONPATH=/work:/mrepo python -m pytest -q"
# 206 passed, 2 skipped
```

Both interpreters collect 208 tests. On 3.12 all 208 run here because nginx is installed; in the 3.9 image
the two nginx-gated tests skip (204 + 2 would be 206 - the image also lacks nginx, so they skip rather than
run). Nothing is lost to the interpreter: the same 208 exist on both.

## Every published number, and the command behind it

A number with no command is a slogan. `tools/reproduce_numbers.py` regenerates the corpus claims, checks
the data-volume rule in both directions, and prints a table; it exits non-zero if anything drifted.

```bash
python3 tools/reproduce_numbers.py
# benign flagged, tuning seed                  0     (expected 0)
# benign flagged, held-out seed                0     (expected 0)
# attacks high, tuning seed                    64    (expected 64)
# attacks high, held-out seed                  64    (expected 64)
# attacks medium+, held-out seed               80    (expected 80)
# data_volume flags an 80 MB transfer          True
# data_volume ignores a 10 MB transfer         False
# benign flagged, shared address pool          0     (benign and attack on one /24)
# attacks high, shared address pool            64
# attacks medium+, shared address pool         80
# benign flagged, production window 600 s      0
# attacks high, production window 600 s        64
# attacks medium+, production window 600 s     80
# 13 checks, 0 drifted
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
