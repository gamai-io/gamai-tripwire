# Changelog

## 0.9.9 — 2026-12-03

- **`tools/measure.py --window`**: the corpus was scored with an unbounded window while production defaults
  to 600 s. Measured both: **identical** (0/360, 80/80, 64 high), because every corpus session is shorter
  than ten minutes. BENCHMARK.md now states the window and the one case it would hide (a scan paced over
  hours).
- **Python 3.9 measured**, not assumed: 206 passed, 2 skipped in `python:3.9-slim` (the two skips are the
  nginx tests, same as on 3.12).
- **The address is not a label.** `tools/pool_swap.py` merges the benign and attack pools into one /24
  (64 addresses carry both labels) and the corpus scores **exactly** the same: 0/360, 64 high, 80/80. The
  run is a check in `tools/reproduce_numbers.py`, so a future change that keys on the address fails loudly.
- **The deny path has a positive test.** `tests/test_deny_path.py` asserts that a high attack at a public
  address produces `deny 45.77.12.9;`, that a benign client at the same address produces nothing, and that
  a documentation address is never written. Before this, `deny_list` was only covered with a hand-built dict.
- **`distributed_path_probe`** (3, 6 if wide): one path rejected from 3+ addresses with 2+ distinct
  credentials. `key_across_addresses` needs the *same* key, so one key per address scored zero. The
  two-credential clause keeps a single dead key sprayed from several offices out of it.
- **`data_volume` is O(rows), not O(sessions x rows)**. 300,000 rows / 10k sources / window 86,400 took
  **697 s**; it is **7.2 s** now. `tools/bench.py` grows that case and `--ips` now emits exactly the
  requested address count (it emitted 251 for `ips=1`).
- **Canary decoy teaches the query form.** A token sent only in `Authorization` is invisible to a
  combined-format log, so the shipped document now shows `?key=...` and says why. `--contents` added to
  `tools/verify_pypi.py`: files inside the wheel are identical to PyPI (0 of 14), the container hash is not.
- **`auth_failure_burst`** (4, behaviour only) and **`slow_scan_multiua`** (2): the first defeats path
  rotation of `auth_failure_streak`, the second is the case `low_and_slow_scan` throws away when a scanner
  uses two UA strings. Corpus unchanged: 0/360 benign, 80/80 attacks, 64 high. Red-team cases: 30 x 4xx with
  two UAs now scores medium 4 (was low 2).
- **`param_burst`**: 200+ requests to the same path in 120 s scores 3. The volume rules counted distinct
  paths, so enumerating one endpoint scored zero (red-team finding, 2026-12-03). 0/360 benign, attacks
  unchanged at 80/80 and 64 high.
- **Corroboration is now the default for both document rules.** `docs_link_follow` and
  `spec_derived_novel_path` count only when the same session produces **two** 401/403/404 (one is an expired key, two is a probe). Measured on the
  documented corpus (360 benign / 80 attacks, seed 20261125): benign firings of the two rules go 140 -> 0 and
  88 -> 0, attack firings stay 32 and 32, recall@95 % stays 100 %, medium-or-higher false positives stay 0/360,
  and high-level recall stays 64/80. Turning the rules off instead of conditioning them costs 20 points of
  high recall (64/80 -> 48/80).
- `GAMA_DOCS_MODE` / `GAMA_SPEC_MODE` (`legacy` | `weak` | `corr` | `off`) keep the older behaviour
  reproducible for corpus comparisons.

## 0.9.8 — 2026-12-03 (metadata only)

- PyPI project links now include the writing (dev.to) and X. No code change; detector and numbers identical to 0.9.7.
- Published through the API-token workflow, so this version carries no PEP 740 attestation; 0.9.7 remains the attested build.

## 0.9.7 — 2026-12-01 (detection benchmark)

- **`tools/detbench.py`**: false positives at a fixed recall, on a seeded corpus and a held-out seed, with
  per-session latency (`docs/BENCHMARK.md`). At the 95 % target the operating point is level ≥ medium: 80/80
  attacks, 0/360 benign, 0/360 on the held-out seed; p50 0.31 ms, p95 1.52 ms per session.
- **One real log, with its limit stated**: 3,766 rows, 604 sessions, 7 flagged (1.16 %) — a flag rate, not a
  false-positive rate, because the log has no labels. Without `--trusted 127.0.0.1` a reverse proxy collapses
  into one session of 127 points, which is now a documented flag rather than a surprise.
- Three tests pin the arithmetic (threshold choice, false positives at the point, no-point case).

## 0.9.6 — 2026-12-01 (release fix)

- 0.9.5 was tagged before the claims check ran and the build failed on two rows: the version row still said 0.9.4
  and the renamed false-positive row no longer matched `tools/claims.py`. The same correction, with the row name
  the checker reads, is this release.

## 0.9.5 — 2026-12-01 (claims)

- `docs/FALSE_POSITIVES.md` and `CLAIMS.md` said benign sessions flagged "at any level: 0/360". The measure tool
  counts `benign_fp_rate_any` as *medium or higher* (`tools/measure.py:65`), and `README.md:217` already reported
  51/360 at `low`. Both now say medium-or-higher 0/360 and low 51/360 (`tool_switch` alone).
- README states the closest OWASP Agentic categories (ASI02, ASI10) and that no public benchmark exists for
  log-side agent detection.

## 0.9.4 — 2026-11-30

- **The sdist was not byte-reproducible across machines.** `normalize_sdist.py` fixed timestamps and owners but
  not file modes, so a build under umask 002 produced `664` where the CI build produced `644`: same source, same
  timestamp, different bytes. The mode is normalised now (directories `755`, files `644`), which is why 0.9.3's
  sdist cannot be rebuilt byte-for-byte and 0.9.4's can.
- `tools/verify_pypi.py` is shipped, and the release workflow runs it on every tag, so "rebuilds are
  reproducible" is checked by CI instead of by memory.

## 0.9.3 — 2026-11-29

### Fixed (found by the portfolio audit, with the measurements that falsified them)
- **"0 flagged, at any level" was false.** The corpus measurement defines `fp_any` as *medium or higher*
  (`tools/measure.py`), and the README rendered that as "any level"; the same file admits seven lines later
  that `tool_switch` flags 50 of 300 benign sessions. The row now says: **0 at medium or higher, 51/360 score
  `tool_switch`=2 at `low`** — an alert that never denies.
- **The performance table claimed a parse time below the cost of `json.loads`.** The "parse" column
  (0.10–0.11 s for 100,000 lines) is removed; a re-run on another host measured 7.9 s for the same analyse,
  so the table is labelled as one machine, not a specification.
- **A broken sentence in the paragraph that defines the tool's limits** (an unclosed backtick from an earlier
  edit) rendered wrong on PyPI; repaired, and the real-traffic link is its own paragraph.
- **`docs/REAL_TRAFFIC.md` cited `tests/test_signals_extra.py`, which does not exist.** It now cites files
  that do, and `tests/test_docs_links.py` fails if any doc cites a missing test file.
- `docs/FALSE_POSITIVES.md` said "the four" and listed five.

Suite 190 → 192.

## 0.9.2 — 2026-11-29

### Fixed
- **The client address behind a tunnel.** `cloudflared` proxies every request, so nginx logged
  `127.0.0.1` for the whole site: one bucket of 6,669 requests, nineteen rules firing on it, and a deny
  list that would have blocked the tunnel rather than the attacker. The combined parser now reads
  `cf="…"` / `xff="…"` from the line suffix (`TRAILING_XFF`) and `--trusted-proxy` resolves the client;
  an untrusted peer's header is ignored and counted in `xff_ignored`.

### Added
- `docs/REAL_TRAFFIC.md`: one day of this site's traffic (7,975 requests, 1,251 clients after XFF
  resolution, 9 high / 4 medium / 1,238 low, one deny on credential-failure evidence) with an explicit
  section on what real requests do and do not prove.
- `tests/test_cdn_xff.py`: suffix parsing, trusted vs untrusted resolution, rightmost-untrusted hop.

Suite 185 → 190.

## 0.9.1 — 2026-11-29

- Adds `tests/test_stack_block.py`: the generated stack block in the README must keep its markers, all
  seven layer names and the "not a certificate / not tamper-proof / not audited" sentence. Suite 182 → 185.

## 0.9.0 — 2026-11-29

### Added
- **`data_volume`**: bytes per address in the window, flagged at 50 MB by default
  (`TRIPWIRE_DATA_VOLUME_MB`). This is the signal three national agencies recommended in November 2026
  (Switzerland's NCSC, Italy's CSIRT, the UK's NCSC) and the one gap the advisory mapping listed as
  missing. It is a *behaviour* rule: 3–4 points, and it never denies alone, because a CDN or a corporate
  NAT shares one address (`detect.deny_evidence` still requires identity evidence). The nginx/Apache
  combined parser now carries `bytes` into the row.
- **`watch --profile default|prod|strict`**: documented threshold presets. A profile fills only values you
  left at their built-in default, so `--profile prod --min-level high` keeps `high`. `strict` lowers
  `data_volume` to 20 MB, `--min-level` to `low`, `--deny-ttl` to 2 h and `--baseline-factor` to 2.0.
  No profile enables `--deny-unsafe`; denying on volume alone stays an explicit choice.
- **`tools/reproduce_numbers.py`**: regenerates the corpus claims on both seeds, checks `data_volume` in
  both directions and exits non-zero on drift; `docs/REPRODUCIBLE.md` maps each published number to the
  command behind it.
- **`docs/HONEYTOKENS.md`**: the deployment checklist for the agencies' other recommendation — where to
  plant decoys, how to verify a token without revealing it, and what not to do.
- **`docs/ADVISORIES_2026-11.md`**: each recommendation from the three advisories mapped to the rule that
  implements it, with the remaining gaps named.

### Fixed
- `tests/test_profiles.py` imported `sys` without using it; CI lint refused the build.

Suite 171 → 182 tests.

## 0.8.16 — 2026-11-27

### Security
- **State, baseline and canary files are parsed strictly.** These files are read back into
  detection decisions, so a document that two JSON parsers read differently ("{"a":1,"a":2}")
  could change what is considered new or already-seen. Duplicate keys, `NaN`/`Infinity`,
  integers beyond 2^53−1, lone surrogates, nesting deeper than 128 and non-UTF-8 bytes are
  now refused (`tripwire/strictjson.py`); a bad state file falls back to empty exactly as a
  corrupt one did before, and a `--strict` canary registry raises. 6 new tests; suite 165 → 171.


## 0.8.15 — 2026-11-26
- **A redacted real-log regression corpus.** `tools/redact_corpus.py` keeps the
  timing, statuses, sizes and the number of distinct paths/sources/UA classes, and
  replaces addresses, paths, queries and user agents. 2,000 lines from this
  server's nginx log are frozen under `tests/corpus/redacted/` with a manifest; a
  test asserts the detection result and that no original address/service survived.
- **Randomised window/state invariants:** no session from an out-of-window row,
  old rows cannot change a windowed result, a second identical run is not new, and
  a chunk larger than the file equals the batch path (20–30 seeds each).

## 0.8.14 — 2026-11-26
- **The apply script is tested, not just written.** A fake `nginx` proves that a
  rejected list restores the previous file without a reload, a good list is
  installed and reloaded once, and an unchanged list is not reloaded.
- Fuzz pass over the log reader: 500 random byte lines and 300 random JSON rows
  are skipped or rejected, never crash; a line over the 1 MiB cap is counted.

## 0.8.13 — 2026-11-26
- The claims gate compares the README count to **collected** tests and records
  `tests failed: 0`, like mandate. A suite with two environment skips (nginx not
  installed in a job) no longer looks like drift; CI still installs nginx so the
  tests actually run.

## 0.8.12 — 2026-11-26
- **RT5 fixes.** A canary outside the window can no longer push the run past
  `--max-sources`; a refused batch run no longer updates the baseline; `--stream`
  honours `--now` for future rows; an exception approver with a newline cannot
  inject nginx directives; deny writes are serialised with `flock` (two writers
  no longer lose an entry) and the map is replaced before the JSON copy (a failed
  map replace leaves both untouched); an unrepresentable numeric timestamp no
  longer raises `OverflowError`.
- **Reproducible artifacts.** Pinned `setuptools==78.1.0`, `SOURCE_DATE_EPOCH` in
  the release build, sdist header normalisation and `tools/verify_pypi.py` to
  compare a rebuild with PyPI byte-for-byte; CI builds twice and compares wheel
  and sdist.
- **The deny list is parsed by a real nginx in CI.** `tests/test_nginx.py` wraps
  the generated file in an nginx config and runs `nginx -t` (skipped when nginx is
  absent; the CI 3.12 job installs nginx-light).

## 0.8.11 — 2026-11-26
- The claims gate ran the suite twice per README match, so a transient pytest
  failure produced "claims 143 tests, suite has 143 passing" and failed CI. It now
  runs once and says "could not run the suite" instead of inventing a drift.

## 0.8.10 — 2026-11-26
- **A source-rotating flood is refused, not half-scored.** `--stream` memory is
  bounded per source; a window with hundreds of thousands of distinct addresses
  (measured: 500,000 sources ≈ 914 MB) could exhaust the box. `--max-sources`
  (default 200,000) now makes the run exit 3 with `TooManySources` and write
  nothing, instead of dropping the excess and reporting a clean run. The batch
  path refuses too. Four tests, including the CLI exit code.
- Docs state the measured 500,000-source figure and the cap.

## 0.8.9 — 2026-11-26
- Docs: the bot-UA exemption is described as it now works (a source loses it once
  it fails auth); the provenance example points at the current release.
- Supply chain: Actions pinned by commit SHA, the pre-publish secret scan runs
  before upload, and the duplicate `attest.yml` is gone (the publish step creates
  the PEP 740 attestation from the same build).
- Release workflow: no `skip-existing`, so a force-moved tag fails instead of
  leaving PyPI behind while GitHub gets new files.

## 0.8.8 — 2026-11-26
Fourth review (RT4) plus the remaining low items from RT3.

- **`--stream --window 0` no longer hides multi-event rules.** A zero window means
  "the whole file"; the stream path trimmed by zero and dropped everything except
  the newest row, reporting a clean run. It now delegates to the batch path.
- **Out-of-order timestamps** no longer leave stale rows in the window forever:
  a row already outside the window is not admitted, and a decreasing timestamp
  re-orders the deque once before pruning.
- **A partial deny write cannot reach nginx.** Files are staged first and only
  replaced after both wrote; the JSON is written before the map the apply unit
  watches. A failure leaves the previous list untouched.
- **A failed state write is reported, not fatal.** The ledger record is already
  appended; the run now returns `state_error` and prints to stderr instead of
  crashing and duplicating the alert on the next run.
- **Path anomalies remember the source set.** A new campaign on the same path with
  a different source fingerprint is new again, not suppressed as a repeat.
- Spoofed good-bot UAs no longer evade `path_burst`: the exemption applies only
  when that source has zero 401/403 in the window.
- Lines longer than 1 MiB are drained and counted (`oversize_lines`) instead of
  being read whole.
- JSONL with duplicate keys and timestamps outside 2000..now+10y are refused and
  counted (`duplicate_keys`, `bad_timestamps`); combined logs validate hour 99
  instead of normalising it.
- `--trusted-proxy` refuses a prefix wider than /16 (IPv4) or /48 (IPv6) unless
  `--allow-wide-proxy` is passed.
- Docs: the `/8` proxy example is gone; reader refusals and `window 0` semantics
  are stated.

## 0.8.7 — 2026-11-26
Third adversarial review (RT3). The library was tested; the shipped CLI was not.

- **The CLI now forwards `--min-level`, `--state`, `--state-ttl` and
  `--exceptions`.** They were parsed and dropped, so the ledger filter, the
  repeat suppression and the whitelist were dead on the only interface users
  get. A medium alert was written at `--min-level high`, `--state` created no
  file, and an excepted address was still denied. Tests now drive `cli.main`.
- **`path_anomaly` obeys `--state` and `--exceptions`.** It repeated forever
  (one ledger line per run) and ignored the window. It is remembered by path
  template, sources on an active exception suppress it, and a window that trips
  twice in a row is folded into the baseline so it cannot alert forever.
- **Refusals are refusals.** `--deny-max` exceeded called `_emit(obj, None)` and
  died with `TypeError`/exit 1; a deny path that could not be written raised a
  traceback. Both are exit 4 with JSON now.
- **A deny list on disk is untrusted input.** Previously written entries are
  re-validated (private/loopback dropped) and re-emitted from validated fields,
  so a JSON `ip` containing `\nallow all` can no longer inject nginx directives.
  An active exception lifts a block that is already on disk.
- **The shipped unit is now two units.** The unprivileged watch unit writes
  `/var/lib/tripwire/deny.conf`; a root oneshot apply unit runs `nginx -t` and
  restores the previous file if nginx rejects it. `SupplementaryGroups=adm`
  makes the 0640 nginx log readable, and `nginx -s reload` no longer has to run
  as an unprivileged user.
- **A stale 401 no longer corroborates today's session.** `by_ip` is built from
  the window, not the whole file.
- **A future-dated row no longer blinds `--stream`.** Rows more than 60 s ahead
  are counted and skipped; a file with rows but none inside the window is
  "could not analyse" (exit 3), not "clean".
- **Non-numeric `ts`/`status` no longer crash.** They are skipped/counted, not
  raised inside the analyser.
- Streaming prunes sessions that have left the window, so memory is bounded by
  sources in the window; the doc numbers are corrected (146 MB / 2.46 s for
  100k rows, 200 sources).
- A missing explicit `--registry` is refused (exit 4) instead of silently
  disabling canaries; `canary revoke/generate` refuse a corrupt registry instead
  of overwriting it with an empty one.
- `--reload-cmd` runs only when the list actually changed (it ran every minute
  for as long as any block lived).
- The sdist ships `packaging/`, `tools/`, `CLAIMS.md`, `CHANGELOG.md` and
  `SECURITY.md`, which the README already told people to run.
- `SECURITY.md` documents OIDC trusted publishing (the token section was stale)
  and the supported-version table; the claims gate now checks `CLAIMS.md`, the
  supported version and the corpus numbers, not only the README test count.
- Docs corrected: per-family table (16 each, not 15/15/15/16/16), "80 attacks of
  five families", identity-only deny evidence (the "two behaviours" path was
  never implemented), exit-code table, `rows_in_window`/`invalid_rows`, and the
  logrotate `copytruncate` warning.

## 0.8.6 — 2026-11-26
- The sdist now carries `docs/` (it only shipped README, tests and the package),
  so the measured false-positive report travels with the release instead of
  existing only in git.

## 0.8.5 — 2026-11-26
- `docs/FALSE_POSITIVES.md` said the held-out sample was 300/60 while the table
  in the same section showed 0/360, 64/80 and 80/80. It is 360 benign and 80
  attack sessions.

## 0.8.4 — 2026-11-26
- A path anomaly now obeys `--min-level` too. It is a high-severity signal, but
  it used to be written to the ledger even at `--min-level critical`; a test
  covers it. The record also states its level.

## 0.8.3 — 2026-11-26
- The claims gate now requires a test count in README (a missing anchor passed
  silently) and compares it against **passing** tests.
- `CLAIMS.md` is generated from a fresh corpus run instead of hardcoded numbers:
  it previously said 0/300, 45/60, 60/60 while the corpus had grown to 360/80.

## 0.8.2 — 2026-11-26
- **The ledger only gets what the operator asked for.** `watch --min-level` now
  filters the alerts that are written (a `--min-level high` run no longer writes
  medium findings), and `--state` suppresses repeats instead of appending a fresh
  alert every minute.
- **Exceptions that expire and are attributable**: `--exceptions FILE` with
  `{ip, until, approver, reason}`. An entry without `until` or `approver` is ignored,
  an active one is reported as `exception until … (approver)`, and the deny list
  never blocks an excepted address.
- 5 new tests; 100 total.

## 0.8.1 — 2026-11-25
- `tripwire canary generate --plant-dir DIR` writes decoy API documents that
  contain the tokens, so planting is one command instead of hand-editing a file.
  The registry still stores only hashes; the plaintext exists only in the planted
  file.
- `canary match` returns each token once, however many times it appears in a line.
- 95 tests.

## 0.8.0 — 2026-11-25
Security and correctness pass after an external review:
- **Denial now requires identity evidence** (canary, probed/rejected credentials,
  one credential across addresses with a failure ratio). Behaviours alert but no
  longer deny: `ua_flip` + `tool_switch` from one address is a shared NAT, and the
  previous rule would have blocked it.
- **Every row-based rule now honours the window.** Old 401s from hours ago no
  longer attach to today's session, and `key_across_addresses` needs a failure
  ratio, so one working key from three offices is not treated as theft.
- **Streaming no longer drops canaries**: the token is matched per row as it is
  read, not only inside a scored chunk.
- A deny list written only as JSON is merged on the next run instead of being
  wiped when the nginx map is absent.
- A future-dated line no longer blinds the run (the clock is clamped, future rows
  are excluded), and an unparsable status no longer crashes the parser.
- 93 tests.

## 0.7.1 — 2026-11-25
- Publish through OIDC trusted publishing with PEP 740 attestations (the PyPI
  publisher entry was added on 2026-11-25); the API token is no longer used.

## 0.7.0 — 2026-11-25
- `--stream` / `--chunk`: score a file too large to hold. Only the window stays in
  memory; chunks are scored and findings unioned per source with points taking the
  maximum. Measured on 500,000 lines, window 600 s: **34 MB / 3.6 s** versus
  **492 MB / 11.9 s** in batch mode.
- `logread.iter_rows` and `count_lines` so nothing needs to materialise the file.
- `rows_in_window` in the output, so the operator can see what the window held.
- Stated limit: chunk boundaries can lose a cross-chunk correlation; the window is
  the unit of correctness.
- 5 new tests; 90 total.

## 0.6.0 — 2026-11-25
- `--baseline FILE`: per-path history (EWMA of requests and distinct sources) with
  path templating, so a scan spread across many addresses is visible at the
  endpoint that is being walked. Reported per path, never per address; a window
  that trips the baseline is not folded into the history; a cold path is not an
  alarm. Anomalies are also written to the ledger (`kind=path_anomaly`).
- `--baseline-factor` (3x), `--baseline-floor` (10 sources), `--no-baseline-update`.
- 10 new tests (templating, cold start, burst after warm-up, no poisoning, atomic
  write, end-to-end through `watch`, ledger record); 85 total.

## 0.5.0 — 2026-11-25
- `key_across_addresses`: one credential used from 3+ addresses **and** 5+ rejected
  requests is one actor, not eight innocent ones. 3 points, 6 when 6+ addresses or
  20+ rejections. A shared *working* key across egress addresses stays low, so the
  rule cannot punish normal infrastructure. This closes the evasion that beat
  every per-address rule (measured: 0/16 before, 16/16 after).
- Corpus grows to 360 benign / 80 attack sessions with two new families
  (`shared_egress_key`, `key_rotator`); held-out seed reproduces the numbers.
- `key_clusters` is reported in the JSON output.
- 75 tests.

## 0.4.0 — 2026-11-25
- Deny list lifecycle: merge with the file on disk (a quiet run no longer lifts
  an unexpired block), drop expired entries, atomic replace, `--deny-max` refuses
  instead of writing a list that costs nginx throughput, `--reload-cmd` runs only
  after a good write and reports its exit status.
- Fail-closed: a corrupt or malformed canary registry exits **4** instead of
  reporting "not planted"; a missing or unparsable log exits **3** instead of 0;
  torn lines are counted (`skipped_lines`).
- `packaging/`: systemd unit + timer, logrotate; `docs/OPERATIONS.md` with exit
  codes, sizing and measured throughput.
- Perf, measured: 100k lines on one path with **one** key 658 s -> **1.20 s**;
  300k lines 5.6 s analyse, 303 MB.
- 69 tests.

## 0.3.0 — 2026-11-25
- `--state` / `--state-ttl`: a cron no longer repeats the same alert every
  minute; escalation is new again, the file is pruned and replaced atomically.
- `X-Forwarded-For` is trusted only from `--trusted-proxy` (CIDR, repeatable);
  a header from an unlisted peer is ignored and recorded as `xff_ignored`.
- `.gz` logs are read directly (rotation needs no unpacking step).
- Quadratic window scans removed: `auth_failure_streak` and `path_burst` use a
  sliding counter; 100k requests from one address now cost 1.19 s.
- `path_burst` (40 paths/min, status-independent, search bots excluded) catches
  the 770-request all-301 scanner on this server's log that scored 1 point.
- Deny gate: volume rules alert but never deny (CDN/NAT); `--deny-unsafe` opts in.
- `tools/bench.py` and a held-out corpus (seed 771122) with identical numbers.
- Depends on `gama-mandate >= 0.43`; 0.44+ contains the linear window scan and is
  recommended (a hard >=0.44 pin made CI fail for ~15 minutes on PyPI CDN lag).
- 60 tests.

## 0.2.0 — 2026-11-25
- Measured false positives: 300 benign sessions -> 0 flagged at any level; 60
  attacks -> 45 high, 60 >= medium. `docs/FALSE_POSITIVES.md` carries the method.
- `tool_switch` 3 -> 2: alone it flagged 50/300 benign sessions (a developer
  switching from a browser to curl).
- Document rules now need corroboration: `docs_link_follow` and
  `spec_derived_novel_path` are suppressed unless the same address also produced
  a 401/403 in the window, or a canary fired.
- One document unlocks one path; a failed document fetch unlocks none.
- `logread`: nginx/Apache combined parser, timezone-aware, `--format auto`.
- `auth_failure_streak` (5+ rejects in 60 s) and `wide_probe` (25+ 4xx paths).
- `--deny-map` / `--deny-json`: nginx lines plus JSON with per-entry expiry;
  loopback, RFC1918, link-local and documentation ranges are never denied.
- `tools/gen_corpus.py` (seeded) and `tools/measure.py` reproduce every number.
- 32 tests.

## 0.1.1 — 2026-11-25
- Percent-encoded values are decoded before canary matching (`%5F` no longer
  slips past a token).
- Tags publish through the `PYPI_API_TOKEN` secret; OIDC stays optional.

## 0.1.0 — 2026-11-25
- First release: planted canaries (registry keeps only SHA-256), spec-derived
  novel paths, base behavioural rules from `mandate.agentwatch`, alerts written
  into the mandate hash chain as `control/alert`.
- 14 tests replaying the reported Nov 2026 sequence.