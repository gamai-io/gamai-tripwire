# One day of real traffic, and what the address column hides

Measured on this site's own nginx log: **28–29 November 2026**, 7,975 requests, one file, no synthetic
sessions. Run:

```bash
python3 -m tripwire watch --log access_20261128_29.log --format auto \
  --min-level low --window 200000 --now file --trusted-proxy 127.0.0.1
```

| result | value |
|---|---|
| requests | 7,975 |
| client addresses after XFF resolution | 1,251 |
| sessions at **high** | 9 |
| sessions at **medium** | 4 |
| sessions at **low** | 1,238 - of which **1,231 have zero points and no finding** and **7 carry one weak rule** |
| deny entries | **1** (credential-failure evidence) |
| deny skipped | 1,250 (behaviour alone never denies) |

What the high and medium sessions actually were: `velocity`, `path_burst`, `wide_probe` and
`low_and_slow_scan` on 45–344 requests each, all answered 4xx — header-less scanners asking for
`/.env`, `/wp-login.php` and friends. One session carried `auth_failure_streak` (229 requests, repeated
rejected auth) and is the only address the tool was willing to deny.

## The finding that matters more than the counts

**Behind a tunnel, the address column is useless.** `cloudflared` proxies every request, so nginx saw
**127.0.0.1** for the whole site: one bucket of 6,669 requests, 19 rules firing on it, and a deny list
that would have blocked the tunnel instead of the attacker. The real client address sat in a suffix the
combined format does not define:

```
127.0.0.1 - - [29/Nov/2026:09:13:00 +0100] "GET / HTTP/1.1" 200 22268 "-" "Uptime-Kuma/1.23.17" cf="203.0.113.10" xff="203.0.113.10"
```

0.9.2 reads `xff="…"`/`cf="…"` from that suffix and `--trusted-proxy 127.0.0.1` resolves the client.
The same log then splits into 1,251 addresses and the scanners separate from the monitoring. Eight rows
carried an `X-Forwarded-For` from a peer that is **not** a trusted proxy; those are ignored and counted in
`xff_ignored`, because an untrusted header is a way to get somebody else blocked.

## What this does not show

- **No ground truth.** These are real requests, so "high" means "behaves like a scanner", not "was an
  attacker". Seven addresses scanned paths that only a scanner asks for; we did not investigate further.
- **One day, one site.** A marketing site with no login is not an ERP. The benign side of the corpus is
  synthetic because a real benign sample needs a real application's traffic, which we do not have here.
- **Cloudflare sees more.** nginx only sees what reached it; blocked requests never appear, so any rate
  over this file is a rate over *delivered* traffic.

The numbers above are a dated observation and are not in `tools/reproduce_numbers.py`: the log is this
server's, not the repository's. The rule weights and the corroboration logic behind them are tested in
`tests/test_volume.py`, `tests/test_canary.py`, `tests/test_detect.py` and `tests/test_xff.py`.
