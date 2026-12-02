# Honeytokens: the one signal that does not need a baseline

The UK NCSC recommends decoys to catch and slow agentic attackers, and Switzerland lists the same idea
under behaviour to watch. A planted token is decisive because **no legitimate client ever sends one** —
unlike velocity or volume, it needs no baseline, no tuning and no history. This is the deployment
checklist; it takes about twenty minutes on a running site.

## 1. Generate

```bash
python3 -m tripwire canary generate --count 5 --registry canaries.json
# prints each token once (e.g. "tw_CiQz…"); the registry stores only their sha256 and ids
```

Do not paste the tokens into a chat, a ticket or an email. The registry (`canaries.json`) holds hashes
and metadata; the plaintext is printed once, to the terminal.

## 2. Plant where only a scraper would look

| location | example | why it works |
|---|---|---|
| a decoy document in the web root | `/docs/internal-api.md` containing `API key: tw_live_…` | a human reads the page; a scraper follows every link and copies every string |
| an old, "deprecated" endpoint | `/api/v1/legacy/config` returning the token in JSON | nothing links to it, so any request is suspicious by construction |
| a robots-disallowed path | `/private/notes.txt` | crawlers that ignore `robots.txt` take the bait |
| an API spec served for agents | `/openapi.json` with an example token | agents parse specs to find paths; the spec is the trap |

```bash
python3 -m tripwire canary generate --count 1 --registry canaries.json \
  --plant-dir /var/www/decoy
# --plant-dir writes one decoy document per token; note the path in the site's own docs
```

## The token must travel where the log can see it

This is the failure that makes a canary look dead: `parse_combined` reads the request line, so a token in
the **query string** (`?key=tw_...`) or in **basic auth** (`curl -u tw_...:`) arrives in `path` / `auth`,
and the rule fires. A token sent only as `Authorization: Bearer ...` never reaches a combined-format log -
the header is not recorded - and the canary scores nothing.

Measured on the identical request: header -> no finding; `?key=` -> `canary_used` (critical, 10 points);
`curl -u` -> `canary_used`. If your ingress writes headers or bodies (JSONL collector, Envoy access log
with headers), a header token works; otherwise plant the query form, which is what the shipped decoy
document teaches.

## 3. Watch and verify

```bash
# the scanner reads the access log and reports canary_used as a critical finding
python3 -m tripwire watch --log /var/log/nginx/access.log --registry canaries.json

# is a string one of our planted tokens? exit 0 = yes, 1 = no (the token is never printed back)
python3 -m tripwire check --token "$TOKEN" --registry canaries.json
# {"canaries": ["ab078b1daf7d"], "planted": true}
```

`canary_used` carries **10 points and is critical on its own**: it is the only rule that can deny
without corroboration (`detect.deny_evidence` allows identity evidence only).

## 4. What not to do

- **Do not plant real credentials.** A token that would work somewhere else is a liability; ours are
  deliberately useless strings.
- **Do not plant inside the app's own config.** A misconfigured deploy could ship it to a client.
- **Do not expect coverage.** A canary catches clients that read the page it lives on. An attacker who
  only touches the documented API never sees it, which is why the behaviour rules still matter.
- **Rotate after a hit.** Once used, a token is burned: regenerate the set, re-plant, and check the
  reason the token was reachable (usually an index page listing the decoy).

## 5. What the numbers say

Behaviour-only detection in this repository flags **64 of 80** attack sessions at the high tier and
**0 of 360** benign sessions (`docs/FALSE_POSITIVES.md`, held-out seed `771122`). That is good, but it
needs a window of activity. A canary fires on the **first** request, which is why it is weighted higher
than any behavioural rule.
