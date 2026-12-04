> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# WAF Fingerprinting Deep Dive

## When to consult

- Requests die in a pattern suggesting a WAF (403/406/429 block page, connection resets, silent challenge JS) and you must identify WHICH layer blocks before selecting bypass channels.
- You need the systematic method: baseline -> probe families -> behavior classification -> probability-weighted pass verdicts -> channel switching.
- 知识库/waf-bypass.md gave technique lists; this module is the measurement discipline behind them.

## Deep dive

### 1. Distinguish the blocker: WAF vs app vs CDN vs CSP

```
same payload path blocked at network reset  -> edge/WAF network mode
blocked with vendor block page             -> WAF app mode (page = fingerprint)
blocked with app's own error (403 JSON)     -> APP-level validation (WAF bypass won't help)
browser executes but request dies           -> client-side CSP/Sanitize (see csp module)
challenge round-trip (JS/cookie)            -> bot management layer
```

The FIRST question is never "which vendor" but "which TIER" - tier decides the bypass family.

### 2. Baseline discipline

1. Record N benign request/response pairs (status, full headers, body length, timing) across paths.
2. Compute per-path variance; anything outside 2-sigma on later tests is a SIGNAL, not noise.
3. Re-baseline after any block (some WAFs taint source IP/session reputation - a "sudden everything-blocks" is reputation, not payload detection).

### 3. Probe families (and what each discriminates)

| Family | Probe class | Discriminates |
|---|---|---|
| F1 signature strings | `<script>`, `union select`, `/etc/passwd` | regex/signature engine present |
| F2 encoding variants | urlencoded, double-encode, unicode, mixed case | decoder depth of WAF vs app |
| F3 protocol oddities | header folding, tab separators, HPP, chunked | parser divergences WAF vs origin |
| F4 context variants | payload in path vs query vs body vs cookie vs JSON key | inspection COVERAGE of locations |
| F5 semantic polyglots | OGNL/template/EL fragments | rule-set breadth beyond F1 |
| F6 benign-but-suspicious | long random string, many params | false-positive sensitivity (rate limit guards) |

Fire families in order F6 -> F1 -> F2 -> F3 -> F4: cheap false-positive map first, then engine presence, then decoder behavior, then coverage gaps.

### 4. Response behavior classification

| Behavior | Likely tier/vendor class (generic) |
|---|---|
| HTML block page w/ reference ID | commercial WAF, app mode |
| 403 + specific headers (`x-waf-*`, `x-blocked-by`-shaped) | self-identifying WAF |
| 406/418 | rule-tuning-prone engines |
| TCP RST / TLS alert mid-request | network-mode IPS |
| 429 escalating windows | rate-limit layer (not content WAF) |
| JS challenge / cookie set then pass | bot management |
| silent 200 with stripped/mangled payload | TRANSPARENT-MODE WAF rewriting (most dangerous to miss) |

### 5. Probabilistic pass statistics

Bypasses are stochastic under ML/anomaly WAFs. Measure pass RATE, not pass/fail:

```
variant set V = {v1..v20} of one payload (encodings, case, whitespace, comment-splitting)
fire each variant K=3 times interleaved with benign controls
pass_rate(v) = successes / 3
choose: any v with pass_rate >= 2/3  -> candidate channel
verify: full exploit chain ONCE through the channel (not 20 times)
```

Benign interleaving controls for reputation taint and rate-limit confounds. Keep total volume inside rate-limit discipline (references/strategy/rate-limit-and-ban-discipline.md).

### 6. TLS fingerprint and channel switching

- Client TLS fingerprint (cipher/extension order) is itself filtered by bot managers: a python default fingerprint gets challenged while the same request from a browser-shaped stack passes. Matching the SITE'S OWN frontend stack (same TLS profile) is often the whole bypass.
- Channel-switch ladder (ordered by cost):
  1. HTTP version: h1 -> h2 -> h3 (each translation drops inspection features; see http2 module).
  2. Transfer shape: chunked, multipart, JSON vs form (F4 coverage gaps).
  3. Path shape: path params, encoded slashes, suffix aliases.
  4. Origin-direct: find origin IP (historical DNS, passive sources) bypassing CDN WAF entirely - then origin hardening (allowlist-only origin) decides persistence.
  5. Alternative entry: mobile API hosts, legacy subdomains, internal mirrors - often less-protected inspection paths to the SAME backend.

### 7. Fingerprint ethics/footprint

Probe families are tuned to be benign-but-detectable strings; never use actually-destructive payloads for fingerprinting. Volume budget: one family batch per site visit; record results in the task notes so sibling windows don't re-measure (per dedup strategy files).

## Decision table

| Observation | Verdict | Next |
|---|---|---|
| vendor block page | app-mode WAF identified | F2/F3 decoder+parser divergences |
| reset, no page | network mode | TLS/channel switch ladder |
| payload arrives mangled at app | transparent rewrite | detect via app-side echo; route via channels that skip rewrite |
| only some locations blocked | coverage gap (F4) | move payload to un-inspected location |
| pass_rate 1/3 random | anomaly scoring | benign-warming + payload splitting |
| origin IP found, direct hit | WAF bypassed structurally | re-test target chain at origin |

## Pitfalls

- Confusing rate limiting with content filtering: payload complexity is irrelevant to 429s; fix pacing first or all conclusions corrupt.
- Fingerprinting ONCE early, then trusting it after mid-session reputation taints - re-baseline when behavior shifts.
- Choosing a "clever" bypass that mangles the payload so the APP no longer parses it either - the pass must carry a WORKING chain, endpoint to endpoint.
- Skipping F6 false-positive mapping: without it you cannot tell detection from random erroring.

## See also

- 知识库/waf-bypass.md (technique catalog)
- references/strategy/waf-evasion-strategy.md (layer strategy), references/strategy/tool-fingerprint-hygiene.md
- references/experts/http2-protocol-attacks.md, references/experts/http-request-smuggling-expert.md (channel classes)
- references/experts/csp-evaluation.md (client-side vs server-side blocker triage)
