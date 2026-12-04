> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# HTTP Request-Smuggling Expert Deep Dive

## When to consult

- A reverse proxy / CDN / WAF / load balancer sits in front of an origin and you suspect the two layers disagree about where a request ends.
- You need to distinguish "parsing difference detected" (usually not reportable) from an exploitable chain (queue poisoning, cache poisoning, auth bypass).
- 知识库/http-smuggling-test.md gave payloads; this module gives the combination matrix and differential-fingerprint method.

## Deep dive

### 1. The core disagreement

HTTP/1.1 offers two framing mechanisms: `Content-Length` (CL) and `Transfer-Encoding: chunked` (TE). RFC says TE wins when both appear. Bugs appear when:

- One layer strips/re-writes a header the other honors.
- One layer mis-parses malformed TE values (`Transfer-Encoding: chunked` with obfuscation: `chunked\n`, extra spaces, `xchunked`, duplicated header).
- A layer supports a header the other ignores (`Transfer-Encoding: identity`, TE in a different casing/position than the parser expects).

### 2. Combination matrix

| # | Front-end framing | Back-end framing | Class | Effect |
|---|---|---|---|---|
| 1 | CL | TE | CL.TE | back-end reads leftover bytes as next request start |
| 2 | TE | CL | TE.CL | back-end buffers poison into next victim request |
| 3 | TE | TE (desync on obfuscation) | TE.TE | front-end/back-end disagree on chunk termination |
| 4 | CL | CL (length disagreement via dup headers / HPP) | CL.CL | rare; proxy-trust differences |
| 5 | h2 front / h1 back (content-length rebuilt) | - | h2-desync | h2-only headers (no folding) smuggle into h1 stream |
| 6 | h2c upgrade passthrough | raw h2 to origin | h2c smuggling | CONNECT-style tunnel, bypasses proxy ACLs |

### 3. Differential fingerprinting (safe, no victims)

Before any attack, fingerprint with TIME-based self-probes:

```
benign:   POST /x  CL: 6  body=0\r\n\r\n0        (normal, both agree)
probe A:  CL:6 + TE:chunked, body crafted so back-end WAITs for more
   -> if response takes ~backend timeout -> back-end honors TE (front CL) -> CL.TE
probe B:  TE:chunked both sides but second chunk never terminates
   -> timeout pattern differs -> TE.TE candidate
```

Rules: run each probe twice (cache/randomness), keep timeout windows distinct from normal latency, use YOUR OWN session if auth needed. Detection via timing avoids poisoning real users - the safe path.

### 4. Exploitation chains (when to escalate)

| Chain | Mechanism | Prerequisite |
|---|---|---|
| Queue poisoning | smuggled prefix lands on NEXT victim request (their auth on your injected path) | shared front-to-back connection reuse |
| Cache poisoning via smuggled response | victim request gets YOUR response stored under THEIR cache key | cache in front, key on victim URL |
| Auth bypass | smuggled internal request inherits front-end-injected headers (X-Internal, auth strips) | header-injection by proxy |
| WAF bypass | front-end sees innocuous request; smuggled bytes carry the payload | WAF parses differently than origin |
| Redirect-to-internal / open-proxy | h2c upgrade tunnels arbitrary bytes | upgrade accepted and proxied |

Escalate ONLY when timing proved desync; blind payload spraying hits real users (response-queue capture) - in authorized SRC this must stay controlled: target your own second session where possible (e.g., poison queue right before YOUR next request from another connection).

### 5. h2-specific desync surface

- h2 has no CL ambiguity; desync appears at translation: h2 `content-length` vs DATA frames mismatch, trailers mishandled, header names/values unfolded into h1 with embedded CRLF (invalid in h2, possible after translation bugs).
- CRLF injection via h2 header VALUES that the translator does not sanitize -> classic h1 TE injection at origin.
- h2c: `Upgrade: h2c` + `Connection: Upgrade` accepted end-to-end turns proxy into a tunnel; internal-only paths become reachable.

### 6. Confirming impact minimally

1. Prove desync with timing (zero impact).
2. Prove prefix control: smuggle `GET /your-own-marker` and observe marker request in your own access log / canary endpoint.
3. Only then demonstrate one chain step (e.g., queue poisoning where the "victim" is your second connection).
4. Report chain class + reproduction; raw desync without chain = usually non-reportable (type-layer note in 知识库/http-smuggling-test.md).

## Decision table

| Observation | Interpretation | Action |
|---|---|---|
| Probe A hangs to timeout | CL.TE candidate | repeat; then prefix-control test |
| Probe B hangs only with obfuscated TE | TE.TE | map which obfuscation survives front-end |
| Marker request reached origin | prefix confirmed | pick chain; prefer own-session demo |
| 400 from front, request reached back | header pass-through asymmetry | craft within accepted syntax |
| h2 site, h1 origin (ALPN mismatch guess) | translation layer | test h2 CL vs DATA, trailer abuse |
| No timing signal | no desync evidence | stop; do not blind-spray |

## Pitfalls

- False positive from CDN health checks interleaving; run controls between probes.
- Forgetting connection reuse: desync only bites when front-to-back connections are pooled; some stacks open per-request connections (smuggling dead).
- Payloads copying tool defaults that include victim-harming steps (response splitting toward other users) - rewrite to self-targeted markers.
- Reporting "smuggling detected" without chain impact - rejected at triage; chain is the finding.

## See also

- 知识库/http-smuggling-test.md, 知识库/http2-attacks-test.md (type layer)
- references/experts/http2-protocol-attacks.md (h2 surface detail)
- references/experts/cache-deception-poisoning-expert.md (poisoned-response chains)
- references/strategy/waf-evasion-strategy.md (smuggling as channel)
