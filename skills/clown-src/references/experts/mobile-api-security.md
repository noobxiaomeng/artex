> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# Mobile-API Security Deep Dive

## When to consult

- The target's app talks to an API whose traffic is obfuscated by client-side protections (TLS pinning, request signing, device attestation) and you must decide which protection is doing the real work.
- You are reproducing the app's signing/encryption in a plain HTTP client, or assessing whether device-fingerprint trust actually binds to identity.

## Deep dive

### 1. The protection stack (which layer carries the security)

```
TLS (transport)                 -> privacy, not auth logic
  + certificate pinning         -> blocks MITM proxies (observer resistance)
  + request signing (HMAC/sig header) -> replay integrity, client-identity CLAIM
  + payload encryption (AES layer)     -> observer resistance at body level
  + device fingerprint / attestation  -> "this device is trusted" claim
  + session token                -> actual identity
```

Key law: everything above the session token protects the CHANNEL, not the AUTHORITY. Any of them can fall without breaking auth; auth falls only when a token check trusts a weaker layer. Bugs are usually misplaced trust: the API treats "valid signature" as "authorized user".

### 2. Certificate-pinning bypass surface (engineering map)

| Pin location | Bypass route | Notes |
|---|---|---|
| OkHttp/Network Security Config | runtime hooks (unpinning modules), config edit + repack | standard mobile-instrumented flows |
| Native library pin | hook the native TLS calls; patch lib | harder; check who validates |
| Secondary-pinning in WebView | bridge-level hooks | pin may apply only to webview traffic |
| Remote-config pin list | config endpoint returns pins -> tamper config | classic soft spot |
| Certificate TRANSPARENCY pin | less common | treat as pin variant |

Bypassing pinning is OBSERVER access: you gain the ability to read/modify YOUR OWN device's traffic. It is instrumentation, not a vulnerability - the finding only exists if the API misbehaves once observed. GUI/instrumentation tasks route to the boss per ddddocr skill.

### 3. Signature-algorithm recovery (frontend reimplementation)

Goal: reproduce the app's request signing in plain HTTP (so the API can be driven without the app).

```
1. LOCATE the sign step: interceptor layer (network lib), or native, or JS bridge
2. EXTRACT inputs: sorted params? timestamp? nonce? device id? session token?
3. EXTRACT key material: hardcoded key (decompile), key-fetched-at-startup (fetch endpoint), derived (device-bound?)
4. EXTRACT algorithm: HMAC family? asymmetric? custom mixing?
5. REIMPLEMENT: independent client producing identical signatures (verify on a canary endpoint)
6. PORTABILITY test: does the signature validate from a DIFFERENT device/IP? If yes,
   the signature is a transport ritual, not a device proof.
```

Where it becomes a VULN class:
- key hardcoded + same key across all installs -> signature forgeable by anyone (protection collapse).
- nonce not enforced server-side -> replay window despite signing.
- signature covers GET query but body signed with different/absent scheme -> partial-coverage replay.

### 4. Device-fingerprint trust defects

| Defect | Mechanism | Exploit shape |
|---|---|---|
| Fingerprint client-supplied | app computes id, API trusts header | arbitrary device spoof |
| Fingerprint = trust elevation | "known device" skips step-up/MFA | replay stolen fingerprint string |
| Fingerprint bound to token at issue only | demotion/revocation not propagated | zombie trust |
| Attestation verified at LOGIN only | post-login API never re-checks | token used from anywhere |
| Reset cost asymmetry | wipe+reinstall yields fresh fingerprint | limit abuse, risk-control bypass |

Test each: fingerprint header tamper (API accepts arbitrary?), cross-device token replay, post-demote replay.

### 5. API-behavior asymmetries unique to mobile surfaces

- Web endpoint has CSRF/session semantics; mobile endpoint is often cookie-free BUT accepts the web cookie if sent - dual-track bugs (session-management-attacks.md).
- Version skew: old app versions against current API - legacy accepted signatures/formats, deprecated unauthenticated endpoints kept alive.
- Release channels: internal/beta hosts with relaxed checks; the SAME backend serving both.
- Client-enforced limits: "3 SMS per day" enforced in app only; API unlimited (cost-type abuse).
- Response encryption without integrity: tamper ciphertext, observe error differentials (padding-oracle-shaped).

### 6. Report translation

Findings map to standard classes: auth bypass (token/fingerprint trust collapse), IDOR, replay windows, hardcoded keys (credential finding - only after key-verification gate per rules/vuln-report-format.md). "Pinning bypassed" alone is NOT a finding; it is access.

## Decision table

| Observation | Action |
|---|---|
| pinning blocks observation | instrument own device (per GUI handoff rule) - not a report |
| signature portable across devices | record as ritual, not proof; test what it gates |
| hardcoded sign key found | forge canary request; report per credential gate |
| fingerprint header accepted arbitrary | device-trust collapse; combine with step-up bypass |
| old app version talks to API | diff checks between versions; hunt version-gated auth |

## Pitfalls

- Over-investing in native RE when the API also serves web/other clients with weaker protections; always diff surfaces first.
- Reporting instrumented-device behavior (Frida-visible, repack-required) as remotely exploitable - state the trust collapse in terms of a REMOTE attacker (e.g., forged signature from any machine).
- Treating payload encryption as auth: decrypting traffic reveals nothing about authorization gaps; the audit target is the API's checks.
- Ignoring timestamp windows: signed requests valid forever = replay finding hiding behind signing.

## See also

- 知识库/js-reverse-guide.md (client-side algorithm recovery methods)
- references/experts/session-management-attacks.md (dual-track, zombie trust)
- references/experts/waf-fingerprinting.md (client-fingerprint filtering of API traffic)
- references/scene/ride-hailing-h5apk.md (app+H5 dual-surface shapes)
- rules/vuln-report-format.md (credential-gate before key findings), ddddocr skill (instrumentation handoff)
