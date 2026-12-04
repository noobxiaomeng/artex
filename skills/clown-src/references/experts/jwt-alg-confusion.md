> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# JWT Algorithm-Confusion Deep Dive

## When to consult

- A bearer token in play is a JWT (three dot-separated base64url segments) and you need to attack the header/verification logic, not brute the secret.
- You can read the public key (JWKS endpoint, TLS certificate, config leak) and the verifier might accept a different algorithm than the signer uses.
- 知识库/oauth-jwt-test.md gave you the payloads; here you decide which confusion class applies and how to DISPROVE it cleanly.

## Deep dive

### 1. Root mechanism

Verification has two independent inputs: the `alg` the verifier ENFORCES and the `alg` the header CLAIMS. Bugs arise when code paths merge them:

```
verify(token):
    header = decode(part1)
    if config.requires_alg:        # secure path
        assert header.alg == config.requires_alg
    key = resolve_key(header)      # kid / jwk / embedded
    return crypto.verify(header.alg, key, part2, part3)   # header-controlled!
```

Any library call where the FIRST argument family is attacker-controlled (`jwt.decode(token, key, algorithms=[header.alg])` shape) is exploitable whenever key resolution can be influenced.

### 2. Variant matrix

| Variant | Mechanism | Precondition | Signature check result |
|---|---|---|---|
| `alg: none` | Verifier accepts unsigned tokens | Library config permits none / legacy `verify(aud, iss)` API | Accepts `header.payload.` |
| RS256 -> HS256 crossover | Public key bytes reused as HMAC secret | Verifier derives algo from header; accepts HMAC family | Sign with pubkey PEM as secret |
| kid path traversal | `kid` used to build key file path | Verifier loads key by filename from kid | Point kid at a known file (`/dev/null`, empty static asset) -> HS with empty secret |
| kid SQL injection | `kid` interpolated into lookup query | Verifier stores keys in DB | Inject to control returned key material |
| jwk header injection | Verifier trusts embedded `jwk`/`jku` in header | Library feature enabled (x5u/jku fetch) | Sign with your own key |
| algorithm family downgrade (RS256->RS128 or PS) | Weak parameter allowed | No algorithm allowlist | Forged signature feasible |

### 3. Decision flow (find the exploitable branch)

```
JWT found
  |- alg?  none            -> send "alg":"none", empty sig          [1 req]
  |- asym (RS*/PS*/ES*)    -> can you obtain pubkey? (jwks.json / TLS cert / config)
  |     |- yes -> HS256 resign with pubkey bytes                    [1 req]
  |     |- no  -> inspect header: kid? jwk? jku? x5u?              [fingerprint]
  |                |- kid -> traversal to predictable-content file -> HS empty/static secret
  |                |- jwk/jku -> self-signed key injection
  |- sym (HS*)             -> weak-secret brute (jwt_tool -C / hashcat -m 16500)
  |- edDSA / ES256K        -> rare; check for nonce reuse / key confusion between families
```

### 4. Negation method (how to prove NOT vulnerable)

For each class, one clean negative:

- none: token with `alg:none` and empty third segment returns 401 AND a tampered-payload token with valid-shape HS256 also returns 401 (verifier rejects on signature, not shape).
- crossover: HS256-signed-with-pubkey token returns 401 while original RS256 token still passes (server healthy, algorithm pinned).
- kid: kid values of `../../../../dev/null` and random string produce IDENTICAL error timing/class only if kid never reaches filesystem; divergent responses (missing file vs no such key) leak reachability.
- Record the negative in notes; it prevents re-testing the same class on sibling endpoints of the same gateway (gateways share verifier config; app servers may not).

### 5. Beyond the signature: claim-level confusions

- `exp` absent + no server default -> permanent token.
- `alg` fine but `iss`/`aud` unchecked across multi-tenant issuer -> token from tenant A accepted by tenant B (same signing key for all tenants is the enabler).
- Two token species (access vs reset-password) sharing a key and differing only in a claim the receiver never checks -> privilege swap.

## Decision table

| Symptom | Action |
|---|---|
| `none` token accepted | Immediate forge; check role/uid claims; report per rules/vuln-report-format |
| HS256-with-pubkey accepted | Confirm with second endpoint; avoid claim changes beyond minimum proof |
| jwks.json readable + HS rejected | Try kid traversal with empty-content file targets |
| Weird error on tampered kid | Distinguish DB error vs file error; only file error supports traversal variant |
| 401 on everything, opaque error | Move to claim-level confusion; algorithm surface closed |

## Pitfalls

- Double-base64 bug: PEM keys must be signed as RAW bytes, not the base64 text; signing the wrong form produces false negatives.
- Confusing "alg not in allowlist" rejection with "signature invalid" rejection; only the former proves pinning.
- Library version nuances: some libs verify THEN check alg allowlist (leaving narrow downgrade windows), some check first. Response is identical - do not infer order from one request.
- Never report brute-forced weak secret without demonstrating the forged token accepted in production (key-verification gate in rules/vuln-report-format.md).

## See also

- 知识库/oauth-jwt-test.md (tool commands: jwt_tool, hashcat modes)
- references/experts/oauth2-deep-dive.md (token exchange and audience confusion)
- rules/vuln-report-format.md (credential/key gate before reporting forged tokens)
- references/strategy/evidence-chain-policy.md
