> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# Session-Management Attacks Deep Dive

## When to consult

- You hold two or more identities (or can register repeatedly) and observe how session identifiers are issued, transported, and retired.
- Symptoms: session cookie value changes (or does not) at privilege boundaries; an API accepts BOTH cookie and header auth; logout does not kill other tabs/devices.
- 知识库/authbypass-test.md matched "session" lines but you need lifecycle mechanics to decide the report.

## Deep dive

### 1. Session lifecycle state machine

```
issued --use--> authenticated --elevate--> privileged --expire/ logout--> dead
   |                 |                    |
   +- fixation       +- prediction        +- attribute inheritance
   +- pre-auth id    +- renewal gap       +- zombie revival (re-auth via token)
```

Each transition is a bug slot. Most findings are transition bugs, not generation bugs.

### 2. Fixation

Mechanism: the server accepts a session ID chosen by the attacker. Two shapes:

- Pre-auth ID honored: server keeps the same session ID across anonymous -> authenticated transition. Attacker plants ID (subdomain cookie injection, URL parameter sessions, sibling-path cookie scope), victim logs in, attacker's known ID becomes privileged.
- Login flows that accept session IDs from GET/POST: any referer/link vector plants them.

Detection: capture your anonymous session ID, log in, compare. If unchanged AND the old ID works from a clean browser context, fixation confirmed.

### 3. Prediction / generation weakness

Modern servers use 128-bit CSPRNG - prediction is dead in the general case. Real-world "prediction" is usually STRUCTURAL:

| Pattern | Example shape | Predictable? |
|---|---|---|
| Sequential int/long | 100234, 100235 | Trivially enumerable |
| Timestamp-anchored | hex(epoch) + 4 hex chars | Brute 65k per second-window |
| Username-derived hash | md5(user + static salt) | Offline computable |
| UUIDv1 | time-based MAC-embedded | Partial (time part) |
| UUIDv4 | random 122 bits | No (see idor-at-scale.md for enumerate-via-API instead) |

### 4. Dual-track sessions (cookie + header/token coexistence)

The classic modern bug: a web app migrated to a JS frontend that keeps the legacy cookie session AND adds `Authorization: Bearer` or a custom header. Failure modes:

1. Logout revokes ONE track. The bearer token or the cookie keeps working (zombie session).
2. Revocation lists checked in one track only (middleware asymmetry).
3. Session ID from cookie is accepted in the header or query (`?sessionid=` fallback for old clients) - token leaks into logs/referer.
4. Tracks carry DIFFERENT privilege: one derives from a full login, other from a partial (SMS-verified) step - swapping tracks bypasses step-up auth.
5. CSRF protections apply to cookie track only; the header track is exempt - but if the header value is readable by JS from a page-controlled storage, a same-origin XSS converts exempt track into a cross-site write primitive.

### 5. Attribute inheritance defects

When a session is REUSED across roles/tenants/steps, attributes are inherited instead of re-evaluated:

- `is_admin` computed at issue time, never at request time; demotion requires full logout to take effect.
- Tenant switch endpoint changes routing data but keeps the original tenant-scoped permissions in the session blob (cross-tenant carryover).
- "Remember me" token regenerates a FULL-privilege session without re-checking account state (disabled/MFA-enabled accounts resurrect).
- Impersonation/CSRF-token fields inherited by child sessions spawned by SSO.

### 6. Cookie property mechanics (why flags matter, mechanically)

- `HttpOnly` absent: XSS reads session -> session theft chain (pair with xss module).
- `Secure` absent: cookie travels over http on any network path; on shared-redirect topologies the first http hop leaks it.
- `Path`/`Domain` over-broad: session visible to sibling untrusted app on same parent domain -> session sharing across trust boundaries (classic forum + admin split).
- `SameSite` interplay: Lax-by-default browsers changed CSRF economics; explicit `SameSite=None` without `Secure` is rejected - observe which fallback the app lands on.

## Decision table

| Symptom | Action |
|---|---|
| Session ID unchanged across login | Plant-ID test from clean context; if old ID works -> fixation report |
| Logout then replay of old token works | Zombie session; check both tracks; report with minimal-harm replay proof |
| Cookie accepted as URL param | Fingerprint logs/referer path; downgrade to medium unless theft shown |
| Two identities, same session blob shape | Diff attributes tenant/role fields; test cross-identity replay |
| Session token = md5(username) shape | Offline reproduction; then live confirm only (one request) |

## Pitfalls

- Testing fixation by refreshing your OWN browser keeps browser cache noise in play; use two clean contexts.
- Confusing "session not rotated on login" (defense gap, usually not reportable alone) with confirmed fixation (attacker-issued ID honored - reportable).
- Dual-track bugs where the second track is a deliberately long-lived API key: verify revocation semantics before calling it a flaw.
- Attribute-inheritance claims need a DEMOTED account test (change role, re-request with old session); without that the report is speculation.

## See also

- 知识库/authbypass-test.md (type layer), 知识库/csrf-test.md (same-site write economics)
- references/experts/idor-at-scale.md (identifier predictability overlap)
- references/experts/oauth2-deep-dive.md (token-track revocation semantics)
- rules/vuln-report-format.md (when a session bug crosses the reporting bar)
