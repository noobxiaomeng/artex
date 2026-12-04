> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# OAuth2 Full-Mechanics Deep Dive

## When to consult

- You are auditing an OAuth2 flow (login, API integration, social binding) and need to reason about which grant is deployed and where trust boundaries break.
- You saw a `redirect_uri`, `code`, `state`, or `access_token` parameter and need a systematic attack-surface map rather than a payload list.
- Type-layer checklist (知识库/oauth-jwt-test.md) matched, but you need to understand WHY a variant works before writing the report.

## Deep dive

### 1. Grant type matrix and per-grant failure modes

| Grant | Secret holder | Attack surface | Characteristic failure |
|---|---|---|---|
| Authorization Code (web) | Backend client secret | redirect_uri, code interception | Loose redirect matching, code leakage in referer/logs |
| Implicit | None (token in fragment) | Token exposed to JS, no refresh | Token theft via fragment, no sender-constraint |
| Password (ROPC) | Client + user creds | Credential proxying | Phishing-shaped; token scope = full user scope |
| Client Credentials | Client secret | Machine-to-machine | Secret leak turns one app into a tenant-wide key |
| Device Code | Device + user approval | Code polling, social engineering | Token returned to attacker-initiated device flow |
| Extension grants (JWT assertion, token exchange) | Varies | Assertion forging, audience confusion | Issuer/audience not validated |

Mechanism: every grant is a pipeline `resource owner -> authorization server -> client`. Bugs live where the pipeline passes values between parties who trust different properties of the value (e.g., backend trusts that `code` was issued for THIS redirect_uri; if the AS does not bind code to uri, the binding is client-side wishful thinking).

### 2. state and PKCE mechanics

- `state`: unguessable, session-bound nonce. Its ONLY job is binding the callback to the initiating session. Absence/reuse enables CSRF-style flows (login CSRF, silent victim-binding).
- `code_verifier` / `code_challenge` (PKCE): proof that the token requester is the same machine that started the flow. Even with exact-match `redirect_uri`, an intercepted code is useless without the verifier. Plain `challenge` method (`challenge = verifier`) is significantly weaker than S256 because some proxies/man-in-the-middle can read `verifier` and the challenge adds no binding.
- Secret-less public clients that skip PKCE behave functionally like implicit grant but with worse observability.

### 3. redirect_uri matching topology

The single highest-yield OAuth bug class. Behavior depends on where matching happens:

```
AS-side matcher          Client-side handler
   prefix match       +   any-origin callback page   -> open redirect -> code theft
   substring match    +   strict handler             -> path-confusion co-tenancy
   exact match        +   open redirect inside origin -> bounce chain steals code
   scheme not pinned  +   custom scheme app          -> another app claims the code
```

Test order: (1) open redirect on the client origin, (2) matcher weakness on the AS (path traversal, `//`, `@`, encoded slashes, suffix append), (3) scheme hijack for native flows. One weakness in either side is not enough; the exploit needs the other side to relay.

### 4. Token exchange surfaces

- Refresh token rotation: if old refresh tokens stay valid for a grace window AND are single-use-logged, replay detection exists but must be enforced server-side; check whether rotation is cosmetic.
- Scope escalation at refresh: does the AS re-issue with the ORIGINAL scope or the currently-authorized scope? Drift here yields silent privilege growth.
- Token audience confusion: access token accepted by API B though issued for API A. Probe by replaying a token from one backend onto another path tree; a 2xx means the resource server validates signature only, not `aud`.
- ID token used as API credential (or vice versa): two token families sharing one signature key with no `typ`/`aud` enforcement.

### 5. Common broken topologies (pattern library)

1. `state` generated per-flow but not stored / not compared (CSRF-immune only on paper).
2. Code stored in query of a redirect to another service (code travels to third party via referer).
3. Binding flow ("bind account") reusing the login-flow client with a permissive redirect; completing bind with the ATTACKER's identity (account pre-hijack shape).
4. AS error page reflecting `redirect_uri` parameter and auto-submitting the code (DOM-based exfil).
5. Logout does not revoke; `prompt=none` silent re-auth resurrects a session after "logout".

## Decision table

| Symptom | Action |
|---|---|
| Callback hits page, `code` in URL, no `state` | Test login-CSRF: initiate flow from your page, complete on victim browser |
| `redirect_uri` rejected, matcher unknown | Probe traversal/encoding variants against a DIFFERENT registered client first |
| Token works on second API | Report audience confusion; quantify with a second-API proof only |
| PKCE present, method `plain` | Note as weakness; hunt proxy that strips S256 fallback |
| Refresh returns broader scope | Capture before/after scope, report scope drift |

## Pitfalls

- Treating implicit grant as "deprecated and therefore untested": legacy endpoints keep it enabled.
- Reporting a loose `redirect_uri` matcher alone with no reachable exfil path - impact unproven, likely rejected.
- Confusing ID token field semantics (`at_hash`, `nonce`) with authorization-code binding; they solve different problems.
- Testing on the AS when the exploitable half is on the client (or vice versa); always finish the chain end-to-end.

## See also

- 知识库/oauth-jwt-test.md (type layer: payloads, jwt_tool usage)
- 知识库/authbypass-test.md, 知识库/csrf-test.md (adjacent auth surfaces)
- rules/src-value-hunting.md (what qualifies as reportable auth impact)
- references/scene/hotel-booking-sso.md, references/scene/enterprise-wechat-ecosystem.md (SSO-heavy scene shapes)
