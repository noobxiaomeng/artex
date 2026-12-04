> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# WebSocket Security-Audit Deep Dive

## When to consult

- The app opens a `ws://`/`wss://` endpoint (chat, notification, collaborative state, live dashboards, GraphQL subscriptions) and the HTTP checklist does not transfer directly.
- You need to reason about WHERE in the connection lifecycle the app enforces identity and origin - the handshake, the first frame, or per-message.

## Deep dive

### 1. Lifecycle and where each check can live

```
HTTP upgrade (GET + Upgrade: websocket)
  |--- [1] Origin check            classic CSRF-of-WS slot
  |--- [2] Cookie auth (implicit)  credentials ride along IF same-site
  |--- [3] Token auth (query/subprotocol)   explicit auth slot
WS established
  |--- [4] first-message auth      app-level login over WS
  |--- [5] per-message authz       often MISSING entirely
frames ......... [6] frame-type handling (opcode confusion)
close ........... [7] teardown/revoke semantics
```

Bugs live at boundaries: [1] absent -> any website connects with victim cookies; [5] absent -> post-handshake privilege drift; [2] without [1] = authenticated cross-site channel for the attacker's page.

### 2. Handshake trust model

- Cookies are sent on the upgrade automatically: an attacker page CAN open a cross-site WS to the target and the victim's session rides it. The ONLY standard defense is the server checking `Origin` (or `Sec-WebSocket-Origin` equivalents). Browsers set Origin on WS handshakes; non-browser clients can lie - so origin checks stop browsers-as-weapon only.
- Token-in-URL auth (`wss://host/ws?token=...`): token leaks into proxy logs, referer-adjacent surfaces; long-lived connection token cannot be rotated; revoke semantics unclear (connection survives token death).
- Subprotocol auth (`Sec-WebSocket-Protocol: bearer, token`): server picks; some proxies strip; acceptance differences = fingerprint.

### 3. Cross-origin policy testing matrix

| Server behavior | Meaning | Exploit shape |
|---|---|---|
| Rejects missing/mismatched Origin | correct | none via browser |
| Ignores Origin | cross-site open | attacker page opens WS with victim cookies |
| Checks Origin only on error paths | partial | race: connect before check state set |
| Allows `null` Origin | sandboxed iframe bypass | iframe-launch from sandboxed context |
| Subdomain wildcard (`https://*.example.com`) | subdomain takeover pivot | any XSS/takeover on sibling = WS access |

### 4. Frame-level authorization gaps

After handshake, each app defines message types (`{"type":"subscribe","channel":"order:123"}`). Failure shapes:

1. Channel-name injection: subscribe to `order:{id}` with ANOTHER user's id - the resolver trusts the session but not object ownership (IDOR inside WS).
2. Type confusion: privileged message types (admin broadcast, force-disconnect) accepted from normal connections - the client merely HIDES those UI affordances.
3. Authorization checked at SUBSCRIBE only, not at PUBLISH or at MESSAGE UPDATE: rights drift after demotion mid-connection.
4. Wildcard/broadcast channels leaking global event streams (all users' events) to any subscriber.

### 5. Protocol-mechanics quirks exploitable

- Fragmentation: message split across continuation frames may bypass per-message inspection middleboxes (WAF/proxy see fragments, not whole JSON).
- Opcode abuse: text vs binary handling differences; ping/pong payloads reflected by some stacks (reflected-payload liveness channel).
- Compressed extensions (permessage-deflate): cross-message compression contexts - side channels (BREACH-shaped) on shared secrets within the stream.
- The connection is LONG-LIVED: auth tokens rotate, sessions demote, but the established frame stream keeps OLD privileges until reconnect - test "demote then keep sending frames".
- Proxy buffering: some intermediaries queue frames; ordering differences produce race-shaped TOCTOU on collaborative objects.

### 6. Tooling notes (mechanics-first)

- Raw socket replay of handshake (curl with upgrade headers for probe; scripted client for frames). The test driver must support: sending BEFORE reading (half-duplex assumptions break many scripts), deliberate fragmentation, and holding connections open while the account state changes server-side.
- Canary design: every privilege-drift test needs a marker message you can observe from your SECOND connection.

## Decision table

| Observation | Action |
|---|---|
| Handshake ignores Origin | cross-site WS proof with victim-cookie simulation (own 2nd account) |
| Token in query string | note leak surface; check proxy/log exposure |
| Subscribe to others' channel works | WS-IDOR; classic report; 2-account proof |
| Privileged message type accepted | capture type name + response; minimal exec proof |
| Frames flow after demotion/logout | zombie-connection finding; wait-then-send test |
| Middlebox inspects first frames only | fragmentation bypass; note channel for evasion |

## Pitfalls

- Treating WS as "just an API": lifecycle timing (subscribe-time vs message-time vs handshake-time checks) changes the entire finding.
- Cross-origin PoC that fakes Origin in a non-browser client proves nothing about browser-based attackability - the point is the victim's BROWSER holds the cookies; PoC must be an HTML page.
- Forgetting wss downgrade: ws:// on the same origin sends cookies in cleartext if the page ever opens it.
- Missing fallback transports (long-polling/SSE sibling endpoints): same message protocol often reimplemented there with different checks - diff the two.

## See also

- 知识库/websocket-test.md (type layer probes)
- references/experts/session-management-attacks.md (privilege drift, zombie sessions)
- references/experts/graphql-security-audit.md (subscription transports)
- references/experts/idor-at-scale.md (channel-object ownership)
- rules/vuln-report-format.md (proof shape for cross-origin findings)
