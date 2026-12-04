> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# HTTP/2 Protocol-Attack Surface Deep Dive

## When to consult

- The site speaks h2/h3 (check ALPN / `HTTP/2` response marker) and you need the h2-specific attack classes, not the h1 playbook.
- You are deciding between h2 desync, rapid-reset abuse, header-mapping abuse, or flow-control DoS as the model for what you observed.
- 知识库/http2-attacks-test.md gave tool output; here you get the mechanics to interpret it.

## Deep dive

### 1. What changes structurally from h1 to h2

```
h1:  one request per wire position, textual framing, linear
h2:  binary FRAME stream; one TCP connection; many STREAMS; HPACK header compression
     with shared dynamic table; flow control per stream AND per connection
```

Every attack class maps to one structural feature:

| Feature | Attack class |
|---|---|
| Stream multiplexing | request smuggling via translation; stream-ID confusion |
| HPACK dynamic table | cross-request header "memory" leakage; cache-key manipulation |
| Pseudo-headers (:method/:path/:authority) | authority/Host divergence; routing confusion |
| RST_STREAM after HEADERS | rapid-reset exhaustion |
| Flow-control windows | slow-read/large-window DoS |
| h2c upgrade | tunneling (see smuggling module) |

### 2. Pseudo-header abuse

- `:authority` vs `Host` divergence: many backends route on Host, many middleboxes route/authorize on :authority. Make them disagree and the WAF sees one target, the origin another (routing bypass).
- Repeated `:path` or invalid pseudo-header ordering: spec-violating but some parsers tolerate; divergence = smuggling input.
- Uppercase header names are ILLEGAL in h2; translators that fold them into h1 without checks allow header injection at origin.
- h2 header VALUES may not contain CR/LF; a translator that copies values into h1 lines without validation re-opens CRLF injection (desync per smuggling module).

### 3. HPACK mechanics and security consequences

Dynamic table = compressor state shared across requests on one connection. Consequences:

1. Cache-key manipulation: if a CDN re-encodes headers, its view of "which headers were sent" can drift from origin's; duplicated eviction can make the cache store under a different header set than it serves.
2. Side channels: compression ratio changes leak whether guessed text exists in the table (a timing/size BREACH-shaped oracle against cross-request state).
3. Table-injection: some proxies ADD their headers into the dynamic table; downstream decompression with a mismatched table produces header confusion (rare but catastrophic when present).

### 4. Rapid-reset mechanics (the class, vendor-neutral)

```
client: HEADERS(stream N) -> RST_STREAM(stream N) immediately, thousands/sec
server: work for stream N already scheduled; RST arrives after work STARTED
        => CPU spent, stream torn down, no response bytes needed
        => asymmetric cost: cheap client frames vs expensive server handling
```

Why it beats naive flood: the attacker never waits for responses (no bandwidth cost), and per-stream rate limits see each stream as "closed normally". Defense = RST-per-connection rate accounting; test ONLY with explicit load-test authorization (DoS discipline; default off-limits in SRC - note and skip unless program invites it).

### 5. Stream-level request smuggling (h2 -> h1 origin)

- Content-length header plus DATA frames whose total exceeds/undershoots the declared length: translator either trusts CL (leftover bytes become next request on the pooled h1 connection) or trusts frames (declared length desyncs origin parser).
- Trailers (`trailer` + final HEADERS frame with `grpc-status`-like fields) mishandled by translation layers.
- Result classes identical to h1 smuggling (queue poisoning, cache poisoning, auth bypass) - chain guidance lives in http-request-smuggling-expert.md.

### 6. h2c and cleartext h2

- `Upgrade: h2c` accepted by an origin behind a proxy that ignores upgrade: connection becomes an opaque h2 tunnel; proxy ACL/WAF see nothing after upgrade.
- Prior-knowledge h2 (`PRI * HTTP/2.0` magic) to a misconfigured listener gives direct-origin h2, bypassing h1-only middleboxes.
- Test order: send upgrade with benign path; verify protocol switch marker; then check whether restricted paths respond differently via tunnel vs normal route.

## Decision table

| Observation | Class hypothesis | Verify by |
|---|---|---|
| :authority/Host mismatch accepted | routing divergence | canary path reachable only via mismatch |
| Extra bytes after DATA frames honored | h2->h1 desync | timing prefix probe (smuggling module) |
| Header value with CR/LF reaches origin | translator CRLF | echo endpoint reflecting header |
| Many RST cheap, server CPU spikes | rapid-reset class | DO NOT load-test; report if program allows |
| Different cache behavior on h2 vs h1 | HPACK/cache drift | key-diff experiment (cache module) |
| PRI magic answered on public port | prior-knowledge h2 open | compare ACL'd path responses |

## Pitfalls

- Treating h2 support as exotic: most large CDNs default to it; the h1 playbook silently mis-tests (e.g., CL/TE headers are largely gone in h2 - smuggling inputs are frames, not header text).
- Confusing graceful GOAWAY (normal) with RST-based abuse evidence.
- Running rapid-reset "just briefly": even seconds of it is an outage attempt - forbidden by default discipline (references/strategy/rate-limit-and-ban-discipline.md).
- Forgetting h3/QUIC variants: same semantics over UDP; middlebox coverage is often weaker.

## See also

- 知识库/http2-attacks-test.md (type layer, tooling)
- references/experts/http-request-smuggling-expert.md (chain classes and safe probe method)
- references/experts/cache-deception-poisoning-expert.md (key drift)
- references/strategy/waf-evasion-strategy.md (channel-switching logic)
