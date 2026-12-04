> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# SSRF-to-RCE Chain Deep Dive

## When to consult

- You confirmed a server-side fetch primitive and must decide which escalation tier (internal read, metadata creds, protocol-level interaction) the primitive supports.
- You need a chain-judgment framework: when is SSRF "info leak" vs "credential theft" vs "code execution".
- 知识库/ssrf-test.md covered probes; this module is the chain mechanics and the go/no-go ladder.

## Deep dive

### 1. Classify the primitive first (four capability tiers)

```
Tier A  blind URL ping        (DNS/HTTP egress callback only)
Tier B  content-reflect       (response body observable -> internal READ)
Tier C  protocol-selectable   (scheme beyond http(s) accepted)
Tier D  raw-bytes control     (gopher:// full request body; or header injection via CRLF)
```

Every escalation depends on the tier, NOT on the URL parameter existing. Test which tier before choosing chain branches.

### 2. Protocol surface mechanics

| Scheme | What it lets you do | Needs |
|---|---|---|
| file:// | Read local files (config, keys, source) | scheme allowlist missing |
| dict:// | Open TCP, send line-based commands (e.g., to redis AUTH/CONFIG) | raw scheme dispatch |
| gopher:// | Arbitrary TCP payload incl. method, headers, body | gopher parser (common in older runtimes) |
| gopher+TLS gap | gopher cannot do TLS handshake; target plaintext services | plaintext internal service |
| tftp/ftp | File read/write to ftp-capable internal hosts | rarely; check |
| ldap(s):// | Query internal directory | parse errors leak structure |

CRLF variant: even http-only primitives gain Tier D if user input flows into request headers of the upstream fetch (inject `\r\n` -> smuggle a second request, poison redis-style line protocols through the HTTP proxy hop).

### 3. Metadata branch (hand-off to cloud-metadata-ssrf.md)

Sequence: locate IMDS address -> fetch role list -> fetch role credentials -> replay creds against cloud APIs -> lateral to instances/storage/identity.

Address discovery when egress-filtered: link-local `169.254.169.254` variants, alternate forms (`0.0.0.0`, decimal/hex IP encodings, `[::ffff:169.254.169.254]`), redirect-based (external URL 302 -> metadata, bypassing URL-scheme/allowlist checks that only inspect the FIRST hop), DNS rebinding (bypass IP-based checks, see 知识库/dns-rebinding-test.md).

### 4. Chain decision table (the core of this module)

| Primitive tier | Reachable | Chain | Report as |
|---|---|---|---|
| A | DNS only | none | usually non-reportable alone; note for chain |
| A | internal port scan inferred via timing/error diff | internal topology | info-tier; keep digging |
| B | internal admin panel read | unauth internal panel -> act | depends on panel power |
| B | file:// config read | extract DB/redis creds | credential finding (verify per key gate) |
| C | redis/dict line protocol | CONFIG SET dir + save webshell | RCE chain |
| C/D | redis unauth + writable web root | write cron/ssh key/webshell | RCE chain |
| D | internal service with CRLF-parse (smtp, fastcgi) | request forgery -> code exec | RCE chain |
| B | IMDS readable, v1-style | role creds -> cloud API replay | takeover-tier (highest yield) |
| B | IMDS requires token (v2) | token-fetch requires PUT + header; most fetchers cannot | chain dead; document |

### 5. Redirect-relay mechanics

```
attacker URL -> http://relay.example.com/r
   relay replies: 302 Location: http://169.254.169.254/latest/meta-data/...
fetcher follows redirect internally; allowlist checked only pre-redirect
```

Variants: DNS name resolving to link-local at query time; alternate-encoding first hop; double redirect to strip injected headers (header-reset via redirect at some fetchers).

### 6. Blasting radius discipline

- Prefer read-only chain steps until credential confirmation; then a single identity echo (`whoami`-equivalent list call), per the key-verification gate in rules/vuln-report-format.md.
- Never write webshells into production paths as a "proof" unless the program explicitly allows; report the WRITABLE primitive with one harmless artifact and immediately clean, or stop at proof-of-write-capability on a scratch path.
- Metadata creds: do not enumerate buckets beyond one harmless listing; revocation timing is unknown.

## Decision table

| Observation | Next move |
|---|---|
| Scheme rejected unless http(s) | Try redirect relay; try CRLF in path/host of allowed scheme |
| 30x followed internally | Relay host under your control; point at internal targets |
| Response body masked (blind) | Timing/error oracle: port-open vs closed vs filtered |
| Internal redis found (port 6379 banner) | Tier check: dict:// or gopher://; else CRLF via http proxy |
| Metadata returns token-required error | v2-style; test PUT preflight acceptance then stop if fetcher cannot |
| WAF blocks internal IPs in param | Numeric/hex IP forms, rebind, redirect, DNS naming |

## Pitfalls

- Declaring RCE when only a WRITE primitive exists without a path to execution (web root unknown) - call it "write primitive, execution path likely" and state limits.
- Forgetting that most metadata services are not proxied: fetcher egress IP matters (pods may reach node metadata; containers may reach orchestrator's).
- Using gopher generators blind to target protocol framing - one wrong byte and redis sits in a broken state; always prefer minimal `PING`-equivalent first.
- Reporting internal port scan alone; per rules/src-value-hunting.md that tier usually does not clear the bar - keep it as chain scaffolding.

## See also

- 知识库/ssrf-test.md, 知识库/dns-rebinding-test.md (type layer)
- references/experts/cloud-metadata-ssrf.md (IMDS mechanics and per-cloud differences)
- references/experts/deserialization-gadget-hunting.md (post-creds execution often lands here)
- rules/vuln-report-format.md (key-verification gate), rules/src-value-hunting.md
