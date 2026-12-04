> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# Java Deserialization Gadget-Hunting Deep Dive

## When to consult

- You found a byte/serialized stream sink (base64 blobs, `Content-Type: application/x-java-serialized-object`, `rO0AB` magic, XML with `<java>` shapes, JSON with `@class`/type hints) and need the fingerprint-to-chain pipeline.
- You must pick a gadget chain under UNKNOWN dependencies, or prove liveness with NO output channel (blind).
- 知识库/deserialization-test.md covered detection payloads; this module is chain selection and blind-liveness engineering.

## Deep dive

### 1. Magic bytes and format fingerprints

| Magic / shape | Format | Typical sink |
|---|---|---|
| `rO0AB` (base64) / `AC ED 00 05` | native Java serialization | session blobs, RMI, legacy caches |
| JSON with `@type` / `@class` | JSON polymorphic deserialization (mapper-typed) | REST bodies |
| XML with `<array>`, `<void>`, dynamic proxies | XML serialization beans | SOAP, config import |
| Hessian / Kryo / Proto with class names in stream | alt serializers | RPC layers |
| YAML / SpEL / OGNL / EL strings | expression-adjacent deserialization | config APIs |

Rule: magic identifies the FORMAT; format does not imply gadget reachability. The chain must exist in the TARGET's classpath.

### 2. The exploit pipeline

```
1. CONFIRM sink: send mutated stream -> distinctive error (ClassNotFound / stream corrupted)
   distinct error per class name = oracle that leaks classpath
2. FINGERPRINT classpath via error oracle:
   - send chains whose FIRST gadget class differs; ClassNotFound tells you absent
   - library version via included exception classes / serialVersionUID mismatch messages
3. SELECT chain compatible with classpath + version constraints
4. DELIVER: payload wrapped in the stream; target executes at readObject time
5. LIVENESS: no output? see section 4
```

### 3. Chain families and constraints (vendor-neutral)

| Family | Requires on classpath | Output channel | Blind-friendly |
|---|---|---|---|
| Commons-Collections style (lazy-transformer chains) | commons-collections 3.x/4.x (specific minor versions) | command exec | needs side channel |
| Commons-Beanutils style | beanutils + collections-free path | command exec | yes (delayed/DNS) |
| Spring gadget(s) | spring-core + a transmitter | expression/TLS callback | yes |
| JNDI-fetcher style (factory lookup) | any; runtime fetches remote class/factory | indirect RCE via naming lookup | yes (outbound) |
| Template-engine (velocity/freemarker marker classes) | template lib present | code exec | yes |
| JRMP listener style | registry present | reverse stream | yes |

Version discipline: a chain that exists in 4.0 but not 4.1 will throw InvalidClassException or land dead; use the error oracle to pin versions (serialVersionUID mismatch messages include expected UID). Hand the JNDI variant to 知识库/jndi-injection-test.md for the lookup phase.

### 4. Blind liveness detection (no stdout, no echo)

Escalation of side channels, cheapest first:

```
a. TIME: gadget = Thread.sleep(5000);  measure delay      [1 request, zero footprint]
b. DNS:  gadget resolves <random>.canary.example.com      [needs DNS observation]
c. TCP:  outbound connect to your listener on 198.51.100.10:port  [canary-only listener]
d. FILE: write marker into a web-served static path, then GET it
e. SECOND-ORDER: mutate a value the app later reflects (session attribute, cron-written file)
```

Prefer (a): no egress assumptions, no artifacts. Only when timing is noisy (GC, slow origin) move to (b)/(c). (d)/(e) leave artifacts - document and clean.

### 5. Defense mechanics you will meet (and what they change)

- Look-ahead deserialization filters (allowlist/denylist of classes): error message tells WHICH class was blocked -> refine chain to avoid denied classes (same function via different bean path).
- JEP 290-style builtin filter on RMI: chain must avoid filtered roots; JNDI-fetcher family often survives.
- Signed session serialization: verify signature presence BEFORE crafting (tamper one byte: signature error vs parse error distinguishes).
- Runtime recompilation/proxy classes: some chains need `Runtime` access; templates avoid it.

### 6. Report-grade evidence (aligned to rules)

- Sink proof: the distinctive deserialization error on mutated input.
- Classpath proof: at least the ClassNotFound diff showing your gadget classes ARE present.
- Liveness proof: the delay/DNS canary measurement, timestamps included.
- Execution proof: command output OR file marker OR second-order reflection - only what you actually achieved; capability claims beyond demonstrated liveness must be phrased as "primitive present" not "executed".

## Decision table

| Observation | Action |
|---|---|
| `rO0AB` accepted, no error | stream not even parsed as serialized - re-check transport (base64 vs raw) |
| ClassNotFound names leak | systematic chain-requirement probing (fastest path to viable chain) |
| All chains dead, sink real | check alt serializers (Kryo/Hessian) or JNDI-fetcher family |
| Delay gadget works | report blind RCE-class primitive; escalate channel only if needed |
| Signature error on tamper | stop crafting; hunt key leak instead |

## Pitfalls

- Firing ysoserial-style default chains blind: without classpath fit you prove nothing and may crash the JVM (report-killing DoS footprint).
- Assuming outbound allowed; many prod JVMs egress-restricted - time channel first.
- Confusing JSON-deserialization (mapper-typed) gadget work with native streams: different chain libraries entirely.
- Forgetting the JNDI leg needs a naming/lookup listener, not an HTTP server (classic mis-setup producing false negatives).

## See also

- 知识库/deserialization-test.md, 知识库/jndi-injection-test.md (type layer)
- references/experts/ssrf-to-rce-chains.md (post-execution lateral mechanics)
- references/scene/iot-platform.md, references/scene/oa-collab-suite.md (serialization-heavy shapes)
- rules/vuln-report-format.md (execution-proof wording, key-verification gate)
