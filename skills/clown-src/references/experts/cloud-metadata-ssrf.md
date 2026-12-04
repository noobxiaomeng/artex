> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# Cloud-Metadata SSRF Deep Dive

## When to consult

- An SSRF primitive can reach link-local/service addresses and you must map the metadata plane: which endpoint shapes exist, which defenses (token-required, hop-limit) apply, and how far creds escalate.
- You need the chain: IMDS read -> role credentials -> identity replay -> lateral scope, judged with minimal harm.
- 知识库/ssrf-test.md covered probes; this module is the metadata-plane mechanics and defense-evolution map.

## Deep dive

### 1. What the metadata plane IS

A per-instance (and sometimes per-container) read-only-ish HTTP service on a non-routable address exposing instance identity, userData/startup scripts, and - the prize - TEMPORARY ROLE CREDENTIALS for the instance's IAM-like role. The service has no auth of its own: the DESIGN assumes only the host can reach it. Any SSRF inside the host's network namespace violates that assumption - the entire class in one sentence.

### 2. Endpoint families (generic, capability-differentiated)

| Family | Path shape (generic) | Yields |
|---|---|---|
| Instance identity doc | `/latest/meta-data/...` style | instance-id, region, network hints |
| Role credential dir | `.../iam/security-credentials/` | role NAME list |
| Role credentials | `.../security-credentials/<role>` | AK/SK + session token (time-boxed) |
| UserData / startup | `/latest/user-data` | scripts, embedded secrets, boot config |
| Kubernetes-style svcacct | service-account token via mounted path/env | cluster API identity |
| Container-runtime metadata | per-pod identity endpoints | pod-scoped role |

Cloud-generic note: the link-local address `169.254.169.254` is the de-facto standard across major clouds; some platforms add alternate addresses/ports or IPv6 forms - enumerate, do not assume one.

### 3. Defense generations and what each does to your chain

```
v0 (legacy): GET returns everything              -> trivial read
v1 with role-name requirement: two-step fetch    -> negligible barrier
v2 token model: PUT session token first (TTL, hop-limit), then GET with token
                -> pure-GET fetchers (most SSRF shapes) CANNOT complete the dance
edge-hardened: metadata routed per-container, role per-pod, tokens per-identity
```

Hop-limit is the quiet killer for v2 from SSRF: the token PUT must arrive with TTL=1-ish; fetchers via proxies/proxies-of-proxies exceed it. Chain viability test: does the primitive allow (a) choosing the METHOD (PUT), (b) setting arbitrary headers, (c) controlling exact hop count? All three or the v2 branch is dead - and that conclusion is a finding-killer you should reach in minutes.

### 4. Credential replay mechanics (after the read)

```
role creds = AK/SK + session token, hours-scale validity
replay: sign cloud-API requests with them
  -> identity echo call (whoami-equivalent)  [REQUIRED first shot, per key-verification gate]
  -> enumerate the role's attached permissions (list-policies shape)
  -> impact surface = permissions x resources the role can touch
     (read storage buckets, spawn instances, assume other roles if permitted)
```

Discipline: ONE identity echo + ONE harmless permission listing; do not exercise write/destroy permissions on real resources; per rules/vuln-report-format.md the impact section states the role's REAL permission surface (read from the policy listing) without exercising it.

### 5. Reaching the plane: bypass ladder (when naive SSRF fails)

1. Alternate address encodings: decimal/octal/hex IP forms, `0.0.0.0`-style aliases, IPv6-mapped forms.
2. Redirect relay: your external URL 302s to the metadata path (defeats URL-string checks that only inspect the first hop).
3. DNS rebinding: name you control resolves to link-local at check time vs fetch time (defeats resolve-then-check).
4. DNS name alternate: some clouds provide an internal hostname resolving to the metadata plane - findable in leaked configs/startup scripts.
5. Via internal pivot: SSRF inside a container whose runtime exposes pod-identity endpoints (often less defended than the big plane).
6. Via kubelet/workload APIs on adjacent ports when co-located.

### 6. Kubernetes plane (the other half of the modern attack surface)

Service-account tokens (JWT-shaped) mounted into pods: a readable token + API reach = cluster-API identity. Chain: read token (file read via LFI/path traversal, env leak, or SSRF to the mounted file via another service) -> API `whoami` echo -> enumerate RBAC permissions -> report the effective role. Severity tracks RBAC: secret-read or pod-create = critical-class.

### 7. Reporting translation (mechanism to report classes)

| Demonstrated | Report class |
|---|---|
| metadata doc read only | info-leak scaffolding; usually below bar alone |
| role creds obtained + identity echo | credential finding (high) |
| role creds + broad policy listing | account-takeover-shaped (critical) |
| k8s svcacct token + RBAC listing | cluster-privilege finding |
| v2 blocks all branches | negative result - document, saves re-testing |

## Decision table

| Observation | Action |
|---|---|
| 401/404 on plain GET | token-model active; assess PUT/header capability then likely stop |
| role list readable | fetch creds; IMMEDIATELY identity echo; no exploration writes |
| creds invalid quickly | session rotation; note validity window in report |
| redirect-based fetch works | metadata + redirect = chain; keep relay ready |
| pod-identity endpoint found | prefer it; often softer than instance plane |

## Pitfalls

- Exercising role permissions "to show impact" (creating test buckets, spawning instances): policy listing IS the impact evidence; writes violate minimal-harm.
- Dumping credentials into the report body wholesale; report identity echo + permission listing, store raw values per evidence policy.
- Assuming hours of validity: some planes mint minutes-scale tokens; chain the replay immediately after reading.
- Missing the IPv6/alternate-address variants when the v4 form is filtered - the plane often still answers on another family.

## See also

- 知识库/ssrf-test.md, 知识库/dns-rebinding-test.md (type layer reach mechanics)
- references/experts/ssrf-to-rce-chains.md (tier model and CRLF/protocol branches)
- references/scene/iot-platform.md (device-cloud metadata shapes)
- rules/vuln-report-format.md (key-verification gate semantics), rules/src-value-hunting.md (severity mapping)
