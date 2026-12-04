> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# IDOR at Scale Deep Dive

## When to consult

- One swapped identifier returned someone else's object; you must decide how far enumeration goes, what the minimal-harm proof is, and how the report quantifies scope.
- Identifier space looks non-sequential (hash/UUID) and you need to judge predictability before spending budget.
- 知识库/idor-test.md gave the swap-and-compare loop; this module covers space analysis and proof design.

## Deep dive

### 1. The four questions that decide an IDOR finding

```
1. Who owns object ids?   (enumerable space? predictable generator?)
2. Who checks?            (authorization enforced at which tier?)
3. What leaks?            (PII / business body / write capability)
4. At what scale?         (2 objects proven? 2,000,000 addressable?)
```

Authorization tiers where the check may live: gateway (route-level), controller (role-level), service (object-ownership), data-layer (row filter / tenant filter). IDOR exists when the check sits at a tier ABOVE object ownership. Migration from monolith to microservice typically MOVES the check upward - that is why IDOR clusters on newly extracted services.

### 2. Identifier space taxonomy

| ID shape | Entropy | Enumeration vector |
|---|---|---|
| Sequential int | ~0 | +1 walk |
| Sequential + offset (start at 100000) | ~0 | walk with probe bounds |
| Date + seq (2026091300123) | low | per-day sequential walk |
| UUIDv1 | time-predictable MAC tail | partial, needs MAC leak |
| UUIDv4 | 122 bits random | NOT walkable directly |
| UUIDv4 via listing endpoint | random but LISTED | harvest ids from search/export/backup endpoints |
| Hash ids (md5 of seq) | deterministic | rainbow the visible range |
| Encrypted ids (AES of seq, static key) | deterministic ciphertext | same-key detection: identical plaintext -> identical ciphertext; build dictionary |

Key insight: non-predictable does not mean non-addressable. IDs circulate through notifications, exports, logs, cached pages, and shared links. Enumeration via a SECOND endpoint that leaks ids is the dominant UUID-era IDOR pattern.

### 3. Batch proof with minimal harm (design rules)

SRC programs judge scope by evidence, not claims. Proof ladder (climb only as high as the report needs):

```
Tier 1  two accounts you own + one object each  -> shows the class, zero harm
Tier 2  one cross-account read with your victim-account  -> proves OTHERS' data reachable
Tier 3  2-3 real-object reads, DIFFERENT object types (profile, order, doc)
        -> proves breadth; stop before volume
Tier 4  count-only oracle (HEAD/total fields/404-vs-403 diff)  -> quantify scale WITHOUT reading
```

Rules while climbing:
- Prefer YOUR second account as the "victim" object whenever possible; real users' objects only when the program context allows and the data stays out of the report beyond one-line examples per rules/vuln-report-format.md.
- Never paginate "to show how much" by actually reading; use count fields, total headers, or `limit=1&page=N` last-page arithmetic.
- For WRITE-path IDOR (delete/update someone's object): prove against your own second account; do not touch real objects. State the write capability in impact without exercising it on others.

### 4. Differential response semantics

| Response pair | Meaning |
|---|---|
| 200 mine / 200 theirs (diff body) | full IDOR |
| 200 mine / 200 theirs (same cached body) | cache layer masking; bypass cache key first |
| 200 mine / 404 theirs | existence oracle only (still leaks object existence + maybe fields) |
| 200 mine / 403 theirs | check at controller tier; try alternate route, method, or projection params |
| 200 mine / 500 theirs | ownership join missing; error may leak data - read error body |
| inconsistent across methods (GET ok / PUT ok / DELETE 403) | per-method middleware; report the weakest verb |

403-to-200 converter moves to try: change `/api/v1/orders/123` to `/api/v1/users/me/orders/123`; method swap GET->POST; add `.json`/`?format=`; trailing slash, double slash, encoded id, id in body vs path; HPP duplicate param (`id=mine&id=theirs`).

### 5. Scale quantification without mass scanning

- Density probe: sample K random ids in space; hits/K estimates coverage; report "addressable space ~N with hit rate ~r%" instead of dumping pages.
- Sequential space: probe first/last/step; arithmetic bounds beat brute force.
- Report language: "arbitrary read of any order record (space ~1.7M ids, sampled 5, all returned data)" - quantified, minimal reads, reproducible.

## Decision table

| Situation | Action |
|---|---|
| UUID ids, no listing endpoint | Look for id leak in mail links, exports, logs before declaring un-scalable |
| 403 on theirs | Try converter moves; if all fail, test existence-oracle only |
| Write IDOR confirmed on own 2nd account | Report capability; never demo on real objects |
| Cache returns my body for their id | Strip/rotate cache-buster first; false positive risk |
| Enumeration hits rate limit | Slow-walk within rate-limit discipline (references/strategy/rate-limit-and-ban-discipline.md) |

## Pitfalls

- Declaring "unfixable UUID space" then finding ids leak in a notification email - always check id circulation first.
- Reading 50 real records "to be convincing" - harms users, adds no report value over 3, and violates minimal-harm discipline.
- Confusing horizontal IDOR (other users' objects) with vertical (admin objects); report titles and severity differ.
- Missing the multi-tenant variant: same object id in another tenant path (`/tenants/B/.../id`) - the id was unique only WITHIN a tenant.

## See also

- 知识库/idor-test.md (type layer payload moves)
- references/experts/session-management-attacks.md (attribute inheritance feeding cross-tenant IDOR)
- references/scene/saas-multitenant.md (tenant scoping shapes)
- rules/src-value-hunting.md, rules/vuln-report-format.md (impact quantification language)
- references/strategy/rate-limit-and-ban-discipline.md
