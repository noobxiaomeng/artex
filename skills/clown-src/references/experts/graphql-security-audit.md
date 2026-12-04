> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# GraphQL Security-Audit Deep Dive

## When to consult

- An endpoint speaks GraphQL (POST body contains `query:`/`operationName`, or GET `?query=`), and you need the defect matrix rather than injection payloads.
- You must reason about field-level authorization, batching abuse, or introspection-driven enumeration at MECHANISM level.
- 知识库/graphql-test.md gave the probe set; this module explains why each probe discriminates.

## Deep dive

### 1. The trust model that differs from REST

REST enforces at the ROUTE; GraphQL enforces (if at all) at the RESOLVER. One endpoint, N resolvers, M fields - authorization is only as good as the least-careful resolver. The defect matrix:

| Defect | Mechanism | Discriminating probe |
|---|---|---|
| Introspection open | schema world-readable | `__schema { types { name } }` |
| Field-level authz gaps | resolver for sensitive field forgets ownership check | query others' id on that field |
| Depth/complexity unbounded | nested cyclic types -> resource exhaustion | self-referential depth 50 |
| Aliasing flood | N aliases = N resolver calls in ONE request | alias x500 on costly field |
| Batching mutations | list-arg mutation does per-item check once | single-item invariant vs array input |
| Mutation via GET | GET transport executes queries incl. writes | GET with mutation string |
| Persisted queries registry abuse | server stores arbitrary query, id-only replay | register then replay id |
| Error-based schema leak | errors name resolvers/types without introspection | malformed selections, read paths |

### 2. Introspection: what it actually gives the attacker

The full schema = every type, field, mutation, enum. This converts a "hidden API surface" into an enumerated one: internal-only fields (`internalNote`, `auditFlag`), deprecated-but-live mutations, and the ROLE-DETECTION fields of directives (`@auth(roles: [...])` if exposed). Counter-mechanism: cost of hiding - disable introspection, but field suggestions ("Did you mean ...?") leak names anyway; probes via suggestion errors rebuild the schema ~as well.

### 3. Authorization topology

```
gateway auth (cookie/token present?)  -> coarse: logged in or not
resolver auth (can THIS viewer see THIS object?)  -> per-field work
data-layer auth (row filters)         -> rarely wired into GraphQL layers
```

Field-gap hunting recipe:
1. Own two accounts; enumerate queries each can run.
2. Target objects with cross-user ids (idor module overlap).
3. Probe sensitive FIELDS on objects you legitimately can READ (partial IDOR: authorized object, unauthorized field) - the most-missed class (e.g., you may see an order, but `order.internalCostPrice` resolves too).

### 4. Batching and abuse-of-courtesy

- Alias batching defeats naive rate limits (1 request = 500 resolver invocations). The CREDENTIAL-stuffing shape: one mutation `login(alias1:..., alias2:...)` with N password guesses per request.
- Operation variable coercion bugs: variables typed as lists where the business assumed a single item.
- Query depth + fan-out multiplies (branching 10-deep x 10-wide = 10^10 resolver potential). Cost analysis plugins that only measure DEPTH miss FAN-OUT.

### 5. Persisted / APQ mechanics

Automatic persisted queries: client sends hash, server has query stored. Abuse shapes:
- Hash-collision squatting: register your query under a hash a legitimate client will compute (denial or content confusion on some naive implementations).
- Registry as bypass: WAF rules key on query TEXT; storing a malicious query then sending only the hash sidesteps inspection.
- Persisted-query WRITE endpoints open to anonymous users = arbitrary stored query execution.

### 6. Subscriptions and transports

- WebSocket transports often skip the HTTP-layer auth checks (cookie vs token revalidation) - see websocket-security-audit.md.
- File-upload mutations via multipart: content-type handling differences; upload + fetch-by-id loops the object into other resolvers.

### 7. Report translation

GraphQL findings collapse into the SAME report classes as REST: IDOR (field/object), auth bypass, rate-limit abuse, info leak. The GraphQL-ness is detail, not the finding; severity language per rules/src-value-hunting.md.

## Decision table

| Observation | Action |
|---|---|
| Introspection disabled | suggestion-error schema rebuild; blind field probing |
| Sensitive field resolves for other's object | classic IDOR report; 2-account proof |
| Alias batch x500 works | rate-limit abuse; measure ceiling with YOUR resource |
| Depth limit errors at depth 7 | try fan-out instead (width attack) |
| Errors echo resolver internals | note leak; often chains into precision probing |
| Mutation accepted over GET | CSRF-shaped risk; check Origin enforcement |

## Pitfalls

- Reporting "introspection enabled" alone - info tier, usually rejected; introspection is scaffolding for a REAL field/object finding.
- Probing depth bombs on production - resource exhaustion without permission; keep depth minimal that proves the LIMIT exists or not (e.g., 20, not 2000).
- Assuming mutations are the write surface only: queries with side-effectful resolvers (analytics, "viewed" flags) exist and bypass CSRF assumptions.
- Trusting `403` on one field as "authz fine": authz is per-field; probe the object's OTHER fields and nested objects.

## See also

- 知识库/graphql-test.md (type layer payloads)
- references/experts/idor-at-scale.md (object-identifier reasoning)
- references/experts/websocket-security-audit.md (subscription transports)
- references/strategy/rate-limit-and-ban-discipline.md (alias-batch ceiling testing)
- rules/src-value-hunting.md (report class mapping)
