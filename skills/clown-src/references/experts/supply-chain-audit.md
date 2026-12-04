> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# Supply-Chain Audit Deep Dive

## When to consult

- The target's build pipeline, webhooks, or CI error messages reveal dependency resolution, internal registries, or install-time execution, and you must judge exploitability.
- You are evaluating dependency-confusion, install-script, or registry-trust findings against what is actually reportable in an authorized program.
- 知识库/dependency-confusion-test.md gave the concept; this module supplies the trust-model mechanics.

## Deep dive

### 1. The resolution model (where trust decisions happen)

```
developer/CI  ->  package request "name@version"
            ->  resolver order: [local scope?] [internal registry?] [public registry?] [proxy/mirror]
            ->  install = download + UNPACK + RUN LIFECYCLE SCRIPTS
```

Every attack class maps to one decision point:

| Decision point | Attack class |
|---|---|
| scope routing (internal name vs public) | dependency confusion |
| version constraint satisfaction | typosquat-adjacent substitution, version-lock gaps |
| registry authentication | registry spoofing, mirror poisoning |
| unpack integrity | tarball path traversal, symlink swap |
| lifecycle scripts (pre/post-install) | arbitrary code execution at install time |
| provenance/signature checks (if any) | none vs verified publisher |

### 2. Dependency confusion mechanics

Conditions (all required):
1. Internal package name `corp-foo` exists, resolved from an internal registry when building INSIDE the org.
2. Public registry has NO `corp-foo` (name unclaimed).
3. The build path that matters resolves with a FALLBACK to public (proxy/mirror misconfig, or some pipeline builds without internal scope).

Then: registering public `corp-foo` (you, in a test ONLY where authorized) delivers your code at install time. Observation-only proof: a build log line showing the resolver FETCHED from public a name that also exists internally = the confusion demonstrated without registering anything. NEVER register packages against real orgs' namespaces outside explicit authorization - that is the classic TOS/safe-harbor line.

### 3. Install-script surface

Package lifecycle = code execution AT INSTALL by design (ecosystems differ: some run scripts automatically, some require opt-in flags - the ecosystem's default decides severity). Attack shapes:
- Malicious script in a package you control reaching a target's CI (requires the confusion/substitution above, or a direct dependency you publish and they adopt - social, out of scope).
- IN-TARGET audit: which dependencies execute install scripts, and does the CI isolate them? A finding for the ORG is "unpinned dependency + script execution in privileged CI context".
- Lockfile hygiene: absent lockfile = floating resolution = the confusion window re-opens daily.

### 4. Internal registry trust model

| Trust shape | Weakness |
|---|---|
| Mirror of public, namespaced merge | internal name shadowed by public registration (confusion) |
| Proxy with allowlist | allowlist by PREFIX (org/*) is spoofable by close names |
| Pull-through cache | first-request-wins poisoning (cache a malicious tarball under a name) |
| Artifact promotion gates | gate checks SOURCE, not dependency graph |
| Self-hosted registry with open registration | anyone publishes into internal namespace |

### 5. Webhook/build-trigger surface (where YOU usually get in, black-box)

- CI webhooks unauthenticated: PR/comment triggers run pipelines that RESOLVE dependencies - the trigger is the delivery mechanism for the confusion.
- Build manifests fetched from URLs (remote includes) - takeover-able include hosts = code exec.
- Error message recon: failed builds leak the resolver chain ("not found in internal registry, falling back to public" = the smoking gun).

### 6. Evidence and severity (mechanism view)

A reportable supply-chain finding in SRC context is usually:
1. The internal-name leak (source maps, public repos, JS bundles revealing internal package names) PLUS
2. The public availability of that name PLUS
3. The fallback evidence (log line or resolver probe from an exposed CI endpoint).

Without (3) it stays a hygiene note. Severity = whatever code execution context the install runs in (CI credentials often = the real impact).

## Decision table

| Observation | Class | Reportable? |
|---|---|---|
| internal package name leak only | recon | no; scaffolding |
| name free on public registry | confusion-possible | only with fallback evidence |
| build log shows public fetch of internal name | confusion demonstrated | yes; evidence chain |
| install scripts run in privileged CI | exec surface | as hardening/medium with reachable trigger |
| open registration on internal registry | trust collapse | yes if registration possible anonymously |
| lockfile absent in public repo | hygiene | note only |

## Pitfalls

- Registering public packages in a real org's namespace to "prove" confusion without written authorization - forbidden; use the log-line demonstration.
- Confusing dependency confusion (resolver-level) with typosquatting (human-error-level): different evidence, different fix.
- Treating ANY unpinned dependency as critical; impact requires the exec context to be privileged.
- Forgetting the ecosystem script defaults differ; severity claims must cite the default behavior of the actual ecosystem.

## See also

- 知识库/dependency-confusion-test.md (type layer), 知识库/info-leak-test.md, 知识库/sourcemap-leak-test.md (name-leak sources)
- references/experts/waf-fingerprinting.md (CI endpoint probing discipline adjacent)
- references/strategy/evidence-chain-policy.md, anti-over-moralization.md (authorization boundaries)
- rules/src-value-hunting.md (reportability bar)
