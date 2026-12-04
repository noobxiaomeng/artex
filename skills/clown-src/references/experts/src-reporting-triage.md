> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# SRC Reporting & Triage Deep Dive

## When to consult

- A finding exists and you must decide: does it clear the bar, at what severity, is it a duplicate, and what evidence makes it survive triage.
- You need the MECHANISM of triage decisions (why reports are accepted, downgraded, or dropped) rather than the format table alone.
- Format rules live in rules/vuln-report-format.md (authoritative, Chinese); this module is the English mechanism view of the same semantics - when they conflict, the rules file wins.

## Deep dive

### 1. The four gates every finding must pass

```
G1 REPRODUCIBILITY  can a reviewer replay it from your steps, first try?
G2 IMPACT           what CAN the attacker do, at full permission surface?
G3 EVIDENCE         is each claim backed by a captured artifact?
G4 IDENTITY         anonymous vs authenticated stated honestly (session-state gate)
```

Most rejected reports die at G1 (steps that depend on your browser state) or G2 (theoretical impact). Fix them at write time, not in rebuttal.

### 2. Impact quantification mechanics

Impact = f(identity obtained, data class touched, write capability). Quantify along three axes:

| Axis | Question | Report language |
|---|---|---|
| Identity | what does the attacker become/impersonate? | "reads any user's orders" not "accesses API" |
| Data | which classes (personal identifiers / business body / internal docs)? | one concrete example per class, per the rules |
| Capability | read vs write vs state-change vs money? | un-exercised capabilities stated as capability, with the door identified |

The capability rule (mechanism view of the rules' harm section): harm is written from the FULL surface the opened door grants (role menus, key permissions, write endpoints), NOT from the shots you fired - but unopened doors must be stated as capability, never claimed as performed. Conversely, doors you did NOT open (a role name without its menu) must not appear at all.

### 3. Severity arbitration (the upgrade/downgrade logic)

```
CRITICAL: command execution | account takeover of real users | real money movement |
          irreversible state change (approval passed, record altered at scale)
HIGH:     personal identifiers at scale (phone/ID/card/photo) | cloud keys or DB strings
          (verified: false-value control + identity echo) | injection returning other-subject data |
          non-public business bodies (internal KB, unpublished records)
MEDIUM:   permission expansion or business-sensitive without the above
```

Arbitration mechanics:
- A chain's severity is the severity of its WEAKEST REQUIRED link's outcome... no - of its STRONGEST reachable outcome. One finding, one outcome; do not sum.
- "One more field than last report" does not jump a tier; new DATA CLASS or new CAPABILITY does.
- Credential findings gate: a copied key string is worth nothing until (a) a false-value control shows production distinguishes it, and (b) one identity-echo call shows whose key it is. This gate is the single most-violated rule; it exists because key-shaped strings are the most-faked artifact class.

### 4. Duplicate decision logic

| Situation | Verdict |
|---|---|
| same type, same URL (param/id variations only) | duplicate - update the original, no new report |
| same type, different URL | separate report |
| same URL, different vulnerability type | separate report |
| your finding is a superset of an older one | extend the original report, keep one thread |
| already-fixed mid-engagement | still report if it was live when found; note fix time |

Mechanism: programs track by (endpoint, vulnerability-class); anything sharing that pair merges. Writing the pair explicitly in your title makes their dedup AND your counting consistent.

### 5. Reproducibility engineering

- Every step = one copy-pasteable request; parameters' ORIGINS (which JS, which prior step) inline at first use.
- Controls belong INSIDE the step that needs them (the before/after shot in the same step), not as separate theater.
- State assumptions a reviewer cannot guess (which account is "victim" = your own second account; which value was modified).
- The reviewer must succeed WITHOUT you; anything requiring your session dies at G1.

### 6. Triage psychology (why reports get downgraded)

| Reviewer move | Real reason | Your counter at write time |
|---|---|---|
| "not exploitable" | steps assumed state | self-contained steps |
| "works as intended / by design" | impact stated as function not harm | capability + data-class language |
| "duplicate" | pair matched an older report | own the pair in title; link prior |
| "self-XSS / no victim path" | victim journey missing | delivery path stated |
| "informational" | no identity/data/capability axis hit | either find an axis or do not file |

### 7. Non-reportable classes (mechanism view of the rules' exclusion table)

Half-chains (weak password without entry), keyless shells (DSN without password), unverified credentials (gate G3), info-tier noise (headers, TLS notes), CORS (program-level exclusion), rate-limit-only SMS floods, self-harming CSRF, "API returns 200 with JSON" shapes. When in doubt the rules file decides - this module never overrides it.

## Decision table

| Situation | Action |
|---|---|
| key-shaped string found | STOP: run false-value control + identity echo before any report |
| chain half-executed | report only the executed span; capability language for the rest |
| reviewer downgrades | map to section-6 table; fix the specific axis; resubmit once |
| found same bug on new URL | new report; cite the sibling for context |
| impact unclear | do not file; quantify axes first (or file as low with explicit uncertainty per rules) |

## Pitfalls

- Writing steps as a narrative ("then I modified...") instead of executable pairs - narrative is for the description block, never for reproduction.
- Impact inflation by chaining hypotheticals ("could then ... might ..."); every sentence in harm must trace to a door you opened or a menu you read.
- Filing both the component vuln AND the chain built on it as two reports - one thread, one severity.
- Storing raw credentials in notes/skill files instead of the report only (rules' storage clause).

## See also

- rules/vuln-report-format.md (AUTHORITATIVE format and gates - overrides this module on any conflict)
- rules/src-value-hunting.md (what to hunt), rules/dig-scope-workflow.md (when to keep digging vs file)
- references/strategy/severity-calibration.md, references/strategy/dedup-merge-policy.md, references/strategy/report-writing-strategy.md, references/strategy/evidence-chain-policy.md, references/strategy/report-verification-methodology.md
- references/experts/idor-at-scale.md, references/experts/cloud-metadata-ssrf.md (minimal-harm proof patterns cited by the gates)
