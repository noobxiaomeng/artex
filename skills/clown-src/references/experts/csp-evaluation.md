> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# CSP Evaluation Deep Dive

## When to consult

- You have an XSS injection confirmed (or suspected) and must determine whether Content-Security-Policy blocks execution, leaks data, or can be bypassed.
- You are assessing a reported CSP for gaps BEFORE hunting injection (policy tells you which sinks matter).
- 知识库/csp-bypass-test.md gave bypass payloads; this module is directive mechanics, bypass-primitive reasoning, and the evaluation report template.

## Deep dive

### 1. Directive mechanics (the load-bearing ones)

| Directive | Controls | Bypass consequence if weak |
|---|---|---|
| default-src | fallback for unspecified fetches | everything unsaid inherits weakness |
| script-src | script loads + inline eval | direct XSS execution |
| object-src | `<object>/<embed>` | plugin-based script exec |
| base-uri | `<base>` rewriting | relative-URL hijack of script loads |
| frame-ancestors | embedding (clickjacking family) | UI redress chains |
| connect-src | fetch/XHR/WebSocket targets | exfil channel choice |
| form-action | form submission targets | credential capture forms |
| img-src / media-src / font-src | resource loads | exfil via request (GET side channel) |
| frame-src / child-src | nested browsing contexts | sandboxed-frame mXSS pivots |

Enforcement model: the page is only as strong as the WEAKEST directive that a given primitive routes around. `unsafe-inline` in script-src with a nonce also present: nonce makes `unsafe-inline` IGNORED by CSP2+ browsers (a classic misread), while CSP1-only browsers honor the inline part.

### 2. Bypass primitives (mechanism library)

1. Allowed-origin script hosting: any allowlisted domain that hosts user-controlled JS (file-upload endpoints serving raw text, public paste/profile pages, comment JSON) = script import.
2. JSONP endpoints on allowlisted origins: `script-src` permits them; response wraps attacker-chosen callback -> arbitrary JS execution primitive.
3. Open redirects on allowlisted origins: some old browsers followed redirect for script loads (largely dead on modern; still relevant for `connect-src`/exfil chains).
4. gadget scripts: allowlisted libraries with known DOM-XSS gadgets (version-pinned old libs) - injection + library gadget = execution.
5. `unsafe-eval`: template/eval sinks become executable (client-side template injection chain).
6. `strict-dynamic` miscofigured: script propagation via DOM insertion bypasses origin allowlists when a trusted script exists to bootstrap.
7. Attribute-level gaps: no `object-src`/`base-uri` -> `<base>` swap or `<embed>` fallback.
8. Header injection paths: CSP applied via `<meta>` can be overwritten by earlier-injected markup; multiple headers (report-only + enforced) confuse tiers.
9. Nonce reuse: reusable/sequential nonces across sessions -> extract and reuse; nonce leaked into HTML reflections.
10. Whitelist by subdomain where a sibling is takeover-able: dangling DNS entry within an allowlisted suffix = script origin (chain with subdomain-takeover knowledge).

### 3. Exfil route analysis when script exec is blocked

CSP blocks scripts but rarely ALL cross-origin requests: `img-src *` or default gaps allow GET-beacons (data in URL), `form-action` allows credential-capture POSTs, `connect-src` gaps allow fetch/XHR exfil, and CSS selectors can binary-search page content. "No script execution" is not "no impact" - dangling-markup exfil survives many strict policies.

### 4. Evaluation procedure

```
1. COLLECT all policy sources: header(s) (multiple?), meta tags, report-only vs enforced
2. PARSE: per directive, exact origins / wildcards / schemes / nonce/hash presence
3. MAP allowlisted origins to: user-content hosting? JSONP? gadgets? takeover-able siblings?
4. ROUTE: given each injection context available, which primitive applies?
5. TEST: one harmless canary per route (console marker / benign beacon to canary.example.com)
6. GRADE: script-exec bypass > exfil-only bypass > no bypass (documented)
```

### 5. Report template (CSP evaluation section for an XSS finding)

```
Policy source(s):        header (enforced) + meta (none found)
script-src:              https://static.example.com 'unsafe-eval'   <- eval sink live
Bypass primitive:        JSONP endpoint on static.example.com wrapping arbitrary callback
Applicable to injection: reflected param sinks in /search (verified canary: console marker)
Exfil route:             connect-src absent -> default-src https: -> beacon to canary
Grade:                   script execution bypass confirmed
```

Each row cites a VERIFIED observation; unverified lines marked hypothetical and excluded from impact wording.

## Decision table

| Policy shape | Grade | Action |
|---|---|---|
| `unsafe-inline` + no nonce | none | XSS executes directly |
| nonce/strict-dynamic correct | strong | pivot to exfil routes / mXSS / non-script impact |
| allowlist incl. user-content origin | bypass likely | upload/import canary |
| allowlist with JSONP host | bypass likely | callback-wrapper canary |
| report-only header only | none (as deployed) | treat as unprotected; note deployment gap |
| meta CSP, injection before meta | rewrite primitive | header-injection proof |

## Pitfalls

- Reading `unsafe-inline` as fatal when a nonce exists (CSP2+ ignores it) - grade against MODERN browser semantics, note legacy separately.
- Testing bypasses that depend on file uploads you have not verified writable - confirm the primitive end to end.
- Declaring "CSP blocks XSS" without checking exfil routes; the finding may survive as data-theft-class.
- Forgetting report-only mode: policy present but unenforced is not a defense - check BOTH header names.

## See also

- 知识库/csp-bypass-test.md (payload set), 知识库/dangling-markup-test.md (no-script exfil)
- references/experts/xss-filter-evasion-analysis.md (injection side of the pair)
- references/experts/waf-fingerprinting.md (distinguishing CSP from WAF blocking)
- rules/vuln-report-format.md (evidence rows verified vs hypothetical)
