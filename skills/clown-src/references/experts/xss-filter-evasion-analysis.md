> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# XSS Filter-Evasion Analysis Deep Dive

## When to consult

- Reflected or stored input lands in an HTML page and naive payloads (`<script>`, `alert(1)`) die - you must model WHY before trying encodings at random.
- You need the context-classification -> encoding decision tree, plus mutation-XSS (mXSS) and template-context reasoning.
- 知识库/xss-test.md gave payload lists; this module is the reasoning that generates payloads.

## Deep dive

### 1. Context classification (always first)

The sink's context decides which breakouts are even possible:

| Context | Breakout primitive | Common blocker |
|---|---|---|
| HTML body | `<tag`, `<img src=x onerror=...>` | tag-name blacklist |
| Attribute (quoted) | `" onfocus=... ` or `'`-side | quote stripping/encoding |
| Attribute unquoted | space/tab/newline splits attr | whitespace entity-encoding |
| href/src value | `javascript:` URI (no quote break needed) | scheme filter |
| JS string literal | `';payload;//` or `\";payload` | escape-doubling |
| JS template literal | `${...}` | naive string matching |
| HTML comment | `--!>` close | comment-context unaware filters |
| CSS string / style attr | `expression(`(legacy)/`url(javascript:` | parser-context filters |
| SVG/MathML inner | `<svg><animate ...>` namespace tricks | HTML-only filters |
| Server template placeholder | `{{...}}` / `<%= %>` shapes | template engine grammar |

### 2. Encoding decision tree

```
Where does decode happen before the sink?
  browser-decoded only  (URL param -> attribute): use HTML entities for the ATTRIBUTE breaker
                       (`%22` vs `&quot;` vs `"` - depends which decode the app also applies)
  app-decodes first    (urldecode, unicode-unescape, JSON parse): layer encodings
                       (`<` -> `\u003c` -> `%5Cu003c` chain if double-decode anywhere)
  app re-encodes       : identify WHICH encoder (html-escape? aggressive? partial?)
                       partial encoders escape < > but NOT quotes -> attribute-context break
```

Parser-differential lever: the browser tolerates `javascript&colon;`, `jav&#x09;ascript:`, entity-decoded inside attributes, and NULL/controls historically; filters matching on decoded text vs raw disagree. mXSS core: a filter that sees ONE parse tree while the BROWSER builds a DIFFERENT one (after innerHTML round-trip, noscript frames, foreign-content switching).

### 3. Blacklist-degradation ladder (tag/attr blacklists)

```
<script>          blocked
<img onerror>     blocked? try:
<svg onload> <body onload> <iframe srcdoc> <object data=>
<details ontoggle> <video onloadstart> <marquee onstart>
event-handler attr blocked? try:
  <a href=javascript:...>  (URI context)
  <form><button formaction=javascript:...> (form hijack)
  <base href> swap (page-relative script capture)
  <meta http-equiv=refresh url=javascript:...>
```

Mechanism: blacklists enumerate OBSERVED vectors; the DOM event surface has hundreds of handler names; any unenumerated handler that fires without user interaction (onload-class) wins.

### 4. mXSS and template contexts

- mXSS shapes: content sanitized under one parse (e.g., as text) then RE-parsed under another (innerHTML assignment of comment-content; svg foreignObject switching; `<noscript>` differences with scripting on/off). The mutation happens at re-parse, so server-side sanitizers that validated the FIRST tree are bypassed by construction.
- Template contexts: input reflected inside a JS-rendered template (`<div v-html>`, `{{ }}`, JSX prop). The escaping layer is the FRAMEWORK's, not the server's: probe framework-specific delimiters (`${}`, `[[...]]`, `<%= %>`, `v-bind` attr injection) - the bug class is template injection into the CLIENT renderer, often upgrading to client-side template injection.

### 5. Sanitizer assessment (when a library is present)

- Identify library by behavior fingerprints: does it strip `<script>` but keep `<svg>`? drop event handlers but keep `style`? keep `formaction`?
- Known weak surfaces of allowlist sanitizers: `style` attr (CSS exfil/defacement chains), `srcdoc` on iframes, namespaced elements, attribute-name confusion (`xlink:href`), nesting depth abuse, mXSS on re-parse (above).
- Custom regex filters: test the encoder assumptions - backtick contexts, unclosed attr (`<img src=x onerror=alert(1)//`), single/double asymmetry, missing attribute-value normalization for unquoted values.

### 6. Proof discipline

- Alert/document.domain markers only; no external fetches on victim sessions; stored XSS cleaned after screenshot.
- For DOM XSS: include the SOURCE (param) and SINK (function/line) in the report - reviewers need the dataflow, not just the URL.

## Decision table

| Observation | Context | Next payload family |
|---|---|---|
| input lands inside quoted attr | attribute | quote + event-handler; entity-encoded quote |
| input lands in href | URI | javascript: with scheme-encoding variants |
| input lands in JS string | JS literal | escape-sequence break; template `${}` |
| filtered `<script` only | blacklist | img/svg/details family |
| sanitized but re-parsed client-side | mXSS | innerHTML round-trip mutation |
| reflected inside framework template | client template | framework delimiters |

## Pitfalls

- Spraying payloads before classifying context - burns rate-limit budget, tells you nothing.
- Reporting XSS that requires the victim to paste the URL themselves without any click-path (self-XSS) - non-reportable per triage norms.
- Forgetting encoding happens at MULTIPLE layers (transport, app, template, DOM); test each layer's decoder separately with markers.
- Using `alert(1)` blocked as "filter present": CSP or sandbox flags may block execution while the injection itself is real - check console before concluding.

## See also

- 知识库/xss-test.md (payload families), 知识库/dangling-markup-test.md (markup exfil without scripts)
- references/experts/csp-evaluation.md (post-injection execution policy)
- references/experts/waf-fingerprinting.md (when the blocker is the WAF, not the app)
- rules/vuln-report-format.md (DOM XSS evidence shape)
