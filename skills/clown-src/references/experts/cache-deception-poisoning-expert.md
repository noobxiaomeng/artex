> Source: RECONSTRUCTED (English deep-dive module, reconstructed from type-layer knowledge and public methodology)

# Cache Deception vs Poisoning Expert Deep Dive

## When to consult

- A cache (CDN, reverse proxy, framework page cache, object storage edge) sits in the path and you observed either private content served to others or your injected content served to others.
- You must classify: deception (victim's data cached for attacker) vs poisoning (attacker's content cached for victims) - different root causes, different reports.
- 知识库/cache-poisoning-test.md matched; use this for key-space reasoning and framework behavior tables.

## Deep dive

### 1. Two diseases, one organ

```
DECEPTION:  victim GETs /api/profile.css (cache misses, origin returns JSON, cache STORES it
            because extension .css)      -> attacker GETs same URL, reads victim's data
POISONING:  attacker sends request whose RESPONSE gets stored under a key victims will hit
            -> victims receive attacker-controlled body
```

Deception = trust that "a cacheable-looking URL is public". Poisoning = unkeyed/under-keyed inputs that change the stored response.

### 2. Key space model

Cache key = the request parts the cache CONSIDERS when matching. Everything else is "unkeyed". Both diseases are key-space bugs:

| Element | Usually keyed? | Bug when |
|---|---|---|
| Path | yes | path confusion (`/x` vs `/X`, `//x`, `/%2f`) produces different keys but same origin response |
| Query string | yes (normalized!) | normalization differs cache vs origin (`?a=1&b=2` vs `?b=2&a=1`) |
| Host header | yes at CDN | framework caches ignore Host (cross-site key collision) |
| Headers (Accept, X-Forwarded-*) | often NOT keyed | response varies by them -> stored variant leaks to others |
| Cookies | rarely keyed | auth'd response cached under public key |
| HTTP method | yes | but HEAD/GET equivalence bugs |

Attack recipe: enumerate which request elements change the RESPONSE but not the KEY. Each such element is a poisoning primitive.

### 3. Vary traps (variant keys done wrong)

`Vary: X` tells the cache to fold header X into the key. Failure modes:

1. Vary lists a header the cache does not actually implement -> declared variant collapses to one entry.
2. Vary on a header clients rarely send consistently (`User-Agent`) -> either cache bypass (never stored) or cross-UA poisoning.
3. Origin varies on `Accept-Encoding` but cache normalizes it -> gzip variant served to identity clients (double-decode bugs downstream).
4. Vary added by ONE backend behind an aggregator, missing on others -> per-behavior inconsistency; probe both.

### 4. Framework cache behavior table (what actually caches)

| Layer | Typical default cacheability | Deception lever | Poisoning lever |
|---|---|---|---|
| CDN edge | static extensions, Cache-Control public | append `/style.css` to API path | unkeyed header (X-Forwarded-Host) reflected |
| Reverse proxy (default no-cache) | only explicit | rarely | origin header confusion |
| Framework full-page cache | per-route, cookie-aware | route aliases bypass cookie check | route params unkeyed |
| Object/edge storage "serve-if-exists" | object presence | PUT object at API-shaped key | pre-create key victim will GET |
| Client-side (service worker) | app-defined | scope confusion | script injection into SW cache |

Mechanical test for "is this response cached?": request twice; compare `Age`, `X-Cache: HIT/MISS`, response time, and a canary query parameter (canary must bypass cache: if not, cache ignores query = strong poisoning primitive AND strong deception enabler).

### 5. Deception exploitation mechanics

- Requirement: origin returns PRIVATE data on a URL the cache will store, cache serves it WITHOUT credentials. The victim must GENERATE the fetch (their cookie makes origin return their data).
- Delivery vectors to the victim: image/CSS link tags on any page the victim visits (`<img src="https://example.com/api/me/nonexistent.css">`), style-tag fetch semantics, or a posted link the user's previewer fetches.
- Extension list to try (cacheable-looking suffixes): `.css .js .jpg .png .ico .txt .svg` and suffix patterns like `/.well-known/x`, `?x=.css`, path-`;jsessionid=` variants where caches over-trust "static" heuristics.
- SSRF/webhook-shaped variants: get the SERVER (which holds internal cookies) to fetch its own API with a cacheable suffix.

### 6. Poisoning exploitation mechanics

- Reflected header into stored response: `X-Forwarded-Host: attacker.example.com` -> response body contains absolute link -> stored -> victims get attacker-hosted script reference.
- Fat GET / parameter cloaking: extra params influence origin but not key.
- Cache-key injection: crafted path (`/search?q=x<style>`) that becomes the key for a nicer-looking variant via normalization difference.
- Self-smuggling as booster: pair with request smuggling to store attacker responses under victim keys (chain in http-request-smuggling-expert.md).

### 7. Minimal-harm proof

1. Deception: victim = your second account; canary suffix URL; verify attacker-context GET returns second account's data; ONE example field in the report (per rules/vuln-report-format.md).
2. Poisoning: canary content that is obviously yours but harmless (marker string, no external script execution on real users); report the STORE mechanism and clean-up request (cache purge path if available).

## Decision table

| Symptom | Class | Action |
|---|---|---|
| API path + `.css` returns JSON, second GET = HIT | deception | own-account canary chain |
| Response embeds X-Forwarded-* | poisoning candidate | check store (Age/HIT), then canary |
| Query changes response but Age resets oddly | key normalization gap | diff cache/origin views |
| Vary header present yet variants collapse | Vary bug | two-UA experiment |
| Storage serves attacker-created object at public path | object-cache poisoning | report per takeover/poison shape |

## Pitfalls

- Testing deception against YOUR OWN single account only proves cache storage, not cross-user read; need the second account.
- Marking a poisoning "critical" without script execution or sensitive context - severity usually tracks what the poisoned response can do to victims.
- Forgetting cache purge: a successful poison persists into other users' sessions - keep canaries inert and ask for purge.
- Treating `Cache-Control: private` as gospel; misconfigured proxies cache anyway - always verify with HIT evidence.

## See also

- 知识库/cache-poisoning-test.md (type layer)
- references/experts/http-request-smuggling-expert.md (self-smuggling booster chain)
- references/experts/http2-protocol-attacks.md (HPACK/key drift)
- rules/vuln-report-format.md (impact wording, minimal example discipline)
