#!/usr/bin/env node
/*
 * runtime_harvest.js <config.json>
 *
 * 参考模板 — 非通用成品。执行前须按目标站点调整 config.json 及脚本内逻辑：
 *   cookies/localStorage、neutralize 字段、stubs 结构、loginUrlPattern、apiPattern
 *
 * Drives a headless browser through an authorized SPA to capture the live API
 * surface (method + url + body) by defeating three client-side gates:
 *   1. render gate    -> inject fake auth state (cookies / localStorage)
 *   2. interceptor gate-> rewrite the "unauthorized" code field to success
 *   3. content gate   -> stub the menu/permission endpoint with a full-feature payload
 *
 * Requires puppeteer-core + a system Chromium.  ( cd scripts && npm install )
 *
 * config.json schema (all fields optional except baseUrl):
 * {
 *   "baseUrl": "https://target/",
 *   "chromium": "/usr/bin/chromium",            // or env CHROMIUM
 *   "cookies":   [{"name":"auth","value":"b64json:{\"id\":1,\"username\":\"admin\"}"}],
 *   "localStorage": {"token":"x","isLogin":"1"},
 *   "neutralize": { "fields":["response_code","code","errno","ret"], "success":0,
 *                   "flags":{"success":true,"message":"ok"} },
 *   "forward": true,                            // forward real req; false = offline stub
 *   "observationMode": "discovery_mock",        // discovery_mock | authenticated_observe
 *   "rewriteResponses": true,                    // defaults to false for authenticated_observe
 *   "stubResponses": true,                       // defaults to false for authenticated_observe
 *   "loginUrlPattern": "/login",               // navigations matching this are suppressed as a fallback
 *   "stubs": [ {"match":"permission|menu|role", "body": { ...full-feature menu... }} ],
 *   "routes": ["/dashboard","/device", ...],   // from routes.txt or the forged menu
 *   "apiPattern": "/api/|/rest/|/graphql",      // what counts as an API call to record
 *   "proxy": "http://127.0.0.1:8080",           // optional; also HTTP_PROXY / HTTPS_PROXY
 *   "waitUntil": "domcontentloaded",            // prefer over networkidle2 for large SPAs
 *   "routeTimeout": 12000,
 *   "waitMs": 1200, "perRouteMs": 900, "headless": true
 * }
 */
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const fs = require('fs');
const path = require('path');

let puppeteer;
try { puppeteer = require('puppeteer-core'); }
catch (e) { console.error("[!] run `npm install` in the scripts/ dir first (needs puppeteer-core)"); process.exit(1); }

function loadCfg(p) {
  const c = JSON.parse(fs.readFileSync(p, 'utf8'));
  c.baseUrl || (() => { throw new Error("config.baseUrl required"); })();
  c.chromium = c.chromium || process.env.CHROMIUM || '/usr/bin/chromium';
  c.neutralize = c.neutralize || { fields: ['response_code', 'code', 'errno', 'ret', 'status'], success: 0, flags: { success: true } };
  c.forward = c.forward !== false;
  if (c.observationMode && !['discovery_mock', 'authenticated_observe'].includes(c.observationMode))
    throw new Error('observationMode must be discovery_mock or authenticated_observe');
  // Preserve old config behaviour without claiming that its session was authenticated.
  c.observationMode = c.observationMode || 'unspecified_legacy';
  c.rewriteResponses = c.rewriteResponses !== undefined
    ? c.rewriteResponses === true
    : c.observationMode !== 'authenticated_observe';
  c.suppressLoginNavigations = c.suppressLoginNavigations !== undefined
    ? c.suppressLoginNavigations === true
    : c.observationMode !== 'authenticated_observe';
  c.stubResponses = c.stubResponses !== undefined
    ? c.stubResponses === true
    : c.observationMode !== 'authenticated_observe';
  c.overwriteStorage = c.overwriteStorage !== undefined
    ? c.overwriteStorage === true
    : c.observationMode !== 'authenticated_observe';
  if (c.observationMode === 'authenticated_observe' && !c.forward)
    throw new Error('authenticated_observe requires forward=true; use discovery_mock for offline stubs');
  if (c.observationMode === 'unspecified_legacy')
    console.warn('[!] observationMode missing: preserving legacy mock behaviour; select an explicit mode before interpreting evidence');
  c.apiPattern = new RegExp(c.apiPattern || '/api/|/rest/|/service/|/graphql|/gateway/');
  c.loginUrlPattern = c.loginUrlPattern || '/login';
  c.routes = c.routes || ['/'];
  c.waitMs = c.waitMs || 1200; c.perRouteMs = c.perRouteMs || 900;
  c.headless = c.headless !== false;
  c.waitUntil = c.waitUntil || 'domcontentloaded';
  c.routeTimeout = c.routeTimeout || 12000;
  c.captureResponses = c.captureResponses !== false; // record response body samples (forward mode)
  c.recordWs = c.recordWs !== false;                 // record WebSocket frames + SSE endpoints
  c.respMax = c.respMax || 600;                       // truncation length for captured bodies
  c.captureWaitMs = c.captureWaitMs || 15000;
  c.proxy = c.proxy || process.env.HTTP_PROXY || process.env.HTTPS_PROXY || '';
  (c.stubs || []).forEach(s => s._re = new RegExp(s.match));
  return c;
}

function cookieValue(v) {
  if (typeof v === 'string' && v.startsWith('b64json:'))
    return Buffer.from(v.slice(8)).toString('base64');
  if (typeof v === 'string' && v.startsWith('json:'))
    return v.slice(5);
  return v;
}

function neutralize(txt, n) {
  return neutralizeWithMeta(txt, n).text;
}

function neutralizeWithMeta(txt, n) {
  try {
    const j = JSON.parse(txt);
    if (j && typeof j === 'object') {
      const before = JSON.stringify(j);
      for (const f of n.fields) if (f in j) j[f] = n.success;
      Object.assign(j, n.flags || {});
      const text = JSON.stringify(j);
      const rewritten = text !== before;
      return { text: rewritten ? text : txt, rewritten };
    }
  } catch (e) {}
  return { text: txt, rewritten: false };
}

function clip(txt, max) {
  const text = String(txt == null ? '' : txt);
  return { text: text.slice(0, max), truncated: text.length > max };
}

function endpointUrl(raw, expectedOrigin, keepQuery = false) {
  try {
    const u = new URL(raw);
    if (!keepQuery) { u.search = ''; u.hash = ''; }
    return u.origin === expectedOrigin ? u.pathname + u.search + u.hash : u.href;
  } catch (e) { return String(raw || ''); }
}

(async () => {
  const cfg = loadCfg(process.argv[2] || 'config.json');
  const origin = new URL(cfg.baseUrl).origin;
  const wsBase = new URL(origin);
  wsBase.protocol = wsBase.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsOrigin = wsBase.origin;
  const rec = [];           // {m,u,b,resp,ct}
  const chunks = new Set();
  const ws = [];            // {url,dir,data}  WebSocket frames
  const sse = new Set();    // SSE (text/event-stream) endpoints
  const directEntries = new WeakMap();
  const directCompletions = new WeakMap();
  const responseCaptures = new Set();
  const requestHandlers = new Set();
  let recording = true;
  function completeDirect(req) {
    const pending = directCompletions.get(req);
    if (!pending) return;
    directCompletions.delete(req); responseCaptures.delete(pending.promise); pending.resolve();
  }

  if (cfg.proxy) {
    process.env.HTTP_PROXY = cfg.proxy;
    process.env.HTTPS_PROXY = cfg.proxy;
  }
  const launchArgs = ['--no-sandbox', '--disable-dev-shm-usage', '--ignore-certificate-errors'];
  if (cfg.proxy) launchArgs.push(`--proxy-server=${cfg.proxy}`);
  const browser = await puppeteer.launch({
    executablePath: cfg.chromium, headless: cfg.headless ? 'new' : false,
    args: launchArgs
  });
  const page = await browser.newPage();

  // ---- WebSocket frame capture via CDP (fetch/XHR interception can't see WS) ----
  if (cfg.recordWs) {
    try {
      const cdp = await page.target().createCDPSession();
      await cdp.send('Network.enable');
      const wsUrl = {}; // requestId -> url
      cdp.on('Network.webSocketCreated', e => { wsUrl[e.requestId] = e.url; });
      const onFrame = dir => e => {
        const p = e.response && e.response.payloadData;
        if (p != null) { const c = clip(p, cfg.respMax); ws.push({ url: endpointUrl(wsUrl[e.requestId], wsOrigin, true), dir, data: c.text, truncated: c.truncated, source: 'websocket' }); }
      };
      cdp.on('Network.webSocketFrameSent', onFrame('send'));
      cdp.on('Network.webSocketFrameReceived', onFrame('recv'));
    } catch (e) { console.log('[ws] CDP capture unavailable:', e.message); }
  }

  // Seed only the configured origin. Real-session observations preserve values
  // refreshed by the app unless overwriteStorage is explicitly requested.
  if (cfg.localStorage) {
    await page.evaluateOnNewDocument((kv, allowedOrigin, overwrite) => {
      if (location.origin !== allowedOrigin) return;
      try {
        for (const k in kv) if (overwrite || localStorage.getItem(k) === null) localStorage.setItem(k, kv[k]);
      } catch (e) {}
    }, cfg.localStorage, origin, cfg.overwriteStorage);
  }
  // fallback: block full-page navigations to the login url
  if (cfg.suppressLoginNavigations) await page.evaluateOnNewDocument((pat, allowedOrigin) => {
    if (location.origin !== allowedOrigin) return;
    const bad = u => { try { return String(u).indexOf(pat) >= 0; } catch (e) { return false; } };
    try {
      const d = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
      Object.defineProperty(Location.prototype, 'href', { configurable: true,
        get() { return d.get.call(this); },
        set(v) { if (bad(v)) return; return d.set.call(this, v); } });
      const a = Location.prototype.assign, r = Location.prototype.replace;
      Location.prototype.assign = function (v) { if (bad(v)) return; return a.call(this, v); };
      Location.prototype.replace = function (v) { if (bad(v)) return; return r.call(this, v); };
    } catch (e) {}
  }, cfg.loginUrlPattern, origin);

  // Unmodified observations use the browser's original network stack so cookies,
  // redirects and response headers are not reconstructed by a separate fetch.
  page.on('response', response => {
    const entry = directEntries.get(response.request());
    if (!entry) return;
    const capture = (async () => {
      const ct = response.headers()['content-type'] || '';
      entry.handled = 'browser_direct';
      entry.originalStatus = response.status(); entry.servedStatus = response.status(); entry.ct = ct;
      if (/text\/event-stream/i.test(ct)) {
        sse.add(entry.u); entry.streaming = true;
        return;
      }
      if (!cfg.captureResponses) return;
      try {
        const raw = clip(await response.text(), cfg.respMax);
        entry.resp = raw.text; entry.rawResp = raw.text;
        entry.truncated = raw.truncated; entry.responseBodyTruncated = raw.truncated;
      } catch (e) { entry.captureError = String(e && e.message || e); }
    })();
    responseCaptures.add(capture);
    capture.then(() => {
      responseCaptures.delete(capture); completeDirect(response.request());
    }, error => {
      entry.captureError = String(error && error.message || error);
      responseCaptures.delete(capture); completeDirect(response.request());
    });
  });
  page.on('requestfailed', req => {
    const entry = directEntries.get(req);
    if (entry) {
      entry.handled = 'browser_error';
      entry.error = (req.failure() || {}).errorText || 'browser request failed';
      completeDirect(req);
    }
  });

  await page.setRequestInterception(true);
  page.on('request', req => {
    if (!recording) return req.continue();
    const handler = (async () => {
    const u = req.url(), m = req.method();
    if (/\.js(\?|$)/.test(u) && /\/assets\/|\/static\/|\/js\//.test(u)) chunks.add(u.split('/').pop());

    // suppress fallback login navigations (after the app has bootstrapped)
    if (cfg.suppressLoginNavigations && req.isNavigationRequest() && req.frame() === page.mainFrame()
        && u.includes(cfg.loginUrlPattern) && rec.length > 3) {
      return req.respond({ status: 204, body: '' });
    }
    if (!cfg.apiPattern.test(u)) return req.continue();

    const body = req.postData();
    const requestBody = clip(body, 400);
    const entry = {
      m, u: endpointUrl(u, origin), full: u,
      b: body == null ? null : requestBody.text, requestBodyTruncated: requestBody.truncated,
      observationMode: cfg.observationMode, requestSource: 'browser-outbound',
      responseSource: null, handled: 'pending', originalStatus: null, servedStatus: null,
      rewritten: false, truncated: false, responseBodyTruncated: false,
      loginNavigationSuppressed: cfg.suppressLoginNavigations
    };
    rec.push(entry);

    // explicit stubs (menu / permission forgery) win
    const stub = cfg.stubResponses && (cfg.stubs || []).find(s => s._re.test(u));
    if (stub) {
      entry.responseSource = 'stub'; entry.handled = 'stub'; entry.servedStatus = 200; entry.stubMatch = stub.match;
      return req.respond({ status: 200, contentType: 'application/json', body: JSON.stringify(stub.body) });
    }

    if (cfg.forward && !cfg.rewriteResponses) {
      entry.responseSource = 'browser_direct'; entry.handled = 'browser_pending';
      directEntries.set(req, entry);
      let resolve;
      const promise = new Promise(done => { resolve = done; });
      directCompletions.set(req, {promise, resolve}); responseCaptures.add(promise);
      try { return await req.continue(); }
      catch (error) { completeDirect(req); throw error; }
    }

    // SSE: forwarding a text/event-stream would hang the handler — record + short-circuit
    const accept = (req.headers().accept || '');
    if (/text\/event-stream/.test(accept)) {
      sse.add(entry.u); entry.responseSource = 'sse_short_circuit'; entry.handled = 'sse_short_circuit'; entry.servedStatus = 200;
      return req.respond({ status: 200, contentType: 'application/json', body: '{}' });
    }

    if (!cfg.forward) {
      entry.responseSource = 'offline_stub'; entry.handled = 'offline_stub'; entry.servedStatus = 200;
      return req.respond({ status: 200, contentType: 'application/json',
        body: cfg.rewriteResponses ? neutralize('{"data":{},"list":[],"total":0}', cfg.neutralize) : '{"data":{},"list":[],"total":0}' });
    }
    // forward real request, then rewrite the unauthorized code field
    try {
      const headers = Object.assign({}, req.headers());
      // Chromium has already selected cookies for this request's host/path.
      // Rebuilding cfg.cookies here would leak base-site cookies to other APIs.
      const r = await fetch(u, { method: m, headers, body: (m !== 'GET' && m !== 'HEAD') ? req.postData() : undefined });
      const t = await r.text();
      const raw = clip(t, cfg.respMax);
      const served = cfg.rewriteResponses ? neutralizeWithMeta(t, cfg.neutralize) : { text: t, rewritten: false };
      entry.responseSource = 'forwarded'; entry.handled = 'forwarded';
      entry.originalStatus = r.status; entry.servedStatus = served.rewritten ? 200 : r.status;
      entry.rewritten = served.rewritten; entry.truncated = raw.truncated; entry.responseBodyTruncated = raw.truncated;
      if (cfg.captureResponses) { entry.resp = raw.text; entry.rawResp = raw.text; entry.ct = r.headers.get('content-type') || ''; }
      await req.respond({ status: entry.servedStatus, contentType: r.headers.get('content-type') || 'application/json', body: served.text });
    } catch (e) {
      entry.responseSource = 'error_fallback'; entry.handled = 'error_fallback'; entry.servedStatus = 200; entry.error = String(e && e.message || e);
      await req.respond({ status: 200, contentType: 'application/json', body: '{"response_code":0,"code":0,"data":{}}' });
    }
    })();
    requestHandlers.add(handler);
    handler.then(() => requestHandlers.delete(handler), error => {
      requestHandlers.delete(handler);
      const entry = directEntries.get(req);
      if (entry) { entry.handled = 'browser_error'; entry.error = String(error && error.message || error); }
      console.warn('[request]', String(error && error.message || error));
    });
    return handler;
  });

  // set auth cookies
  if (cfg.cookies) {
    for (const c of cfg.cookies) {
      const cookie = { name: c.name, value: cookieValue(c.value), url: origin + (c.path || '/'), path: c.path || '/' };
      for (const key of ['secure', 'httpOnly', 'sameSite', 'expires'])
        if (c[key] !== undefined) cookie[key] = c[key];
      await page.setCookie(cookie);
    }
  }

  // boot
  await page.goto(cfg.baseUrl, { waitUntil: cfg.waitUntil, timeout: 45000 }).catch(e => console.log('[goto]', e.message));
  await new Promise(r => setTimeout(r, cfg.waitMs));
  const shell = await page.evaluate(() => ({
    url: location.href,
    loginForm: !!document.querySelector('input[type=password]'),
    links: [...document.querySelectorAll('a[href^="/"]')].map(a => a.getAttribute('href'))
  }));
  console.log(`[*] after boot: url=${shell.url}  loginForm=${shell.loginForm}`);
  if (shell.loginForm) console.log('[!] still on login — recheck render-gate facts (cookies/localStorage) in config');

  // discovered menu links extend the route list
  const routes = [...new Set([...cfg.routes, ...shell.links.filter(h => h && h.length > 1)])];
  const perRoute = {};
  for (const rt of routes) {
    const before = rec.length;
    try { await page.goto(origin + rt, { waitUntil: cfg.waitUntil, timeout: cfg.routeTimeout }); } catch (e) {}
    await new Promise(r => setTimeout(r, cfg.perRouteMs));
    const fresh = [...new Set(rec.slice(before).map(r => r.m + ' ' + r.u))];
    perRoute[rt] = fresh;
  }

  recording = false;
  let deadlineTimer;
  const deadline = new Promise(resolve => { deadlineTimer = setTimeout(() => resolve(true), cfg.captureWaitMs); });
  const drained = (async () => {
    while (requestHandlers.size || responseCaptures.size)
      await Promise.allSettled([...requestHandlers, ...responseCaptures]);
    return false;
  })();
  const captureTimedOut = await Promise.race([drained, deadline]);
  clearTimeout(deadlineTimer);
  if (captureTimedOut) for (const entry of rec) {
    if (entry.handled === 'pending' || entry.handled === 'browser_pending' || (cfg.captureResponses && entry.responseSource === 'browser_direct' && !entry.streaming && entry.resp === undefined && !entry.captureError && !entry.error))
      entry.capturePendingAtWrite = true;
  }
  const uniq = [...new Set(rec.map(r => r.m + ' ' + r.u))].sort();
  const wsUniq = [...new Set(ws.map(f => f.url))].filter(Boolean).sort();
  const outdir = path.dirname(process.argv[2] || '.');
  fs.writeFileSync(path.join(outdir, 'runtime_api.json'),
    JSON.stringify({ observationMode: cfg.observationMode, rewriteResponses: cfg.rewriteResponses, stubResponses: cfg.stubResponses, overwriteStorage: cfg.overwriteStorage, suppressLoginNavigations: cfg.suppressLoginNavigations, captureTimedOut, shell, uniq, perRoute, rec, ws, wsEndpoints: wsUniq, sse: [...sse] }, null, 2));

  // Merge method + path and retain whether each entry is static, runtime, or both.
  const staticPaths = new Set();
  const staticFile = path.join(outdir, 'api_static.txt');
  if (fs.existsSync(staticFile)) fs.readFileSync(staticFile, 'utf8').split('\n').map(p => p.trim()).filter(Boolean).forEach(p => staticPaths.add(p));
  const merged = new Set();
  const runtimePaths = new Set();
  for (const endpoint of uniq) {
    const space = endpoint.indexOf(' ');
    const p = space >= 0 ? endpoint.slice(space + 1) : endpoint;
    runtimePaths.add(p);
    merged.add(endpoint + ' [' + (staticPaths.has(p) ? 'both' : 'runtime') + ']');
  }
  for (const p of staticPaths) {
    if (!runtimePaths.has(p)) merged.add('? ' + p + ' [static]');
  }
  fs.writeFileSync(path.join(outdir, 'api_merged.txt'), [...merged].sort().join('\n'));

  console.log(`[+] runtime endpoints (with method): ${uniq.length}`);
  console.log(`[+] chunks seen at runtime: ${chunks.size}`);
  if (cfg.recordWs) console.log(`[+] websocket endpoints: ${wsUniq.length} (${ws.length} frames) | SSE endpoints: ${sse.size}`);
  if (cfg.captureResponses) console.log(`[+] response bodies captured for ${rec.filter(r => r.resp != null).length}/${rec.length} calls`);
  console.log(`[+] merged endpoints (method + provenance): ${merged.size}  -> api_merged.txt`);
  console.log(`[+] full detail -> runtime_api.json (per-route + bodies + ws frames + sse)`);
  await browser.close();
})();
