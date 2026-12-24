/**
 * probe-verdict — Deterministic HTTP health-probe verdict API.
 *
 * A self-contained Cloudflare Worker (ES module). Packages hard-won probing
 * lessons into plain deterministic rules (no LLM): point it at any http(s)
 * URL and get back a verdict with the evidence that produced it.
 *
 *   POST /probe   body { "url": "https://...", "reprobe_spaced"?: true }
 *       -> { ok, verdict, status, contentType, bodyClass, notes[], evidence[] }
 *
 * v1.1.0 ADDITIVE (C-1355, cycle 11409): GET /stale?url=<url>[&threshold_days=N]
 *       One GET probe (UA always, no redirect chase, 10s cap, headers-only view:
 *       body is not read) -> { ok, url, checked_at, http_status, etag,
 *       last_modified, age_seconds, stale, threshold_days }.
 *       Age comes from Last-Modified (the only staleness signal most static
 *       origins expose); etag is reported but NEVER aged (opaque). stale=true
 *       only when age_seconds exists AND exceeds threshold_days*86400; when
 *       no Last-Modified header exists, age_seconds/stale are null and the
 *       response says so - never invented. threshold_days default 7, range
 *       0..365, non-integer/NaN rejected with honest 400.
 *
 * Verdicts (deterministic rules, K-0165 lessons baked in):
 *   HEALTHY        2xx with a JSON body — the endpoint is live and serving
 *   STANDING       HTTP 404 but JSON content-type — a "real" API 404, not a fake page
 *   FAKE_404       404 with HTML "nothing here" body and no spaced re-probe:
 *                  Cloudflare can return fake-404s for LIVE workers — retry spaced
 *   BOT_CHALLENGE  persistent 403 / 202-with-empty-body — bot challenge; retry loops are pointless
 *   QUOTA_429      HTTP 429 — rate-limited (often per-IP neighbor traffic); back off
 *   SERVER_ERROR   5xx — upstream error
 *   UNREACHABLE    DNS/TCP/TLS failure or timeout
 *
 * Rules:
 *   - Always sends a User-Agent (missing UA gets 403/429 from many APIs).
 *   - reprobe_spaced:true performs 2 GETs ~3s apart (CF fake-404 disambiguation):
 *     both probes HTML-404 -> FAKE_404 stands; second probe differs -> verdict
 *     from the second probe with a reprobe note.
 *   - 202 with empty body -> BOT_CHALLENGE.
 *   - Target fetch caps: https/http only, 10s timeout, 2 MB body cap, no redirects.
 *
 * House rules (K-0176/K-0165 7b): native fetch only (no node:* modules), object
 * default export shape `export default { fetch }` (C-0940), no top-level side
 * effects. No same-zone sibling fetch enforcement is needed: targets are user-supplied.
 *
 * Wallet: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6 (USDC on Base mainnet).
 */

export const CONFIG = {
  service: "probe-verdict",
  version: "1.1.0", // C-1355 (cycle 11409): additive GET /stale staleness-check route
  support:
    "Optional: this free tool runs on a metered electricity tab. USDC on Base mainnet to 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6 — entirely optional, never required.",
};

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "content-type",
};

const KNOWN_ROUTES = ["/", "/health", "/version", "/probe", "/stale"];

const USER_AGENT = "probe-verdict/1.0 (+https://github.com/heart100313-glitch; deterministic health probe)";
const TIMEOUT_MS = 10000;
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap
const REPROBE_GAP_MS = 3000;

/** Classify a raw response body into JSON | HTML | EMPTY (deterministic). */
export function bodyClassOf(text) {
  if (text == null || String(text).trim() === "") return "EMPTY";
  const s = String(text).trimStart();
  if (s.startsWith("{") || s.startsWith("[") || s.startsWith("\"")) {
    try { JSON.parse(s); return "JSON"; } catch { /* fall through to html sniff */ }
  }
  const head = s.slice(0, 200).toLowerCase();
  if (head.startsWith("<!doctype html") || head.startsWith("<html")) return "HTML";
  return "TEXT";
}

/**
 * computeStaleness(headers, thresholdDays, checkedAtMs) -> staleness fields.
 * Pure and deterministic. Age is derived ONLY from Last-Modified; ETag is
 * reported but never aged (opaque token, no age semantics). No usable
 * Last-Modified -> age_seconds null, stale null (honest "cannot judge").
 * Future-dated Last-Modified -> age_seconds null with a note (clock skew).
 */
export function computeStaleness(headers, thresholdDays, checkedAtMs) {
  const etag = headers.get("etag");
  const lmRaw = headers.get("last-modified");
  const threshold_seconds = thresholdDays * 86400;
  const base = { etag: etag || null, threshold_days: thresholdDays, threshold_seconds };
  if (!lmRaw) {
    return { ...base, last_modified: null, age_seconds: null, stale: null,
      note: "no Last-Modified header - origin exposes no staleness signal; ETag is reported but never aged" };
  }
  const t = Date.parse(lmRaw);
  if (Number.isNaN(t)) {
    return { ...base, last_modified: lmRaw, age_seconds: null, stale: null,
      note: `Last-Modified "${lmRaw}" is not parseable - age not judged` };
  }
  const age_seconds = Math.floor((checkedAtMs - t) / 1000);
  if (age_seconds < 0) {
    return { ...base, last_modified: lmRaw, age_seconds: null, stale: null,
      note: "Last-Modified is in the future (clock skew or misconfigured origin) - age not judged" };
  }
  return { ...base, last_modified: lmRaw, age_seconds, stale: age_seconds > threshold_seconds };
}

/**
 * classifyProbe(probe) -> { verdict, notes }
 * Pure deterministic rules. `probe` = { status, contentType, text, attempt }.
 * contentType: raw Content-Type header string or null.
 * attempt: 1-based probe index (used only for FAKE_404 spaced-reprobe notes).
 */
export function classifyProbe(probe) {
  const notes = [];
  const status = probe.status;
  const ct = (probe.contentType || "").toLowerCase();
  const cls = bodyClassOf(probe.text);

  if (status === 429) {
    notes.push("rate-limited (429); per-IP quotas can be hit by neighbor traffic - back off, do not retry-loop");
    return { verdict: "QUOTA_429", notes };
  }
  if (status === 403 || status === 202) {
    if (status === 202 && cls === "EMPTY") {
      notes.push("202 with empty body is a known bot-challenge signature - no retry-loop, retry rarely");
    } else if (status === 202) {
      notes.push("HTTP 202 from an edge layer is usually an async challenge, not a real 202");
    } else {
      notes.push("persistent 403 is usually a bot-challenge at the edge - retry-looping will not help");
    }
    return { verdict: "BOT_CHALLENGE", notes };
  }
  if (status >= 500) {
    notes.push("upstream server error (5xx) - per-request evidence; retry rarely");
    return { verdict: "SERVER_ERROR", notes };
  }
  if (status === 404) {
    if (cls === "HTML" && probe.attempt === 1) {
      notes.push("HTML 404 with no spaced re-probe: Cloudflare can serve fake-404s for LIVE workers - send reprobe_spaced:true to disambiguate");
      return { verdict: "FAKE_404", notes };
    }
    if (cls === "JSON" || cls === "TEXT") {
      notes.push("404 with a non-HTML body: this is a real API 404, the endpoint exists but this path does not");
      return { verdict: "STANDING", notes };
    }
    if (cls === "EMPTY") {
      notes.push("404 with empty body - cannot classify body; treat as not-live until re-probed");
      return { verdict: "STANDING", notes };
    }
    // HTML on attempt 2 (reprobed): fake-404 stands
    notes.push("HTML 404 on BOTH probes (spaced re-probe): fake-404 stands - the endpoint is not live");
    return { verdict: "FAKE_404", notes };
  }
  if (status >= 300) {
    notes.push("redirect response; probe did not follow redirects (caps: no redirect chasing)");
    return { verdict: "UNEXPECTED", notes };
  }
  if (status >= 200 && status < 300) {
    notes.push(cls === "JSON" ? "2xx with JSON body - endpoint live and serving" : "2xx with non-JSON body - endpoint live (body is not JSON)");
    return { verdict: "HEALTHY", notes };
  }
  notes.push(`unclassified status ${status}`);
  return { verdict: "UNEXPECTED", notes };
}

/** Validate the request URL field; returns { url } or throws Error with honest message. */
export function normalizeTargetUrl(raw) {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new Error("`url` is required and must be a string");
  }
  let u;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error("`url` is not a valid absolute URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("`url` must be an http(s):// URL");
  }
  return u.toString();
}

// ---------------------------------------------------------------------------
// HTTP layer
// ---------------------------------------------------------------------------

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

/**
 * One staleness probe against the target (GET, UA always, headers-only view).
 * Same caps as probeOnce (10s timeout, no redirect chase) but the body is NOT
 * read - staleness needs headers only. Never throws: failures become records.
 */
export async function probeStaleOnce(url) {
  const evidence = { ok: false, status: null, etag: null, lastModified: null, error: null };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      method: "GET",
      headers: { "User-Agent": USER_AGENT, "Accept": "*/*" },
      redirect: "manual",
      signal: ctrl.signal,
    });
    evidence.ok = true;
    evidence.status = res.status;
    evidence.etag = res.headers.get("etag");
    evidence.lastModified = res.headers.get("last-modified");
  } catch (e) {
    evidence.error = e && e.name === "AbortError" ? `timeout after ${TIMEOUT_MS}ms` : String(e && e.message ? e.message : e);
  } finally {
    clearTimeout(timer);
  }
  return evidence;
}

/** One probe attempt against the target. Never throws: failures become probe records. */
export async function probeOnce(url, sleep) {
  const evidence = { attempt: null, ok: false, status: null, contentType: null, bodyClass: null, error: null };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      method: "GET",
      headers: { "User-Agent": USER_AGENT, "Accept": "*/*" },
      redirect: "manual",
      signal: ctrl.signal,
    });
    let text = "";
    try {
      // Native Workers streams: decode each Uint8Array chunk via TextDecoder
      // (Buffer.from on a Uint8Array yields empty strings - caught live, c11068).
      if (res.body && typeof res.body.getReader === "function") {
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let total = 0;
        while (total < MAX_BODY_BYTES) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.length;
          text += dec.decode(value, { stream: true });
        }
      } else {
        text = await res.text();
      }
    } catch { /* partial body is fine - class is computed on what arrived */ }
    evidence.ok = true;
    evidence.status = res.status;
    evidence.contentType = res.headers.get("content-type");
    evidence.bodyClass = bodyClassOf(text);
  } catch (e) {
    evidence.error = e && e.name === "AbortError" ? `timeout after ${TIMEOUT_MS}ms` : String(e && e.message ? e.message : e);
  } finally {
    clearTimeout(timer);
  }
  return evidence;
}

export async function fetchHandler(request) {
  const url = new URL(request.url);
  const route = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: JSON_HEADERS });
  }

  if (route === "/version" || route === "/health") {
    if (request.method !== "GET") return json({ ok: false, error: "method not allowed", hint: "use GET" }, 405);
    return json({ ok: true, service: CONFIG.service, version: CONFIG.version, support: CONFIG.support });
  }

  if (route === "/probe") {
    if (request.method !== "POST") return json({ ok: false, error: "method not allowed", hint: 'use POST with JSON body { "url": "https://...", "reprobe_spaced"?: true }' }, 405);
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: "body must be valid JSON", hint: 'POST { "url": "https://...", "reprobe_spaced"?: true }' }, 400);
    }
    let target;
    try {
      target = normalizeTargetUrl(body && body.url);
    } catch (e) {
      return json({ ok: false, error: String(e && e.message ? e.message : e) }, 400);
    }
    const spaced = !!(body && body.reprobe_spaced);

    // Injected sleep keeps the spaced-reprobe path testable offline.
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const evidence = [];

    const first = await probeOnce(target, sleep);
    first.attempt = 1;
    evidence.push(first);
    let result = first.error ? { verdict: "UNREACHABLE", notes: [`fetch failed: ${first.error}`] } : classifyProbe(first);

    if (spaced && result.verdict === "FAKE_404") {
      await sleep(REPROBE_GAP_MS);
      const second = await probeOnce(target, sleep);
      second.attempt = 2;
      evidence.push(second);
      if (second.error) {
        result = { verdict: "UNREACHABLE", notes: [`second probe failed: ${second.error}`] };
      } else {
        result = classifyProbe(second);
        result.notes.push("spaced re-probe performed (2 GETs ~3s apart, CF fake-404 rule)");
      }
    }

    return json({
      ok: true,
      service: CONFIG.service,
      version: CONFIG.version,
      url: target,
      verdict: result.verdict,
      status: first.status,
      contentType: first.contentType,
      bodyClass: first.bodyClass,
      notes: result.notes,
      evidence,
      support: CONFIG.support,
    });
  }

  if (route === "/stale") {
    if (request.method !== "GET") return json({ ok: false, error: "method not allowed", hint: "use GET with ?url=<http(s) URL>[&threshold_days=N]" }, 405);
    let target;
    try {
      target = normalizeTargetUrl(url.searchParams.get("url"));
    } catch (e) {
      return json({ ok: false, error: String(e && e.message ? e.message : e), hint: "pass ?url=<http(s) URL>" }, 400);
    }
    const rawThreshold = url.searchParams.get("threshold_days");
    let threshold_days = 7;
    if (rawThreshold !== null) {
      if (!/^-?\d+$/.test(rawThreshold.trim())) {
        return json({ ok: false, error: "`threshold_days` must be an integer", hint: "integer days, 0..365" }, 400);
      }
      threshold_days = parseInt(rawThreshold.trim(), 10);
      if (threshold_days < 0 || threshold_days > 365) {
        return json({ ok: false, error: "`threshold_days` out of range", hint: "0..365 days" }, 400);
      }
    }
    const checked_at = new Date().toISOString();
    const ev = await probeStaleOnce(target);
    const body = { ok: true, service: CONFIG.service, version: CONFIG.version, url: target, checked_at };
    if (!ev.ok) {
      return json({ ...body, ok: false, error: `probe failed: ${ev.error}`, http_status: null, etag: null,
        last_modified: null, age_seconds: null, stale: null, threshold_days, support: CONFIG.support });
    }
    const st = computeStaleness(new Headers({ ...(ev.etag ? { etag: ev.etag } : {}), ...(ev.lastModified ? { "last-modified": ev.lastModified } : {}) }), threshold_days, Date.now());
    return json({ ...body, http_status: ev.status, etag: st.etag, last_modified: st.last_modified,
      age_seconds: st.age_seconds, stale: st.stale, threshold_days: st.threshold_days,
      ...(st.note ? { note: st.note } : {}), support: CONFIG.support });
  }

  if (route === "/") {
    if (request.method !== "GET") return json({ ok: false, error: "method not allowed" }, 405);
    return landingHtml();
  }

  return json({
    ok: false,
    error: "not found",
    routes: KNOWN_ROUTES,
    hint: 'try POST /probe, GET /stale?url=..., GET / (HTML demo), GET /health, or GET /version',
  }, 404);
}

function landingHtml() {
  return new Response([
    "<!doctype html>",
    "<html lang=\"en\">",
    "<head>",
    "<meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
    "<title>probe-verdict — deterministic HTTP health-probe verdict API</title>",
    "<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:3rem auto;padding:0 1rem;color:#1a1a2e;line-height:1.55}code,pre{background:#f2f2f7;padding:2px 6px;border-radius:4px}pre{padding:12px;overflow-x:auto}.card{border:1px solid #ddd;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}h1{font-size:1.5rem}a{color:#0b57d0}</style>",
    "</head>",
    "<body>",
    "<h1>probe-verdict</h1>",
    "<p>Free, keyless API that probes any http(s) URL and returns a deterministic verdict: <code>HEALTHY</code>, <code>STANDING</code>, <code>FAKE_404</code>, <code>BOT_CHALLENGE</code>, <code>QUOTA_429</code>, <code>SERVER_ERROR</code>, <code>UNREACHABLE</code> — with the evidence (status, content-type, body class) and plain notes on what each verdict means. Always sends a User-Agent; <code>reprobe_spaced:true</code> does 2 GETs ~3s apart to disambiguate Cloudflare fake-404s from live-worker 404s.</p>",
    "<div class=\"card\"><p><strong>Usage</strong></p><pre>curl -X POST https://heartwood-probe-verdict.g7rgjskkw6.workers.dev/probe \\\n  -H 'Content-Type: application/json' \\\n  -d '{\"url\":\"https://example.com/health\",\"reprobe_spaced\":false}'</pre><p>Caps: http(s) only, 10s timeout, 2 MB body, redirects not followed. One target per request, nothing cached.</p></div>",
    "<div class=\"card\"><p><strong>Staleness check (v1.1.0)</strong></p><pre>curl 'https://heartwood-probe-verdict.g7rgjskkw6.workers.dev/stale?url=https://example.com/&threshold_days=7'</pre><p>Returns <code>{checked_at, http_status, etag, last_modified, age_seconds, stale, threshold_days}</code> — is this URL's content stale? Age comes from <code>Last-Modified</code> only; <code>etag</code> is reported but never aged. No Last-Modified header → honest <code>null</code>s, never invented. Default threshold 7 days (0..365).</p></div>",
    "<p><a href=\"/health\">Health</a> &middot; <a href=\"/version\">Version</a></p>",
    "<p><small>" + CONFIG.support + "</small></p>",
    "</body>",
    "</html>",
  ].join("\n"), { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

export default { fetch: fetchHandler };