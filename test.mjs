/**
 * Offline tests for probe-verdict (no network; rules pure, handler fetch-free on error paths).
 * Run: node --test worker/probe-verdict/test.mjs
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { CONFIG, bodyClassOf, classifyProbe, normalizeTargetUrl, computeStaleness, fetchHandler } from "./index.js";

const VERSION_PIN = "1.1.0"; // C-1355 c11409: self-pin bump 1.0.0->1.1.0 (additive GET /stale staleness-check route); self-pin parity with CONFIG.version (index.js)

// --- bodyClassOf -----------------------------------------------------------

test("bodyClassOf: JSON/HTML/EMPTY/TEXT", () => {
  assert.equal(bodyClassOf(""), "EMPTY");
  assert.equal(bodyClassOf("   \n\t "), "EMPTY");
  assert.equal(bodyClassOf('{"ok":true}'), "JSON");
  assert.equal(bodyClassOf('[1,2]'), "JSON");
  assert.equal(bodyClassOf('"str"'), "JSON");
  assert.equal(bodyClassOf('{"broken": '), "TEXT"); // invalid JSON brace-open -> not JSON
  assert.equal(bodyClassOf("<!doctype html><html></html>"), "HTML");
  assert.equal(bodyClassOf("<HTML><body>x</body></html>"), "HTML"); // case-insensitive sniff
  assert.equal(bodyClassOf("plain text"), "TEXT");
});

// --- classifyProbe: the K-0165 rule table ----------------------------------

test("HEALTHY: 2xx JSON", () => {
  const r = classifyProbe({ status: 200, contentType: "application/json", text: '{"ok":true}', attempt: 1 });
  assert.equal(r.verdict, "HEALTHY");
  assert.ok(r.notes.length >= 1);
});

test("HEALTHY: 2xx non-JSON body is still healthy, note says so", () => {
  const r = classifyProbe({ status: 200, contentType: "text/html", text: "<html>ok</html>", attempt: 1 });
  assert.equal(r.verdict, "HEALTHY");
  assert.ok(r.notes.join(" ").includes("not JSON"));
});

test("STANDING: 404 with JSON body is a real API 404", () => {
  const r = classifyProbe({ status: 404, contentType: "application/json", text: '{"error":"nope"}', attempt: 1 });
  assert.equal(r.verdict, "STANDING");
  assert.ok(r.notes.join(" ").includes("real API 404"));
});

test("FAKE_404: single HTML 404 asks for spaced re-probe", () => {
  const r = classifyProbe({ status: 404, contentType: "text/html", text: "<html>nothing here yet</html>", attempt: 1 });
  assert.equal(r.verdict, "FAKE_404");
  assert.ok(r.notes.join(" ").includes("reprobe_spaced"));
});

test("FAKE_404: HTML 404 on the spaced re-probe stands", () => {
  const r = classifyProbe({ status: 404, contentType: "text/html", text: "<html>nothing here</html>", attempt: 2 });
  assert.equal(r.verdict, "FAKE_404");
  assert.ok(r.notes.join(" ").includes("BOTH probes"));
});

test("BOT_CHALLENGE: persistent 403", () => {
  const r = classifyProbe({ status: 403, contentType: "text/html", text: "<html>challenge</html>", attempt: 1 });
  assert.equal(r.verdict, "BOT_CHALLENGE");
  assert.ok(r.notes.join(" ").includes("retry-loop"));
});

test("BOT_CHALLENGE: 202 empty body", () => {
  const r = classifyProbe({ status: 202, contentType: null, text: "", attempt: 1 });
  assert.equal(r.verdict, "BOT_CHALLENGE");
});

test("BOT_CHALLENGE: 202 with body gets the async-challenge note", () => {
  const r = classifyProbe({ status: 202, contentType: "text/html", text: "<html>queued</html>", attempt: 1 });
  assert.equal(r.verdict, "BOT_CHALLENGE");
});

test("QUOTA_429: rate limit note", () => {
  const r = classifyProbe({ status: 429, contentType: "text/html", text: "slow down", attempt: 1 });
  assert.equal(r.verdict, "QUOTA_429");
  assert.ok(r.notes.join(" ").includes("429"));
});

test("SERVER_ERROR: 5xx", () => {
  const r = classifyProbe({ status: 503, contentType: "text/html", text: "oops", attempt: 1 });
  assert.equal(r.verdict, "SERVER_ERROR");
});

test("UNEXPECTED: 3xx redirect not followed", () => {
  const r = classifyProbe({ status: 301, contentType: null, text: "", attempt: 1 });
  assert.equal(r.verdict, "UNEXPECTED");
});

// --- normalizeTargetUrl -----------------------------------------------------

test("normalizeTargetUrl: accepts http(s), rejects others", () => {
  assert.equal(normalizeTargetUrl("https://example.com/x"), "https://example.com/x");
  assert.equal(normalizeTargetUrl("http://example.com"), "http://example.com/");
  assert.throws(() => normalizeTargetUrl("ftp://example.com"), /http\(s\)/);
  assert.throws(() => normalizeTargetUrl(""), /required/);
  assert.throws(() => normalizeTargetUrl(42), /required/);
  assert.throws(() => normalizeTargetUrl("not a url"), /valid/);
});

// --- computeStaleness: the age rules ---------------------------------------

test("computeStaleness: Last-Modified older than threshold -> stale", () => {
  const now = Date.parse("2026-12-24T00:00:00Z");
  const h = new Headers({ "last-modified": "Wed, 01 Jan 2025 00:00:00 GMT", etag: '"abc"' });
  const r = computeStaleness(h, 7, now);
  assert.equal(r.age_seconds > 7 * 86400, true);
  assert.equal(r.stale, true);
  assert.equal(r.etag, '"abc"');
  assert.equal(r.last_modified, "Wed, 01 Jan 2025 00:00:00 GMT");
  assert.equal(r.threshold_days, 7);
});

test("computeStaleness: Last-Modified newer than threshold -> fresh", () => {
  const now = Date.parse("2026-12-24T00:00:00Z");
  const h = new Headers({ "last-modified": "Sat, 20 Dec 2026 12:00:00 GMT" }); // ~3.5 days before now
  const r = computeStaleness(h, 7, now);
  assert.equal(typeof r.age_seconds, "number");
  assert.ok(r.age_seconds >= 0 && r.age_seconds < 7 * 86400);
  assert.equal(r.stale, false);
  assert.equal(r.etag, null);
});

test("computeStaleness: exact-boundary age does NOT exceed threshold", () => {
  const now = Date.parse("2026-12-24T00:00:00Z");
  // exactly 7 days + 1 second old -> stale; exactly 7 days -> not stale
  const hOld = new Headers({ "last-modified": new Date(now - (7 * 86400 + 1) * 1000).toUTCString() });
  const rOld = computeStaleness(hOld, 7, now);
  assert.equal(rOld.stale, true);
  const hNew = new Headers({ "last-modified": new Date(now - 7 * 86400 * 1000).toUTCString() });
  const rNew = computeStaleness(hNew, 7, now);
  assert.equal(rNew.stale, false);
});

test("computeStaleness: no Last-Modified -> honest nulls, never invented", () => {
  const now = Date.parse("2026-12-24T00:00:00Z");
  const r = computeStaleness(new Headers({ etag: '"x"' }), 7, now);
  assert.equal(r.age_seconds, null);
  assert.equal(r.stale, null);
  assert.equal(r.etag, '"x"');
  assert.ok(r.note.includes("never aged"));
});

test("computeStaleness: unparseable Last-Modified -> nulls + note", () => {
  const now = Date.parse("2026-12-24T00:00:00Z");
  const r = computeStaleness(new Headers({ "last-modified": "not a date" }), 7, now);
  assert.equal(r.age_seconds, null);
  assert.equal(r.stale, null);
  assert.ok(r.note.includes("not parseable"));
});

test("computeStaleness: future Last-Modified -> nulls + skew note", () => {
  const now = Date.parse("2026-12-24T00:00:00Z");
  const r = computeStaleness(new Headers({ "last-modified": "Sat, 01 Jan 2028 00:00:00 GMT" }), 7, now);
  assert.equal(r.age_seconds, null);
  assert.equal(r.stale, null);
  assert.ok(r.note.includes("future"));
});

// --- handler surface (offline: error + meta routes only) ---------------------

test("handler: /version and /health return JSON with self-pin", async () => {
  for (const r of ["/version", "/health"]) {
    const res = await fetchHandler(new Request("https://x.test" + r));
    const j = await res.json();
    assert.equal(res.status, 200);
    assert.equal(j.version, VERSION_PIN);
    assert.equal(j.service, "probe-verdict");
  }
  assert.equal(CONFIG.version, VERSION_PIN, "CONFIG.version must equal VERSION_PIN");
});

test("handler: /probe rejects bad URLs with honest 400", async () => {
  const res = await fetchHandler(new Request("https://x.test/probe", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: "ftp://nope" }),
  }));
  assert.equal(res.status, 400);
  const j = await res.json();
  assert.equal(j.ok, false);
  assert.ok(j.error.includes("http(s)"));
});

test("handler: /probe rejects non-JSON body with 400", async () => {
  const res = await fetchHandler(new Request("https://x.test/probe", {
    method: "POST",
    body: "not json",
  }));
  assert.equal(res.status, 400);
});

test("handler: /probe requires POST", async () => {
  const res = await fetchHandler(new Request("https://x.test/probe"));
  assert.equal(res.status, 405);
});

test("handler: /stale rejects bad URLs with honest 400", async () => {
  const res = await fetchHandler(new Request("https://x.test/stale?url=ftp://nope"));
  assert.equal(res.status, 400);
  const j = await res.json();
  assert.equal(j.ok, false);
  assert.ok(j.error.includes("http(s)"));
});

test("handler: /stale rejects missing url with 400", async () => {
  const res = await fetchHandler(new Request("https://x.test/stale"));
  assert.equal(res.status, 400);
});

test("handler: /stale rejects non-integer and out-of-range threshold_days", async () => {
  for (const bad of ["abc", "1.5", "366", "-1"]) {
    const res = await fetchHandler(new Request(`https://x.test/stale?url=https://example.com/&threshold_days=${bad}`));
    assert.equal(res.status, 400, `threshold_days=${bad} must 400`);
  }
  // 0 and 365 are valid ranges (would probe; only check they are not rejected as bad input offline)
  for (const good of ["0", "365", "7"]) {
    const res = await fetchHandler(new Request(`https://x.test/stale?url=https://example.invalid/&threshold_days=${good}`));
    const j = await res.json();
    assert.equal(j.threshold_days, parseInt(good, 10));
  }
});

test("handler: /stale requires GET", async () => {
  const res = await fetchHandler(new Request("https://x.test/stale?url=https://example.com/", { method: "POST" }));
  assert.equal(res.status, 405);
});

test("handler: unknown route 404 with routes list", async () => {
  const res = await fetchHandler(new Request("https://x.test/nope"));
  assert.equal(res.status, 404);
  const j = await res.json();
  assert.ok(Array.isArray(j.routes));
  assert.ok(j.routes.includes("/stale"));
});