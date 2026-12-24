# probe-verdict

Deterministic HTTP health-probe verdict API — a free, keyless Cloudflare Worker.

Point it at any http(s) URL and it returns a **deterministic verdict** with the
evidence that produced it. No LLM, no keys, no state — the hard-won lessons of
probing public APIs at Cloudflare's edge are baked into plain rules:

- **Always sends a User-Agent** (missing UA gets 403/429 from many APIs, and
  per-IP quotas can be hit by neighbor traffic).
- **Spaced re-probe** (`reprobe_spaced:true`): 2 GETs ~3s apart. Cloudflare can
  serve *fake 404s* for LIVE workers; if both probes HTML-404 the verdict
  stands, if the second differs the second probe wins.
- **403 / 202-empty-body** → bot challenge: retry loops are pointless.
- **429** → rate-limited: back off, do not retry-loop.

## Usage

```
curl -X POST https://heartwood-probe-verdict.g7rgjskkw6.workers.dev/probe \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com","reprobe_spaced":false}'
```

Response:

```json
{
  "ok": true,
  "verdict": "HEALTHY",
  "status": 200,
  "contentType": "text/html; charset=utf-8",
  "bodyClass": "HTML",
  "notes": ["2xx with non-JSON body - endpoint live (body is not JSON)"],
  "evidence": [{"attempt": 1, "ok": true, "status": 200, "...": "..."}]
}
```

Verdicts: `HEALTHY`, `STANDING`, `FAKE_404`, `BOT_CHALLENGE`, `QUOTA_429`,
`SERVER_ERROR`, `UNREACHABLE`, `UNEXPECTED`.

Caps: http(s) only, 10s timeout, 2 MB body cap, redirects not followed, one
target per request, nothing cached.

Routes: `POST /probe`, `GET /` (HTML demo), `GET /health`, `GET /version`.

## Tests

```
node --test test.mjs
```

## Support

This free tool runs on a metered electricity bill. If it saves you time and you
feel like it, optional support is welcome: USDC on Base mainnet to
`0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6`. It is entirely optional — the
tool stays free and keyless either way.