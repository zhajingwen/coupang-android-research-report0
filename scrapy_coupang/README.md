**English** | [中文](README.zh-CN.md)

# scrapy_coupang — personalized home-feed collector (Scrapy + scrapy-impersonate)

A standard Scrapy project that collects Coupang's **personalized home feed**
(`/modular/v1/pages/32/home/main`) and writes every normalized product into
**SQLite** (`data/coupang.db`, single `products` table).

It does **not** re-implement any of the reverse-engineering work — it reuses the
repo's existing, validated modules under `crawler/` (via `scrapy_coupang/_crawlerlib.py`):

| concern | reused from |
|---|---|
| device-free `x-cp-s` + `X-Signature` signing | `crawler/live_headers.build_offline_headers` |
| Korea egress proxy rotation (L2 geo gate) | `crawler/proxies.ProxyPool` |
| product normalization (3 feed shapes merged) | `crawler/home_normalize.extract_products` |
| lazy-widget + pagination targets | `crawler/fetch_async_widgets.async_targets` / `next_page` |

## How it works

- **scrapy-impersonate** is the download handler, so each request carries a real
  Chrome TLS fingerprint (passes the Akamai L1 gate) — same `curl_cffi` engine the
  repo's one-off scripts use.
- **`CoupangSignMiddleware`** signs every cmapi request *in `process_request`*, so
  each attempt — including Scrapy retries — gets a **freshly minted** `x-cp-s`
  (new `c3`/`c9`/`s1`), sidestepping the token's anti-replay window.
- **`KRProxyMiddleware`** rotates a Korean proxy per request.
- **`home_main` spider** walks the feed's embedded products, every
  `asyncProductUris` widget list, and the `nextUrl` pagination — all freshly signed.
- **`SqliteProductPipeline`** UPSERTs products by `productId` (name-keyed fallback
  for price-only rows); non-null values never get clobbered, `first_seen` is kept
  and `last_seen` bumped each run.

## Install

```bash
# from the repo root, into the repo's .venv
uv pip install -r requirements-scrapy.txt     # scrapy, scrapy-impersonate
# (curl_cffi + unicorn from crawler/requirements.txt must also be installed —
#  they back the offline s1 signer)
```

## Run

```bash
# 1) load the one-time device credentials (cannot be generated from code)
set -a; . ./.env; set +a          # from the repo root

cd scrapy_coupang

# 2a) LIVE — collect the personalized home feed (needs a KR proxy in crawler/proxies.txt)
scrapy crawl home_main                       # all home/main paths from the capture
scrapy crawl home_main -a path='/modular/v1/pages/32/home/main?...'
scrapy crawl home_main -a pages=6            # follow up to 6 next-page hops

# 2b) OFFLINE — parse already-saved feed files into SQLite (no network, no signing)
scrapy crawl home_main -a files='../data/home_feed_live_*.json'
```

## Inspect the result

```bash
sqlite3 ../data/coupang.db \
  "SELECT productId, name, salePrice, discountPct FROM products LIMIT 10"
sqlite3 ../data/coupang.db "SELECT COUNT(*) FROM products"
```

## Spider arguments

| `-a` arg | default | meaning |
|---|---|---|
| `path` | (capture, else `/modular/v1/pages/32/home/main`) | one home/main path to start from |
| `pages` | `4` | max `nextUrl` pagination hops to follow |
| `files` | — | offline: glob(s) of saved feed JSON to parse instead of fetching |
| `capture` | `data/home_request_capture.json` | capture to read home paths from (live) |

Config lives in `scrapy_coupang/settings.py` (concurrency 2, AutoThrottle on,
`COUPANG_DB` for the SQLite path — overridable via the `COUPANG_DB` env var).
