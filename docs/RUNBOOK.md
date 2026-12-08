# RUNBOOK — how to start on this machine, and how to hit every reachable endpoint

> **English** | [中文](RUNBOOK.zh-CN.md)

> This project **is not a long-running service**: no web server, no port to listen on.
> "Starting" = prepare the Python env → run the offline self-checks → self-sign and really
> fire against `cmapi.coupang.com` as needed.
> All commands were tested on this machine (macOS); results are in §7.

---

## 0. Environment (one-time)

The repo ships a `.venv` (Python 3.11.13) with `unicorn` installed (the emulator required for
offline signing). This machine added the `curl_cffi` needed for live:

```bash
cd /Users/test/Downloads/coupang-android-research-report-main
uv pip install --python .venv/bin/python "curl_cffi>=0.7"   # 0.17.0 installed
```

- `unicorn` → offline `s1` signing (runs `libcdssdk.so`'s enc)
- `curl_cffi` → live only (the TLS fingerprint that gets past Akamai)
- `frida` → only when "using a real device as the signing oracle" (not installed here, not needed)

> The pure-offline parts (`signer.py` / `xcps.py` / `s1_cascade.py` / `coupang_crawler.py` default
> mode) also run under the system `python3`, zero dependencies.

---

## 1. Offline self-check (no network, 30 s)

```bash
cd /Users/test/Downloads/coupang-android-research-report-main

.venv/bin/python crawler/signer.py        # X-Signature pure function: 2 sample sets
.venv/bin/python crawler/xcps.py          # x-cp-s deterministic fields vs a real token → PASS
.venv/bin/python crawler/s1_cascade.py    # s1 = SHA256(serialize(H0,H1)) → 14/14
.venv/bin/python crawler/test_seam_parity.py
```

Device-free end-to-end `s1` (runs the repo's bundled `.so` under Unicorn; the so path must be set):

```bash
export SO=$(pwd)/crawler/frida_signer/enc_oracle/libs_all/lib/arm64-v8a/libcdssdk.so
CP_SO=$SO CDSSDK_SO=$SO .venv/bin/python crawler/verify_s1_e2e.py     # → 16/16 PASS
```

> Without `CDSSDK_SO`, `verify_s1_e2e.py` has a hard-coded **external old path** and will print
> `[skip]` and exit 0 — a `[skip]` is NOT a pass, it means it didn't run.

---

## 2. Offline collection (parse already-captured JSON, no network)

```bash
# default: the repo's bundled Nike snapshot → data/products.jsonl
python3 crawler/coupang_crawler.py --brand "나이키" --category "운동화/의류"

# parse any saved response (e.g. a live response the probe saved)
.venv/bin/python crawler/coupang_crawler.py --src data/probe_live/brandshop.json --brand "나이키" --out /tmp/bs.jsonl

# parse a multi-shape feed like home/main (DYNAMIC_TEMPLATE / UWIDGET / RDS merged)
.venv/bin/python crawler/home_normalize.py data/home_feed_live_*.json
.venv/bin/python crawler/home_normalize.py --jsonl /tmp/home.jsonl data/home_feed_live_*.json
```

`home_normalize.py` only recognizes the home-feed shape; feeding it a `brand-shop` response yields
0 records — that's normal, use `coupang_crawler.py --src` for brand-shop.

---

## 3. Hitting real endpoints (self-sign + really fire)

The single main entry is `crawler/probe_endpoints.py`. It **freshly signs** `X-Signature` + `x-cp-s`
(offline s1 signer) per route, prints each response's `rCode` / byte count / product-card count, and
lands the raw responses in `data/probe_live/<id>.json`.

### 3.1 One-time credentials (no phone needed; taken from an in-repo capture)

Recommended: one command freezes 5 credentials (`pcid / c4 / c7 / s6 / coupang-app`) + the `.so` path
into `.env` (`chmod 600`, gitignored). `crawl.sh` / `live_fetch.py` / `probe_endpoints.py` then read it:

```bash
python3 crawler/make_env.py       # reads data/home_request_capture.json → writes ./.env
set -a; . ./.env; set +a          # source manually when using env in the current shell (crawl.sh auto-sources)
```

Manual way (equivalent):

```bash
export CP_PCID=17957745415263935439341      # = the digit install id at coupang-app.split('|')[12]
export CP_COUPANG_APP=$(python3 -c "import json;c=json.load(open('data/home_request_capture.json'));print([r for r in c['grab'] if 'home/main' in r['url']][0]['headers']['coupang-app'])")
```

- `CP_PCID`'s exact position = `coupang-app` descriptor **`split('|')[12]`** (a digit string, **not** the
  `parts[6]`/`parts[9]` UUID/hex). Recomputing `X-Signature` with `x-timestamp` hits historical requests
  byte-exact (see [`tools/grab_credential.md`](../tools/grab_credential.md)). You can also leave it unset
  and let the script read `wl_pcid` via `adb` (needs a device/emulator).
- `c4 / c7 / s6` the script parses itself from `data/home_request_capture.json`; `make_env.py` writes them
  into `.env` as well.

### 3.2 Three ways to invoke

```bash
# (a) all 33, via the KR proxy pool (crawler/proxies.txt, default)
.venv/bin/python crawler/probe_endpoints.py --out data/endpoint_probe_kr.json

# (b) direct (measured identical to KR egress; recommended, simplest)
.venv/bin/python crawler/probe_endpoints.py --direct --out data/endpoint_probe_direct.json

# (c) by group / by single id
.venv/bin/python crawler/probe_endpoints.py --direct --only intro
.venv/bin/python crawler/probe_endpoints.py --direct --only brandshop,home_main,brandshop_p2
.venv/bin/python crawler/probe_endpoints.py --direct --only product        # whole group

# (d) anonymous control (X-Signature only, no x-cp-s)
.venv/bin/python crawler/probe_endpoints.py --direct --only brandshop,home_main \
        --anon brandshop,home_main --out data/endpoint_probe_anon.json
```

`--only` accepts a **target id** or a **group name**:

| group | ids |
|---|---|
| session | intro, categories_all |
| product | brandshop, home_main, home_p1, home_p2, brandshop_p2, brandshop_adidas, reco_feeds |
| pdp | pdp_2333, widget_2356, module_10086, overlay_12631, handlebar_12434, search_home_43, atf_ads_47 |
| discovery | discovery_598, viewer_search_12384, global_cat_12383, home_cat_10102, var_templates_112234 |
| widget | nudge_555, promo_header_10099, first_review_10057, splash_12752, lapse_125728, notice_13017, msgbox_5553, featureflag_12531, searchbar_125724 |
| review | review_best, review_rating |
| cart | cart_count |

### 3.3 Continuous collection (brand-shop by brand + pagination)

One-shot (recommended, once `.env` is generated):

```bash
./crawl.sh --brand "나이키" --pages 5 --out data/nike.jsonl
./crawl.sh --brand "Adidas" --pages 10 --category shoes --out data/adidas.jsonl
```

`crawl.sh` auto-`source`s `.env`, runs `coupang_crawler.py --live`, passes all flags through, and
auto-paginates by `nextPageKey`. The equivalent manual form:

```bash
set -a; . ./.env; set +a
uv run crawler/coupang_crawler.py --brand "나이키" --pages 1 --live --out /tmp/live.jsonl
```

Uses the KR pool from `proxies.txt` (sticky IP rotated per page). Under `--live`, if both `CP_PCID`/
`CP_COUPANG_APP` are set it uses **anonymous headers** (brand-shop needs no `x-cp-s`); otherwise it falls
back to the device oracle.

> **Note `--brand` vs `--category`:** this entry queries the brand-shop route by **`--brand` (brand name)**;
> `--category` currently only **labels** the output, it does not switch to a category endpoint.

### 3.4 Arbitrary-path fetch (home/main family, mint a fresh x-cp-s on the fly)

```bash
python3 crawler/live_fetch.py '/modular/v1/pages/32/home/main?apiCall=false&...'
python3 crawler/live_fetch.py --from-capture --page 7 --save   # the capture's home path + append &curPage=7
```

Unlike `replay_home.py` (which can only replay the few fixed URLs from the capture verbatim),
`live_fetch.py` mints `x-cp-s`+`X-Signature` with fresh `c3/c9/s1` for **any path**, not bound to a replay
window. Measured 2026-12-05: the original path, hand-edited `&curPage=N`, and server-driven `nextUrl` all
returned HTTP 200 RET0000.

---

## 4. Which of the 33 endpoints are reachable now

Measured (`data/endpoint_probe_kr.json`, 2026-12-03; direct and KR identical):

| Outcome | Count | How to reproduce |
|---|---|---|
| **200 + RET0000 + real data** | 14 | `--only intro,categories_all,brandshop,brandshop_p2,brandshop_adidas,home_main,home_p1,home_p2,global_cat_12383,home_cat_10102,var_templates_112234,featureflag_12531,review_best,review_rating` |
| 200 + RET0000 but **empty payload** | 11 | `--only module_10086,overlay_12631,discovery_598,nudge_555,promo_header_10099,first_review_10057,splash_12752,lapse_125728,notice_13017,msgbox_5553,cart_count` |
| **403 RET9999** (L5 route-template gate; `;x` mid-segment can break it, see below) | 5 | `--only pdp_2333,reco_feeds,handlebar_12434,search_home_43,atf_ads_47` |
| 404 (path not registered) | 1 | `--only widget_2356` |
| business/param error | 2 | `--only viewer_search_12384,searchbar_125724` |

The 14 that truly return data, each with its size (measured live):

- `intro` 6.3 KB — issues a new guest `sid` each time
- `categories_all` 176 KB — 237-node category tree
- `brandshop` / `brandshop_p2` / `brandshop_adidas` 80–117 KB — **20 product cards per page**, `totalCount≈82000`, `nextPageKey` pagination works
- `home_main` / `home_p1` / `home_p2` 137 KB — skeleton (banner / LINK_GROUP / U-widget), guest session has **no products**
- `global_cat_12383` 33 KB, `home_cat_10102` 8.5 KB
- `var_templates_112234` 3.0 MB, `featureflag_12531` 63 KB
- `review_best` 174 KB, `review_rating` 465 B

Key points:
- `brand-shop` **does not need** `x-cp-s` (anonymous 200); `home/main` **must** carry it (anonymous → 403).
- The 403 on `PDP 2333` / search / ATF-ad slots is **not** a device-trust gate; it is an **L5 gateway
  path-template matching defect**: inserting a `;x`/`;matrix` mid-segment on the SDP-platform routes flips
  **403→200** (zero signature, device-independent; reproduced on a real PKB110 device, 2026-12-06). Read
  endpoints don't even verify the `x-cp-s` cryptographic value (a corrupted s1 still 200s). The `seller`
  field is obtained via `;x`. Full reproduction / bypass matrix / honest coverage accounting in
  [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md) (`GenericPageResolver` routes like `search_home_43` are
  `;x`-immune; the search main link is still RET9999).
- `productId` defaults to `9165805224`; to change product: `CP_PRODUCT_ID=... python3 crawler/probe_endpoints.py`.

---

## 5. Looking at results

| Artifact | Contents |
|---|---|
| `data/endpoint_probe_*.json` | per-route status / rCode / bytes / cards / products |
| `data/probe_live/<id>.json` | each endpoint's **raw response** (can be re-fed to the parser offline) |
| `data/products.jsonl` | collection output (9-field schema) |
| `data/home_products_full.jsonl` | home-feed normalized output |

Besides `--direct`, the three historical reports can be read directly: `data/endpoint_probe_kr.json`,
`data/endpoint_probe_direct.json`, `data/endpoint_probe_anon.json`.

---

## 6. Scripts that need a device/emulator (they fail on this machine without a device, by design)

| Script | Purpose | Prerequisite |
|---|---|---|
| `crawler/grab_home_headers.py` | capture one real request header set from the app | adb + frida-server + `CP_SERIAL` |
| `crawler/verify_s1_parity.py` | offline s1 vs device native signer 6/6 | same |
| `crawler/verify_s1_homemain.py` / `verify_s1_shaM.py` / `verify_s1_v2.py` | device-side M/s1 capture regression | same |
| `crawler/frida_signer/frida_sign.py` | use a real device as the `x-cp-s` oracle | same (frida not installed here) |
| `crawler/replay_home.py` | replay the captured home/main (fixed URLs, old signature) | connectivity control only; for arbitrary paths use §3.4's `live_fetch.py` |

---

## 7. This-machine test log (this run)

```
crawler/signer.py            → 2 sample outputs OK
crawler/xcps.py              → PASS (deterministic fields reproduced)
crawler/s1_cascade.py        → 14/14 PASS
crawler/verify_s1_e2e.py     → enc(A) 16/16, enc(B) 16/16, M 16/16, SHA256(M)==s1 16/16 PASS
coupang_crawler.py offline   → 20 products, 0 warnings
coupang_crawler.py --live    → 1 page, 20 products (KR proxy pool)
probe_endpoints.py --direct --only intro,brandshop
                             → intro 200 RET0000 6345B (new sid)
                             → brandshop 200 RET0000 116831B / 30 cards
                             → 200/RET0000: 2/2
```

This run (2026-12-05, offline-minted token + wrapper):

```
verify_s1_e2e.py             → 16/16 PASS ($CDSSDK_SO points at the bundled .so)
live_fetch.py --from-capture --page 7 --save
                             → 4/4 HTTP 200 RET0000 (incl. &curPage=7 absent from the capture, fresh token)
make_env.py                  → wrote .env (chmod 600, 5 creds + .so path)
./crawl.sh --brand '나이키' --pages 2
                             → ANON pure-Python signing; 2 pages, 40 products; 9/9 field coverage good, 0 warnings
```
