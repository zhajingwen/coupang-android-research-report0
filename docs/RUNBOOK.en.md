**English** | [中文](RUNBOOK.md)

# RUNBOOK — how to start locally and how to hit every reachable endpoint

> This project **is not a long-running service**: there is no web server and no port to listen on.
> "Start" = prepare the Python environment → run the offline self-checks → freshly sign and really send against `cmapi.coupang.com` on demand.
> All commands were verified on this machine (macOS); results are in §7 at the end.

---

## 0. Environment (one-time)

The repo ships its own `.venv` (Python 3.11.13), with `unicorn` installed (the emulator required for offline signing).
This machine added `curl_cffi`, which live needs:

```bash
cd /Users/test/Downloads/coupang-android-research-report-main
uv pip install --python .venv/bin/python "curl_cffi>=0.7"   # 0.17.0 already installed
```

- `unicorn` → offline `s1` signing (runs the `enc` of `libcdssdk.so`)
- `curl_cffi` → only for live (a TLS fingerprint Akamai lets through)
- `frida` → only needed when "using a real device as the signing oracle" (not installed here, and not needed)

> The purely offline part (`signer.py` / `xcps.py` / `s1_cascade.py` / `coupang_crawler.py` default mode)
> also runs on the system `python3`, zero dependencies.

---

## 1. Offline self-checks (no network, 30 seconds)

```bash
cd /Users/test/Downloads/coupang-android-research-report-main

.venv/bin/python crawler/signer.py        # X-Signature as a pure function: 2 worked examples
.venv/bin/python crawler/xcps.py          # x-cp-s deterministic fields vs a real token → PASS
.venv/bin/python crawler/s1_cascade.py    # s1 = SHA256(serialize(H0,H1)) → 14/14
.venv/bin/python crawler/test_seam_parity.py
```

Device-free `s1` end-to-end (runs the repo-bundled `.so` through Unicorn; the so path must be specified):

```bash
export SO=$(pwd)/crawler/frida_signer/enc_oracle/libs_all/lib/arm64-v8a/libcdssdk.so
CP_SO=$SO CDSSDK_SO=$SO .venv/bin/python crawler/verify_s1_e2e.py     # → 16/16 PASS
```

> Without `CDSSDK_SO`, `verify_s1_e2e.py` has a hardcoded **external old path**, prints `[skip]` and exits 0
> — seeing `[skip]` is not a pass, it means it did not run.

---

## 2. Offline collection (reads JSON that is already a response, no network)

```bash
# default: the in-repo Nike snapshot → data/products.jsonl
python3 crawler/coupang_crawler.py --brand "나이키" --category "운동화/의류"

# parse any response already on disk (e.g. a live response saved by probe)
.venv/bin/python crawler/coupang_crawler.py --src data/probe_live/brandshop.json --brand "나이키" --out /tmp/bs.jsonl

# parse the multi-shape home/main feed (DYNAMIC_TEMPLATE / UWIDGET / RDS merged)
.venv/bin/python crawler/home_normalize.py data/home_feed_live_*.json
.venv/bin/python crawler/home_normalize.py --jsonl /tmp/home.jsonl data/home_feed_live_*.json
```

`home_normalize.py` only recognizes the home feed shape; feeding it a `brand-shop` response yields 0 items — that is expected,
brand-shop uses `coupang_crawler.py --src`.

---

## 3. Really hitting the endpoints (freshly signed + really sent)

There is only one main entry point: `crawler/probe_endpoints.py`. For every route it **newly signs on the spot** `X-Signature` + `x-cp-s`
(the offline s1 signer), prints the response's `rCode` / byte count / product-card count, and writes the raw response to
`data/probe_live/<id>.json`.

### 3.1 One-time credentials (no phone connection needed; taken from the capture inside the repo)

Recommended: one command bakes the 5 credentials (`pcid / c4 / c7 / s6 / coupang-app`) + the `.so` path into
`.env` (`chmod 600`, already gitignored). `crawl.sh` / `live_fetch.py` / `probe_endpoints.py`
then read from it:

```bash
python3 crawler/make_env.py       # reads data/home_request_capture.json → writes ./.env
set -a; . ./.env; set +a          # source it manually when you need the env in this shell (crawl.sh sources it for you)
```

Manual way (equivalent):

```bash
export CP_PCID=17957745415263935439341      # = the digit string at coupang-app.split('|')[12], the install id
export CP_COUPANG_APP=$(python3 -c "import json;c=json.load(open('data/home_request_capture.json'));print([r for r in c['grab'] if 'home/main' in r['url']][0]['headers']['coupang-app'])")
```

- The exact position of `CP_PCID` = **`split('|')[12]`** of the `coupang-app` descriptor string (the numeric string, **not** the
  UUID/hex of `parts[6]`/`parts[9]`). Recomputing `X-Signature` with `x-timestamp` hits historical requests byte-exactly (see `tools/grab_credential.md`).
  You can also leave it unset and let the script read `wl_pcid` over `adb` (needs a real device/emulator).
- `c4 / c7 / s6` are decoded by the scripts themselves from `data/home_request_capture.json`; `make_env.py` writes them into `.env` as well.

### 3.2 Three ways to play

```bash
# (a) all 33 routes through the KR proxy pool (crawler/proxies.txt, the default)
.venv/bin/python crawler/probe_endpoints.py --out data/endpoint_probe_kr.json

# (b) direct (measured identical to the KR egress; recommended, least hassle)
.venv/bin/python crawler/probe_endpoints.py --direct --out data/endpoint_probe_direct.json

# (c) by group / by single route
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

One command (recommended, after `.env` has been generated):

```bash
./crawl.sh --brand "나이키" --pages 5 --out data/nike.jsonl
./crawl.sh --brand "Adidas" --pages 10 --category shoes --out data/adidas.jsonl
```

`crawl.sh` automatically does `source .env`, then runs `coupang_crawler.py --live` and passes all arguments through, paginating
automatically by `nextPageKey`. Equivalent manual form:

```bash
set -a; . ./.env; set +a
uv run crawler/coupang_crawler.py --brand "나이키" --pages 1 --live --out /tmp/live.jsonl
```

Uses the KR pool from `proxies.txt` (rotating sticky IP per page). Under `--live`, if both `CP_PCID`/`CP_COUPANG_APP` are set,
it uses **anonymous headers** (brand-shop does not need `x-cp-s`); otherwise it falls back to the real-device oracle.

> **Note `--brand` vs `--category`**: this entry point queries the brand-shop route by **`--brand` (brand name)**;
> `--category` currently only **tags** the output, it does not switch to a category endpoint.

### 3.4 Fetching an arbitrary path (home/main family, minting a brand-new x-cp-s on the spot)

```bash
python3 crawler/live_fetch.py '/modular/v1/pages/32/home/main?apiCall=false&...'
python3 crawler/live_fetch.py --from-capture --page 7 --save   # the captured home path plus an appended &curPage=7
```

Unlike `replay_home.py` (which can only replay those few fixed URLs from the capture as-is), `live_fetch.py` mints `x-cp-s`+`X-Signature` on the spot
for **any path** with fresh `c3/c9/s1`, and does not consume the replay window. Measured 2026-12-05: the original path,
a hand-edited `&curPage=N`, and the server's `nextUrl` all returned HTTP 200 RET0000.

---

## 4. Can the 33 endpoints be reached right now

Measured (`data/endpoint_probe_kr.json`, 2026-12-03; direct and KR results agree):

| Result | Count | How to produce it |
|---|---|---|
| **200 + RET0000 + real data** | 14 | `--only intro,categories_all,brandshop,brandshop_p2,brandshop_adidas,home_main,home_p1,home_p2,global_cat_12383,home_cat_10102,var_templates_112234,featureflag_12531,review_best,review_rating` |
| 200 + RET0000 but **empty payload** | 11 | `--only module_10086,overlay_12631,discovery_598,nudge_555,promo_header_10099,first_review_10057,splash_12752,lapse_125728,notice_13017,msgbox_5553,cart_count` |
| **403 RET9999** (device-integrity gate) | 5 | `--only pdp_2333,reco_feeds,handlebar_12434,search_home_43,atf_ads_47` |
| 404 (path not registered) | 1 | `--only widget_2356` |
| Business/parameter error | 2 | `--only viewer_search_12384,searchbar_125724` |

Magnitudes of the 14 that really return data (measured live):

- `intro` 6.3 KB — issues a new guest `sid` each time
- `categories_all` 176 KB — 237-node category tree
- `brandshop` / `brandshop_p2` / `brandshop_adidas` 80–117 KB — **20 product cards per page**, `totalCount≈82000`, `nextPageKey` pagination works
- `home_main` / `home_p1` / `home_p2` 137 KB — skeleton (banner / LINK_GROUP / U-widget), a guest session has **no products**
- `global_cat_12383` 33 KB, `home_cat_10102` 8.5 KB
- `var_templates_112234` 3.0 MB, `featureflag_12531` 63 KB
- `review_best` 174 KB, `review_rating` 465 B

Key points:
- `brand-shop` does **not** need `x-cp-s` (anonymous 200); `home/main` **must** carry it (anonymous → 403).
- `PDP 2333` / search / above-the-fold ad slots are admitted by **route × device trust**: same IP, same second, same set of freshly signed headers,
  read endpoints 200, PDP 403 → not an IP or signature problem. The `seller` field is stuck exactly here.
- `productId` defaults to `9165805224`; to switch products: `CP_PRODUCT_ID=... python3 crawler/probe_endpoints.py`.

---

## 5. Looking at results

| Artifact | Contents |
|---|---|
| `data/endpoint_probe_*.json` | status / rCode / bytes / cards / products for each entry |
| `data/probe_live/<id>.json` | the **raw response** of each endpoint (can be fed to the parser offline over and over) |
| `data/products.jsonl` | collection output (9-field schema) |
| `data/home_products_full.jsonl` | home feed normalization output |

Besides `--direct`, the three historical reports can be read directly: `data/endpoint_probe_kr.json`,
`data/endpoint_probe_direct.json`, `data/endpoint_probe_anon.json`.

---

## 6. Scripts that need a real device/emulator (they fail when no device is present, as expected)

| Script | Purpose | Prerequisite |
|---|---|---|
| `crawler/grab_home_headers.py` | grab one real set of request headers from the app | adb + frida-server + `CP_SERIAL` |
| `crawler/verify_s1_parity.py` | offline s1 vs device native signing 6/6 | same as above |
| `crawler/verify_s1_homemain.py` / `verify_s1_shaM.py` / `verify_s1_v2.py` | device-side M/s1 capture regression | same as above |
| `crawler/frida_signer/frida_sign.py` | use a real device as the `x-cp-s` oracle | same as above (frida is not installed here) |
| `crawler/replay_home.py` | replay home/main from the capture (fixed URL, old signature) | connectivity control only; for arbitrary paths use `live_fetch.py` from §3.4 |

---

## 7. Measured record on this machine (this run)

```
crawler/signer.py            → 2 worked examples OK
crawler/xcps.py              → PASS (deterministic fields reproduced)
crawler/s1_cascade.py        → 14/14 PASS
crawler/verify_s1_e2e.py     → enc(A) 16/16, enc(B) 16/16, M 16/16, SHA256(M)==s1 16/16 PASS
coupang_crawler.py offline   → 20 products, 0 warnings
coupang_crawler.py --live    → 1 page, 20 products (KR proxy pool)
probe_endpoints.py --direct --only intro,brandshop
                             → intro 200 RET0000 6345B (fresh sid)
                             → brandshop 200 RET0000 116831B / 30 cards
                             → 200/RET0000: 2/2
```

This run (2026-12-05, offline token minting + wrapper):

```
verify_s1_e2e.py             → 16/16 PASS ($CDSSDK_SO points at the vendored .so)
live_fetch.py --from-capture --page 7 --save
                             → 4/4 HTTP 200 RET0000 (incl. &curPage=7 absent from the capture, fresh token)
make_env.py                  → writes .env (chmod 600, 5 credentials + .so path)
./crawl.sh --brand '나이키' --pages 2
                             → ANON pure-Python signing; 2 pages, 40 products; 9/9 field coverage, 0 warnings
```
