# Endpoint live data-fetch test — 2026-12-03

> **English** | [中文](ENDPOINT-LIVE-TEST.zh-CN.md)

**Conclusion first:** of the 33 endpoints studied, **14 return substantive business data**,
11 are reachable but currently have no content, 5 return 403,
1 path does not exist, 2 are business/param errors.
The main collection surface (brand-shop) is genuinely usable.

> **Important correction 2026-12-06 — those 5 × 403 are not a "device-integrity gate."** This doc
> was written 2026-12-03, when the 403 on PDP / search / ad-slots was attributed to a Play Integrity
> `STRONG` device gate. **That attribution has been disproven on a real device (PKB110):** the real
> cause is an **L5 gateway path-template matching defect** — inserting a `;x`/`;matrix` mid-segment
> on the SDP-platform routes flips **403→200** (zero signature, device-independent), and PDP then
> yields all 9 fields (incl. `seller`). Read endpoints don't even verify the `x-cp-s` cryptographic
> value (a corrupted s1 still 200s). Read the 403 rows below and §3.3's old phrasing with this in
> mind; full reproduction / bypass matrix / honest coverage in
> [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md).

This test **is not a replay:** every request was signed fresh on this machine (`x-cp-s` + `X-Signature`,
`c3` = current ms, `c9` incremented), and the signer matches the device native signer byte-exact on 6/6
paths. So the table below reflects "is the endpoint admitting right now," not "does an old capture still
work."

> **Update 2026-12-05 — offline-minted token re-tested against arbitrary paths, passed.** After
> extracting 5 one-time credentials from one capture (`pcid=coupang-app.split('|')[12]`, `c4/c7/s6`
> from `x-cp-s`, `coupang-app` from the header), `crawler/live_fetch.py` mints tokens on the fly for
> paths **absent** from the capture: the original `home/main`, a hand-edited `&curPage=4`, and
> server-driven `nextUrl` pagination all returned **HTTP 200 RET0000**; minting two tokens for the same
> path gives fresh `c3/c9/s1` ≠ the capture and still 200 (no anti-replay). Switching to
> `/pages/16/home/main` returns `RET0002` (a business "no such page", not 401/403) → corroborating that
> the gateway **already admits arbitrary paths at the signing layer**. So `replay_home.py`'s three
> limits (fixed URL / can't paginate / token freshness) are all removed by offline-minted tokens.

---

## 1. How "really-sign, really-send" was done

| Step | Method | Evidence |
|---|---|---|
| `X-Signature` | `SHA256(ts + suffix of pcid by last-digit length)`, pure Python | recomputed with device `wl_pcid` hits historical captures **27/27** |
| `s1` of `x-cp-s` | offline Unicorn emulation of `libcdssdk.so`'s `enc` + pure-Python inputs/seam/assembly/SHA | **byte-identical to the device native signer on 6/6 paths** (`crawler/verify_s1_parity.py`) |
| `c1..c9 / s2 / s3` | pure Python (`c3`=now, `c8`=base32(c3), `s3`=LE(CRC32(path))‖nonce) | `crawler/xcps.py` |
| device creds `c4/c7/s6` | from a capture of the same install (one-time bootstrap, uncomputable in code) | `data/home_request_capture.json` |
| egress | KR proxy pool (10/11 return Korean IPs) **identical to direct (UK egress)** | `data/endpoint_probe_kr.json` vs `_direct.json` |

Key point: the offline `s1` isn't only valid for `home/main`. For `brand-shop`, `/v3/categories/all`,
`/v3/intro`, `/v3/review/bestReview`, and the nudging endpoints, the offline signature is **byte-identical**
to the device signature, so every `200` in the table below is "self-signed on this machine, accepted by the
server" — the capture's signatures expired long ago (`c3` is 6 hours old).

---

## 2. Detail (33 routes, KR egress)

| # | Endpoint | Purpose | HTTP | rCode | Bytes | Result |
|---|---|---|---|---|---|---|
| 1 | `intro` | guest session bootstrap (sid) | 200 | RET0000 | 6345 | **real data** — sid + 8 rData fields |
| 2 | `categories_all` | 237-node category tree | 200 | RET0000 | 176069 | **real data** — 237-node tree, 176 KB |
| 3 | `brandshop` | brand-shop list (Nike) — the assignment's collection route | 200 | RET0000 | 116831 | **real data** — 20 cards (30 nested displayItem) totalCount=82005 |
| 4 | `home_main` | personalized home feed (offline-signer breakthrough) | 200 | RET0000 | 136993 | **real data** — 4 widget entities 137 KB (skeleton: banner/link/category/U-widget), no products this session |
| 5 | `home_p1` | home feed page 2 (curPage=1) | 200 | RET0000 | 137266 | **real data** — curPage=1 likewise skeleton |
| 6 | `home_p2` | home feed page 3 (curPage=2) | 200 | RET0000 | 137058 | **real data** — curPage=2 likewise skeleton |
| 7 | `brandshop_p2` | brand-shop page 2 (live pagination cursor) | 200 | RET0000 | 80223 | **real data** — page 2, pagination cursor works nextPageKey=232\|40 |
| 8 | `brandshop_adidas` | brand-shop list (Adidas) — route generality | 200 | RET0000 | 103228 | **real data** — different brand (아디다스) likewise 20 cards, totalCount=82263 |
| 9 | `reco_feeds` | infinite recommendation stream (home LINK load-more) | 403 | RET9999 | 111 | **403** — reco stream, RET9999 |
| 10 | `pdp_2333` | PDP: seller/options (403→200 via `;x`, see 2026-12-06 note) | 403 | RET9999 | 112 | **403 (L5 route-template gate, `;x`-bypassable)** — PDP (seller/options), RET9999 |
| 11 | `widget_2356` | component-level product (inventory path — 404 in practice) | 404 | RET9999 | 56 | **route absent** — 404, the listed path is not registered |
| 12 | `module_10086` | module product: quantity/vendor-item (exact APK template) | 200 | RET0000 | 39 | **reachable but empty** — correct template reachable, rData missing |
| 13 | `overlay_12631` | PDP option overlay (exact APK template) | 200 | RET0000 | 88 | **reachable but empty** — rData has only nested rCode, no option data |
| 14 | `handlebar_12434` | independent handlebar product (expected 403) | 403 | RET9999 | 111 | **403** — independent-handlebar product, RET9999 |
| 15 | `search_home_43` | search home (expected 403) | 403 | RET9999 | 112 | **403** — search home, RET9999 |
| 16 | `atf_ads_47` | above-the-fold ad slot (expected 403) | 403 | RET9999 | 113 | **403** — ATF ad slot, RET9999 |
| 17 | `discovery_598` | discovery feed items | 200 | RET0000 | 134 | **reachable but empty** — rData has RET5000: missing continuationToken |
| 18 | `viewer_search_12384` | search (viewer) | 200 | RET9999 | 56 | **business error** — HTTP 200 but rCode=RET9999, search unavailable |
| 19 | `global_cat_12383` | global category tree (home) | 200 | RET0000 | 33529 | **real data** — global category tree 33 KB |
| 20 | `home_cat_10102` | home category | 200 | RET0000 | 8541 | **real data** — home category 8.5 KB |
| 21 | `var_templates_112234` | template registry (~3 MB) | 200 | RET0000 | 3002390 | **real data** — template registry 3.0 MB |
| 22 | `nudge_555` | deals / promo nudges | 200 | RET0000 | 136 | **reachable but empty** — entityList=[], echoes targetNudges list only |
| 23 | `promo_header_10099` | promotion header | 200 | RET0000 | 39 | **reachable but empty** — 39 B empty shell |
| 24 | `first_review_10057` | first-review nudge | 200 | RET0000 | 39 | **reachable but empty** — 39 B empty shell |
| 25 | `splash_12752` | splash screen | 200 | RET0000 | 39 | **reachable but empty** — 39 B empty shell |
| 26 | `lapse_125728` | lapse promotion widget (home asyncProductUris) | 200 | RET0000 | 65 | **reachable but empty** — entityList=[] |
| 27 | `notice_13017` | notice popup | 200 | RET0000 | 39 | **reachable but empty** — 39 B empty shell |
| 28 | `msgbox_5553` | bottom message box | 200 | RET0000 | 39 | **reachable but empty** — 39 B empty shell |
| 29 | `featureflag_12531` | feature flag list | 200 | RET0000 | 63453 | **real data** — feature flag table 63 KB |
| 30 | `searchbar_125724` | search bar widget | 200 | RET0002 | 58 | **business error** — RET0002, request-body params mismatch |
| 31 | `review_best` | best reviews | 200 | RET0000 | 174137 | **real data** — 140 KB review bodies (reviewId/images/ratings) |
| 32 | `review_rating` | rating summary | 200 | RET0000 | 465 | **real data** — rating distribution (69 reviews, mean 4.5) |
| 33 | `cart_count` | cart item count (guest sid) | 200 | RET0000 | 131 | **reachable but empty** — sid + cartItemCount=0 (guest empty cart) |

Stats: `200 + RET0000` **25/33**; direct control **25/33** (identical).

---

## 3. Grouped interpretation

### 3.1 Product-collection surface (the real data-fetch capability)
- `brand-shop` gives **20 product cards per page**, `totalCount=82005` (Nike) / `82263` (Adidas), `nextPageKey`
  pagination works (page 2, 20 cards), different brand still yields data → **a sustainable real product source.**
- Parsing a live response with the project's normalizer: **14 of 15** fields fill, the only missing one is `seller`
  (`brand`/`category` are crawl-context injected, not server fields). Example (live price):
  `productId=9724755552 / 나이키 … 양말 / 44,000원 → 17,000원 (-61%)`.

### 3.2 Personalized home
- `home/main` now **must** carry `x-cp-s`: anonymous mode (X-Signature only) returns **403**; with a
  self-signed token it returns 200, 137 KB.
- But a guest session gets a **skeleton** (4 entities: U-widget banner, 41-entry LINK_GROUP, BANNER, one lazy
  DUMMY); `requestUris.asyncProductUris` only hangs `lapse-promotion-widget-data` (empty). The product-bearing
  variant (15/11 products in `data/home_feed_live_1/2.json`) comes from a warmed-up, A/B-bucketed app session.
  → **the home product feed depends on session/bucket, not a stable collection surface;** the stable surface is
  still brand-shop.

### 3.3 The surface that returns 403 (real cause in the 2026-12-06 correction)
`PDP 2333`, `handlebar 12434`, `search-home 43`, `sdp-atf-ads 47` all returned **403 + RET9999** this batch,
with an edge-echoed `rand` (IP + timestamp) in the body; `viewer/search 12384` is sneakier — HTTP 200 but
`rCode=RET9999`. Under the same IP, same second, same self-signed header set, read endpoints 200 and PDP 403 →
**neither an IP nor a signature problem.** This doc's draft classed it as a "device-trust" gate; **corrected:**
the real cause is an **L5 gateway path-template matching defect** — on the SDP-platform routes (incl.
`pdp_2333`/`handlebar_12434`/`atf_ads_47`) a `;x` mid-segment turns 403→200 (zero signature, device-independent);
`search_home_43` uses `GenericPageResolver`, is `;x`-immune, and still needs further smali RE. See
[`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md).

### 3.4 Other real data
- Reviews: `rating-total-summary` gives 69 ratings, mean 4.5 (52 5★ = 78% in the server buckets); `bestReview`
  returns 140 KB of review bodies (reviewId, images, order-dimension fields).
- Catalog/templates: `/v3/categories/all` 237 nodes, `global/categories/home` 33 KB, `variable-templates`
  **3.0 MB**, `featureFlagList` 63 KB — all real server config.
- Session: `/v3/intro` issues a new `sid` each time; `cart/itemCount` with a new sid returns `cartItemCount=0`.

### 3.5 Reachable but empty / insufficient params
- 39 B empty shells (`splash-screen`, `notice-popup-v2`, `message-box-nudging`, `promotion-header-nudging`,
  `first-review-nudging`): the route admits, but the current session has no content to serve (likely login/bucket).
- `10086` 200s only with the full template from the source
  `.../products/{productId}/vendor-items/{vendorItemId}/quantity-info-with-item?quantity=1`; the
  `/products/?productId=` shape in the docs is wrong.
- `598 discovery-feed` missing `continuationToken`, rData has nested `RET5000`.
- `searchbar` returns `RET0002` (request-body structure mismatch, not reversed).

---

## 4. Doc corrections

| Doc's old claim | Measured |
|---|---|
| L2: Korea IP **required** | not enforced for this read batch: direct UK egress likewise 25/33 `RET0000`, identical to the gated/failed 8. KR egress is *not* a prerequisite to read these routes (still advisable to keep, to resemble real traffic) |
| `2356 sdp/v2/widget/products/` is a component-level product endpoint | **404**, that path isn't registered |
| `10086 sdp/v1/modules/products/` | the real template includes `vendor-items/{vid}/quantity-info-with-item`; the short path 404s |
| `home/main` is the unlocked main collection route | signing is indeed unlocked (200/137 KB), but **guests only get a skeleton**; products need session/bucket |
| brand-shop needs x-cp-s | it doesn't: anonymous (X-Signature only) is **200**; `home/main` is the one that must carry it |
| `/v3/products/search` 404 | true, returns a Spring whitelabel error page |

---

## 5. Launch guide (Python requests per endpoint)

All commands run from the **repo root**. First distinguish two modes:

| Mode | Needs | Install |
|---|---|---|
| **Offline / reproduction** (default) | no network, no device | Python 3.9+ stdlib (`verify_s1_e2e.py` also needs `unicorn` + the `.so`) |
| **Live fire** | fresh self-sign + egress IP | `pip install -r crawler/requirements.txt` (`curl_cffi`, `unicorn`; device signing also needs `frida`) |

### 5.1 Prerequisite credentials and env vars
Live requests need a **capture of the same install** (`c4/c7/s6`/`coupang-app`, uncomputable in code) and that
device's `pcid`:

| Var | Purpose | Default / source |
|---|---|---|
| `data/home_request_capture.json` | `c4/c7/s6` + `coupang-app` (one-time bootstrap) | shipped with the repo; re-capture with `grab_home_headers.py` |
| `CP_PCID` | install id `wl_pcid` (needed by X-Signature) | unset → `probe_endpoints.py` reads it from the device via adb `su` |
| `CP_SO` / `CDSSDK_SO` | path to the `libcdssdk.so` the offline s1 emulates | unset → `OfflineS1`'s built-in default |
| `CP_SERIAL` | adb serial | `emulator-5554` |
| `CP_PRODUCT_ID` | real product id for PDP / review routes | `9165805224` |
| `crawler/proxies.txt` | KR proxy pool credentials (live, non-`--direct` only) | gitignored, bring your own |

### 5.2 Launch commands per script

```bash
# ── main product-collection surface (brand-shop) ───────────────────────────────
# offline demo (parse the Nike capture, pure stdlib, run this in an interview)
python3 crawler/coupang_crawler.py --brand "나이키" --category "운동화/의류"
python3 crawler/coupang_crawler.py --src fixtures/brandshop_nike_page1.json
# live fetch (needs KR IP + signer); for pure-Python signing set CP_PCID + CP_COUPANG_APP, else device oracle
CP_PCID=<pcid> CP_COUPANG_APP=<coupang-app> \
    python3 crawler/coupang_crawler.py --brand "나이키" --pages 3 --live
#   output → data/products.jsonl

# ── all 33 endpoints (each freshly signed x-cp-s + X-Signature, not replayed) ───
python3 crawler/probe_endpoints.py --out data/endpoint_probe_kr.json          # KR proxy, all
python3 crawler/probe_endpoints.py --only brandshop,home_main                 # only given ids/groups
python3 crawler/probe_endpoints.py --direct --out data/endpoint_probe_direct.json   # direct (geo-gate control)
python3 crawler/probe_endpoints.py --only brandshop,home_main \
        --anon brandshop,home_main --out data/endpoint_probe_anon.json        # anonymous (X-Signature only, no x-cp-s)
#   output → the --out json + raw responses data/probe_live/*.json

# ── personalized home: replay the app's own signed request (offline home/main s1 is ~56-75%/attempt, so replay is most faithful) ──
python3 crawler/replay_home.py                                                # CP_GRAB overrides the capture path
# follow the home asyncProductUris + pagination, normalize products
python3 crawler/fetch_async_widgets.py --plan data/home_feed_live_*.json      # print plan only, no network
python3 crawler/fetch_async_widgets.py --out data/home_products_full.jsonl \
        --capture data/home_request_capture.json data/home_feed_live_*.json   # really fetch + merge-normalize

# ── capture a fresh self-signed header set (needs emulator + frida-server + app) ──
python3 crawler/grab_home_headers.py                                          # CP_SERIAL/CP_HOOK/CP_GRAB_OUT overridable

# ── egress check and pure-signer self-tests (no endpoint requests) ──────────────
python3 crawler/proxies.py --check     # verify the KR proxy pool (11/11 Korean IPs)
python3 crawler/signer.py              # X-Signature: pure Python, 17/17
python3 crawler/xcps.py                # x-cp-s structure + deterministic fields vs a live token → PASS
```

### 5.3 Which script hits which endpoints

| Endpoint you want | Script | Notes |
|---|---|---|
| brand-shop product list (main surface, fields 1–9) | `coupang_crawler.py` | anonymous works, `--live` really fires, default parses the capture offline |
| all 33 (intro/categories/home/reviews/templates/gated…) | `probe_endpoints.py` | signs each one, combine `--only`/`--anon`/`--direct` |
| personalized home + lazy product stream | `replay_home.py` → `fetch_async_widgets.py` | replay the app's own signed headers (home/main must carry x-cp-s) |
| **arbitrary-path on-the-fly token mint (real collection surface)** | `live_fetch.py` | offline-mints x-cp-s+X-Signature, signs any URL/pagination, not bound to a replay window |
| **continuous brand-shop crawl by brand + pagination** | `./crawl.sh` | wrapper: source `.env` → `coupang_crawler.py --live`, passes flags through |
| freeze credentials into `.env` (one-time) | `make_env.py` | extract 5 creds + `.so` path from a capture → `chmod 600` `.env` (gitignored) |
| re-bootstrap credentials (new device) | `grab_home_headers.py` | produces a fresh `home_request_capture.json` |

> **`replay_home.py` vs `live_fetch.py`:** the former can only replay **the few fixed URLs** from the capture
> verbatim (path is bound to `s1`, changing a param invalidates it, and it's subject to x-cp-s freshness), good
> for connectivity smoke tests; the latter extracts the same 5 one-time credentials and mints a fresh token for
> **any path**, the actual scalable collection path.

### 5.4 Signer reproduction (no endpoint requests, verify "fresh self-sign = server-accepted")

```bash
python3 crawler/verify_s1_e2e.py        # home/main offline end-to-end 16/16 (needs .so, set $CDSSDK_SO)
python3 crawler/verify_s1_parity.py     # offline vs device native signer 6/6 (needs emulator + frida-server)
python3 crawler/s1_cascade.py           # s1 = keyless 3-stage SHA-256 cascade, 14/14
```

Outputs: `data/endpoint_probe_kr.json`, `_direct.json`, `_anon.json`, `data/s1_parity_paths.json`, and raw
responses in `data/probe_live/*.json`.

---

## 6. Limitations

- `c4/c7/s6` come from a capture of the same install; a new device needs re-bootstrapping (`c9` counter already
  incremented, no anti-replay tripped).
- The home product feed depends on **session/A-B bucket**; the 403 on PDP / search is an **L5 routing-template
  defect** (`;x`-bypassable, not device integrity — see the 2026-12-06 correction). This run only proves the
  result "under the current guest session, with no `;x`."
- The 3 MB template and product-page responses are large; the collection side needs rate-limiting and caching;
  this test sent 1 request per route, no stress validation.
- The request-body structure of `searchbar` / `discovery-feed` is not reversed, marked insufficient-params.
