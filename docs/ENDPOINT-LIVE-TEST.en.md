**English** | [中文](ENDPOINT-LIVE-TEST.md)

# Live endpoint data-fetch test — 2026-12-03

**Conclusion first**: of the 33 endpoints this project studies, **14 return substantive business data**,
11 are reachable but currently have no content, 5 are blocked as 403 by the device-integrity gate,
1 path does not exist, 2 have business/parameter errors.
The main product-collection surface (brand-shop) really works; the PDP / search surfaces are gated as the docs expected.

This test is **not a replay**: every request was generated from an `x-cp-s` + `X-Signature` newly signed on this machine (`c3` = current milliseconds,
`c9` auto-incremented), and the signer is byte-identical to the device's native signing on 6/6 paths. So the table below reflects "whether the endpoint lets us through right now",
not "whether the old capture still works".

> **Update 2026-12-05 — offline token minting re-tested and passing for arbitrary paths.** After extracting 5 one-time credentials from one capture
> (`pcid=coupang-app.split('|')[12]`, `c4/c7/s6` from `x-cp-s`, `coupang-app` from the header),
> `crawler/live_fetch.py` minted tokens on the spot for new paths that **do not exist** in the capture: the original `home/main`, a hand-edited
> `&curPage=4`, and the server's `nextUrl` pagination all came back **HTTP 200 RET0000**; minting twice in a row for the same path gave
> all-new `c3/c9/s1` ≠ the capture and still 200 (no anti-replay). Switching to `/pages/16/home/main` returned `RET0002`
> (business layer "no such page", not 401/403) → evidence that at the **signature layer the gateway already passes any path**. That is, all three limitations of `replay_home.py`
> (fixed URL / no pagination / token freshness) are removed by offline token minting.

---

## 1. How "really sign, really send" is done

| Stage | Approach | Evidence |
|---|---|---|
| `X-Signature` | `SHA256(ts + a suffix whose length equals pcid's trailing digit count)`, pure Python | recomputed with the device `wl_pcid`, **27/27** hit the historical capture |
| the `s1` of `x-cp-s` | offline Unicorn emulation of `libcdssdk.so`'s `enc` + pure-Python input/seam/assembly/SHA | **byte-identical on 6/6 paths** to the device native signing (`crawler/verify_s1_parity.py`) |
| `c1..c9 / s2 / s3` | pure Python (`c3`=now, `c8`=base32(c3), `s3`=LE(CRC32(path))‖nonce) | `crawler/xcps.py` |
| device credentials `c4/c7/s6` | from a capture of the same install (one-time bootstrap, code cannot generate it) | `data/home_request_capture.json` |
| egress | KR proxy pool (10/11 return a Korean IP) **fully agrees with the direct connection (UK egress)** | `data/endpoint_probe_kr.json` vs `_direct.json` |

Key point: the offline `s1` does not hold only for `home/main`. For `brand-shop`, `/v3/categories/all`, `/v3/intro`,
`/v3/review/bestReview`, and nudging endpoints, the offline signature and the device signature are **byte-identical**, so every
`200` in the table below is "signed here, accepted by the server"; the set of signatures in the capture expired long ago (`c3` is 6 hours old).

---

## 2. Details (33 entries, KR egress)

| # | Endpoint | Purpose | HTTP | rCode | Bytes | Measured result |
|---|---|---|---|---|---|---|
| 1 | `intro` | guest session bootstrap (sid) | 200 | RET0000 | 6345 | **Real data** — sid + 8 rData fields |
| 2 | `categories_all` | 237-node category tree | 200 | RET0000 | 176069 | **Real data** — 237-node category tree, 176 KB |
| 3 | `brandshop` | brand-shop list (Nike) — the assignment's collection route | 200 | RET0000 | 116831 | **Real data** — 20 product cards (30 nested displayItems) totalCount=82005 |
| 4 | `home_main` | personalized home feed (offline-signer breakthrough) | 200 | RET0000 | 136993 | **Real data** — 4 widget entities, 137 KB (skeleton: banner/link/category/U-widget), no products in this session |
| 5 | `home_p1` | home feed page 2 (curPage=1) | 200 | RET0000 | 137266 | **Real data** — curPage=1 likewise returns the skeleton |
| 6 | `home_p2` | home feed page 3 (curPage=2) | 200 | RET0000 | 137058 | **Real data** — curPage=2 likewise returns the skeleton |
| 7 | `brandshop_p2` | brand-shop page 2 (live pagination cursor) | 200 | RET0000 | 80223 | **Real data** — page 2, pagination cursor effective nextPageKey=232|40 |
| 8 | `brandshop_adidas` | brand-shop list (Adidas) — route generality | 200 | RET0000 | 103228 | **Real data** — switching brand (아디다스) likewise 20 cards, totalCount=82263 |
| 9 | `reco_feeds` | infinite recommendation stream (home LINK load-more) | 403 | RET9999 | 111 | **Gated 403** — recommendation stream, RET9999 |
| 10 | `pdp_2333` | PDP: seller/options (Play Integrity STRONG expected) | 403 | RET9999 | 112 | **Gated 403** — PDP (seller/options), RET9999 |
| 11 | `widget_2356` | component-level product (inventory path — 404 in practice) | 404 | RET9999 | 56 | **Route does not exist** — 404, the path listed in the docs is not registered |
| 12 | `module_10086` | module product: quantity/vendor-item (exact APK template) | 200 | RET0000 | 39 | **Reachable but empty** — the correct template is reachable, rData absent |
| 13 | `overlay_12631` | PDP option overlay (exact APK template) | 200 | RET0000 | 88 | **Reachable but empty** — rData only nests rCode, no option data |
| 14 | `handlebar_12434` | independent handlebar product (expected 403) | 403 | RET9999 | 111 | **Gated 403** — independent-handlebar product, RET9999 |
| 15 | `search_home_43` | search home (expected 403) | 403 | RET9999 | 112 | **Gated 403** — search home, RET9999 |
| 16 | `atf_ads_47` | above-the-fold ad slot (expected 403) | 403 | RET9999 | 113 | **Gated 403** — above-the-fold ad slot, RET9999 |
| 17 | `discovery_598` | discovery feed items | 200 | RET0000 | 134 | **Reachable but empty** — rData embeds RET5000: missing continuationToken |
| 18 | `viewer_search_12384` | search (viewer) | 200 | RET9999 | 56 | **Business error** — HTTP 200 but rCode=RET9999, search unusable |
| 19 | `global_cat_12383` | global category tree (home) | 200 | RET0000 | 33529 | **Real data** — global category tree 33 KB |
| 20 | `home_cat_10102` | home category | 200 | RET0000 | 8541 | **Real data** — home category 8.5 KB |
| 21 | `var_templates_112234` | template registry (~3 MB) | 200 | RET0000 | 3002390 | **Real data** — template registry 3.0 MB |
| 22 | `nudge_555` | deals / promo nudges | 200 | RET0000 | 136 | **Reachable but empty** — entityList=[], only echoes the targetNudges list |
| 23 | `promo_header_10099` | promotion header | 200 | RET0000 | 39 | **Reachable but empty** — 39 B empty shell |
| 24 | `first_review_10057` | first-review nudge | 200 | RET0000 | 39 | **Reachable but empty** — 39 B empty shell |
| 25 | `splash_12752` | splash screen | 200 | RET0000 | 39 | **Reachable but empty** — 39 B empty shell |
| 26 | `lapse_125728` | lapse promotion widget (home asyncProductUris) | 200 | RET0000 | 65 | **Reachable but empty** — entityList=[] |
| 27 | `notice_13017` | notice popup | 200 | RET0000 | 39 | **Reachable but empty** — 39 B empty shell |
| 28 | `msgbox_5553` | bottom message box | 200 | RET0000 | 39 | **Reachable but empty** — 39 B empty shell |
| 29 | `featureflag_12531` | feature flag list | 200 | RET0000 | 63453 | **Real data** — feature flag table 63 KB |
| 30 | `searchbar_125724` | search bar widget | 200 | RET0002 | 58 | **Business error** — RET0002, request body parameters do not match |
| 31 | `review_best` | best reviews | 200 | RET0000 | 174137 | **Real data** — 140 KB of review bodies (reviewId/images/rating) |
| 32 | `review_rating` | rating summary | 200 | RET0000 | 465 | **Real data** — rating distribution (69 for this product, mean 4.5) |
| 33 | `cart_count` | cart item count (guest sid) | 200 | RET0000 | 131 | **Reachable but empty** — sid + cartItemCount=0 (guest has an empty cart) |

Tally: `200 + RET0000` **25/33**; direct-connection control **25/33** (agree).

---

## 3. Reading by group

### 3.1 Product collection surface (the real data-fetch capability)
- `brand-shop` returns **20 product cards** per page, `totalCount=82005` (Nike)/`82263` (Adidas), `nextPageKey`
  pagination works (page 2 has 20 cards), and switching brands likewise yields data → **this is a sustainable real product source**.
- Parsing the live response with the project's own normalizer: **14 of the 15 fields are filled**, the only missing one is `seller`
  (`brand`/`category` are injected from the crawl context, not server fields). Sample (live price):
  `productId=9724755552 / 나이키 … 양말 / 44,000원 → 17,000원 (-61%)`.

### 3.2 Personalized home
- `home/main` now **must** carry `x-cp-s`: anonymous mode (only `X-Signature`) returns **403**;
  with a freshly signed token it returns 200, 137 KB.
- But what a guest session gets is the **skeleton** (4 entities: U-widget banner, LINK_GROUP with 41 entries, BANNER, and one
  DUMMY lazy-load slot), and `requestUris.asyncProductUris` only carries `lapse-promotion-widget-data` (empty).
  The variants containing 15/11 products (`data/home_feed_live_1/2.json`) come from pre-warmed app sessions with A/B buckets.
  → **the home product feed depends on session/bucket and is not a stable data-fetch surface**; the stable surface is still brand-shop.

### 3.3 The gated side (consistent with the docs)
`PDP 2333`, `handlebar 12434`, `search-home 43`, `sdp-atf-ads 47` are all **403 + RET9999**,
and the response body carries the edge-echoed `rand` (including IP + timestamp); `viewer/search 12384` is stealthier — HTTP 200 but
`rCode=RET9999`. This is exactly the "route × device trust" access gate the docs describe, not an IP or signature problem: same IP,
same second, same set of freshly signed headers, read endpoints 200, PDP 403.

### 3.4 Other real data
- Reviews: `rating-total-summary` gives 69 ratings, mean 4.5 (in the server's buckets 5★ counts 52, i.e. 78%); `bestReview` returns 140 KB
  of review bodies (reviewId, images, order-dimension fields).
- Catalog/templates: `/v3/categories/all` 237 nodes, `global/categories/home` 33 KB,
  `variable-templates` **3.0 MB**, `featureFlagList` 63 KB — all real server-side configuration.
- Session: `/v3/intro` issues a new `sid` each time; `cart/itemCount` with the new sid returns `cartItemCount=0`.

### 3.5 Reachable but empty / insufficient parameters
- 39 B empty shells (`splash-screen`, `notice-popup-v2`, `message-box-nudging`, `promotion-header-nudging`,
  `first-review-nudging`): the route lets us through, the current session has no content to send down (mostly related to login state/bucket).
- `10086` only returns 200 with the full template from the source
  `.../products/{productId}/vendor-items/{vendorItemId}/quantity-info-with-item?quantity=1`; the
  `/products/?productId=` written in the docs is the wrong shape.
- `598 discovery-feed` is missing `continuationToken`, rData embeds `RET5000`.
- `searchbar` returns `RET0002` (request body structure mismatch, not fully reversed).

---

## 4. Where the docs need correcting

| What the docs said | Measured |
|---|---|
| L2: a Korean IP is **required** | This batch of read routes **does not enforce it**: direct UK egress likewise returns 25/33 `RET0000`, exactly matching the gated/failed 8. KR egress is not a prerequisite for these read endpoints (still recommended to stay close to real traffic) |
| `2356 sdp/v2/widget/products/` is a component-level product endpoint | **404**, that path is not registered |
| `10086 sdp/v1/modules/products/` | the real template includes `vendor-items/{vid}/quantity-info-with-item`; the short path is 404 |
| `home/main` is the breakthrough main data-fetch route | the signature really is broken through (200/137 KB), but **a guest only gets the skeleton**, products need session/bucket |
| brand-shop needs x-cp-s | it does not: anonymous (only X-Signature) is already **200**; `home/main` is the one that must carry it |
| `/v3/products/search` 404 | true; returns the Spring whitelabel error page |

---

## 5. Startup notes (requesting each endpoint from Python)

All commands run from the **repo root**. First distinguish the two modes:

| Mode | What it needs | What to install |
|---|---|---|
| **Offline / reproduce** (default) | no network, no device | Python 3.9+ standard library is enough (`verify_s1_e2e.py` additionally needs `unicorn` + `.so`) |
| **Live, really send** | freshly signed here + an egress IP | `pip install -r crawler/requirements.txt` (`curl_cffi`, `unicorn`; device signing additionally needs `frida`) |

### 5.1 Prerequisite credentials and environment variables
A live request needs a **capture of the same install** (`c4/c7/s6`/`coupang-app`, code cannot generate them) and that device's `pcid`:

| Variable | Purpose | Default / source |
|---|---|---|
| `data/home_request_capture.json` | `c4/c7/s6` + `coupang-app` (one-time bootstrap) | already shipped with the repo; re-capture with `grab_home_headers.py` |
| `CP_PCID` | install id `wl_pcid` (needed by X-Signature) | if unset, `probe_endpoints.py` reads it from the device over adb `su` |
| `CP_SO` / `CDSSDK_SO` | path of the `libcdssdk.so` the offline s1 must emulate | if unset, uses the built-in default of `OfflineS1` |
| `CP_SERIAL` | adb serial | `emulator-5554` |
| `CP_PRODUCT_ID` | real product id used by PDP / review routes | `9165805224` |
| `crawler/proxies.txt` | KR proxy pool credentials (Live without `--direct` only) | gitignored, bring your own |

### 5.2 Startup commands per script

```bash
# ── Product collection surface (brand-shop) ────────────────────
# offline demo (parses the Nike capture, stdlib only — the one line to run in an interview)
python3 crawler/coupang_crawler.py --brand "나이키" --category "운동화/의류"
python3 crawler/coupang_crawler.py --src fixtures/brandshop_nike_page1.json
# live fetch (needs a KR IP + a signer); for pure-Python signing set CP_PCID + CP_COUPANG_APP, else the device oracle
CP_PCID=<pcid> CP_COUPANG_APP=<coupang-app> \
    python3 crawler/coupang_crawler.py --brand "나이키" --pages 3 --live
#   output → data/products.jsonl

# ── All 33 endpoints probed (each freshly signed locally, x-cp-s + X-Signature; never replayed) ───
python3 crawler/probe_endpoints.py --out data/endpoint_probe_kr.json          # KR proxy, all routes
python3 crawler/probe_endpoints.py --only brandshop,home_main                 # only the named ids/groups
python3 crawler/probe_endpoints.py --direct --out data/endpoint_probe_direct.json   # direct (the geo-gate control)
python3 crawler/probe_endpoints.py --only brandshop,home_main \
        --anon brandshop,home_main --out data/endpoint_probe_anon.json        # anonymous (X-Signature only, no x-cp-s)
#   output → the json at --out + raw responses in data/probe_live/*.json

# ── Personalized home feed: replay the app's self-signed request (offline home/main s1 lands only ~56-75% per try, so replay is the most faithful) ──
python3 crawler/replay_home.py                                                # CP_GRAB overrides the capture path
# follows the home feed's asyncProductUris + pagination and normalizes the products
python3 crawler/fetch_async_widgets.py --plan data/home_feed_live_*.json      # prints the plan only, no network
python3 crawler/fetch_async_widgets.py --out data/home_products_full.jsonl \
        --capture data/home_request_capture.json data/home_feed_live_*.json   # really sends + merges and normalizes

# ── Capture a fresh self-signed request header (needs emulator + frida-server + app) ───
python3 crawler/grab_home_headers.py                                          # CP_SERIAL/CP_HOOK/CP_GRAB_OUT override the defaults

# ── Egress check and pure-signing self-test (no endpoint requests) ────
python3 crawler/proxies.py --check     # verify the KR proxy pool (11/11 Korean IPs)
python3 crawler/signer.py              # X-Signature: pure Python, 17/17
python3 crawler/xcps.py                # x-cp-s structure + deterministic fields vs a live token → PASS
```

### 5.3 Which script hits which endpoints

| Endpoint you want | Script to use | Notes |
|---|---|---|
| brand-shop product list (main collection surface, fields 1~9) | `coupang_crawler.py` | anonymous is enough, `--live` really sends, by default parses the capture offline |
| all 33 entries (intro/categories/home/reviews/templates/gated surfaces…) | `probe_endpoints.py` | signs fresh per entry, `--only`/`--anon`/`--direct` combined |
| personalized home + lazy-loaded product feed | `replay_home.py` → `fetch_async_widgets.py` | replays the app's freshly signed headers (home/main must carry x-cp-s) |
| **mint tokens on the spot for any path (the real collection surface)** | `live_fetch.py` | mints x-cp-s+X-Signature offline, signs any URL/pagination, does not consume the replay window |
| **continuously crawl brand-shop by brand + pagination** | `./crawl.sh` | wrapper: source `.env` → `coupang_crawler.py --live`, passes arguments through |
| bake credentials into `.env` (one-time) | `make_env.py` | extracts 5 credentials + `.so` path from the capture → a `chmod 600` `.env` (gitignore) |
| re-bootstrap credentials (new device) | `grab_home_headers.py` | produces a new `home_request_capture.json` |

> **`replay_home.py` vs `live_fetch.py`**: the former can only replay **those few fixed URLs** from the capture as-is
> (the path is bound into `s1`, changing a parameter breaks it, and it consumes x-cp-s freshness), good for a connectivity smoke test; the latter, after extracting
> 5 one-time credentials from the same capture, mints brand-new tokens on the spot for **any path**, which is the actually scalable collection path.

### 5.4 Signer reproduction (no endpoint requests; verifies "signed here = accepted by the device")

```bash
python3 crawler/verify_s1_e2e.py        # home/main offline end-to-end 16/16 (needs the .so via $CDSSDK_SO)
python3 crawler/verify_s1_parity.py     # offline vs the device's native signer 6/6 (needs emulator + frida-server)
python3 crawler/s1_cascade.py           # s1 = keyless 3-stage SHA-256 cascade, 14/14
```

Artifacts: `data/endpoint_probe_kr.json`, `_direct.json`, `_anon.json`, `data/s1_parity_paths.json`;
raw responses are written to `data/probe_live/*.json`.

---

## 6. Limitations

- `c4/c7/s6` come from a capture of the same install; changing devices requires re-bootstrapping (the `c9` counter has already incremented, without triggering anti-replay).
- Reachability of the home product feed, search and PDP depends on **session state and device integrity**; this run only proves results "under the current guest session".
- The 3 MB template and product-page response bodies are large, so the collection side needs rate limiting and caching; this test made 1 request per route and did no stress validation.
- The request body structures of `searchbar` / `discovery-feed` are not fully reversed, so they can only be marked as insufficient parameters.
