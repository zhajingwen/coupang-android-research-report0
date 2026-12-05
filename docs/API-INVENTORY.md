# Coupang API & Route-Admission Inventory

> Host: `cmapi.coupang.com` · App: `com.coupang.mobile` 9.5.1
> Model: **server-driven UI (SDP/RDS)** — pages return widget skeletons + product lists; ~280 numbered endpoints enumerable from the APK.

## Endpoint families
```
GET /modular/v1/pages/{pageId}/{pageName}          # page skeleton + product lists
GET /modular/v1/endpoints/{endpointId}/{resource}  # ~280 numbered endpoints
GET /v3/{...}                                       # session, categories, reviews
```

## Notable endpoints (static-confirmed + capture-verified)
| endpointId | Path fragment | Purpose |
|---|---|---|
| 2333 | `sdp/v2/platform/products/{id}` | **PDP** (seller, options, brand) |
| 2356 | `sdp/v2/widget/products/` | component-level product |
| 10086 | `sdp/v1/modules/products/` | module-level product |
| 10102 | `api/v1/home/category` | home category |
| 12383 | `global/categories/home` | global category tree |
| 12384 | `api/v1/viewer/search` | search |
| 598 | `discovery-feed/items` | discovery feed |
| 555 / 10099 | `target-promotion-nudging` | deals / promo nudges |
| 112234 | `variable-templates` | template registry (~3 MB) |

## Route-admission matrix (same device · same IP · same session)
Measured with the app's own OkHttp stack, logcat cleared and polled per request.

| HTTP | rCode | Method | Route | Login | Device trust |
|---|---|---|---|---|---|
| **200** | RET0000 | GET | `/v3/intro` → `sid` | no | low |
| **200** | RET0000 | GET | `/v3/categories/all` (237 nodes) | no | low |
| **200** | RET0000 | GET | `/modular/v1/pages/11/products/brand-shop` | no | low |
| **200** | RET0000 | GET | `/v3/review/bestReview` | no | low |
| **200** | RET0000 | GET | `/v3/review/rating-total-summary` | no | low |
| **403**→**200** | RET9999→RET0000 | GET | `/modular/v1/endpoints/2333/sdp/v2/platform/products/{id}` (**PDP**) | no | ~~STRONG~~ **路由拼写**:中间段加 `;x` → 200 (112KB) |
| **403**→200 | RET9999→RET0002 | GET | `/modular/v1/pages/47/sdp-atf-ads/{id}/{vi}` | no | ~~STRONG~~ `;x` → 到源站(缺参数) |
| **403**→200 | RET9999→RET0002 | GET | `/modular/v1/pages/43/search-home` | no | ~~STRONG~~ `;x` → 到源站(缺参数) |
| 404 | RET0400 | GET | `/v3/products/search` (legacy) | — | — |

**Reading (旧):** `200` and `403` coexist on one IP/session/signature — admission looked like **per route × device trust**. The 403s carry `RET9999 시스템 오류` with an edge-echoed `rand`.

> **修正 (2026-12-06):** 上述 403 **不是** device-trust / 完整性门禁。真实机制是 **L5 网关路径模板匹配缺陷**:
> 在路径**中间段**插 `;matrix`(后端 `removeSemicolonContent` 先剥除)即旁路前置过滤,403→200。真机实测:
> `.../2333/sdp/v2/platform;x/products/{id}` → **200 RET0000 · 112 KB 真实 PDP**(零签名、locked/green 真机)。
> 完整证据与复现见 [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md)。上表"STRONG/no"列按此作废。

## Brand-shop response shape (the collection surface)
```
rData.entityList[] :
  type == "BANNER" | "LINK_GROUP" | "PRODUCT_GROUP" | "DUMMY"
  type == "PRODUCT_VITAMIN" -> entity.displayItem {
      id, itemId, vendorItemId,
      title, itemName(=options),
      originalPrice:["44,000","원"], salesPrice:["18,900","원"],
      discountRate:"57%", discountRateValue:57,
      ratingAverage, ratingCount, soldOut, thumbnailSquare
  }
rData.nextPageKey : "123|20"   # pagination cursor
rData.totalCount  : 17711
```
One captured Nike page = 20 `PRODUCT_VITAMIN` cards, `totalCount` 17,711 → ~886 pages available. The PoC collects page 1 from the bundled fixture (offline) and demonstrates the exact parse + 9-field mapping.

---

## Live re-test (2026-12-03) — every route re-signed fresh, not replayed

Full results **and the Python launch guide** (哪个脚本打哪条接口、参数与环境变量):
[`ENDPOINT-LIVE-TEST.md`](ENDPOINT-LIVE-TEST.md) §5 启动说明. 33 routes probed with
freshly minted `x-cp-s` (offline s1) + `X-Signature`:

| Outcome | Count | Routes |
|---|---|---|
| 200 + `RET0000` **with real payload** | 14 | intro, categories/all, brand-shop (Nike/Adidas + page 2), home/main (+p1/p2), global categories, home category, variable-templates (3 MB), featureFlagList, bestReview, rating-total-summary |
| 200 + `RET0000` but **empty payload** | 11 | module 10086, overlay 12631, discovery 598, nudging 555/10057/10099, splash 12752, notice 13017, msgbox 5553, lapse 125728, cart itemCount |
| **403** `RET9999` | 5 | PDP 2333, handlebar 12434, search-home 43, sdp-atf-ads 47, recommendation feeds |
| **404** | 1 | `2356 sdp/v2/widget/products/` — path not registered |
| **business error** | 2 | viewer/search 12384 (`RET9999` in a 200), searchbar 125724 (`RET0002`) |

Corrections to the matrix above:

- **Geo is not enforced on this read surface.** Direct egress from the UK produced the same
  25/33 `RET0000` as the KR proxy pool. Korea egress is *not* required to read these routes.
- **`10086` template is longer than listed**:
  `/modular/v1/endpoints/10086/sdp/v1/modules/products/{productId}/vendor-items/{vendorItemId}/quantity-info-with-item?quantity=`
- **`brand-shop` needs no `x-cp-s`** (anonymous: `X-Signature` only → 200). **`home/main` does**
  (anonymous → 403); with a fresh self-signed token it returns 200 / ~137 KB.
- **`home/main` for a guest session is a skeleton** (4 entities: U-widget banner, 41-link
  LINK_GROUP, banner, one lazy DUMMY) with no `productId`. The product-bearing variant in
  `data/home_feed_live_1/2.json` belongs to a warmed-up app session / A-B bucket, so the home
  feed is not a stable collection surface — brand-shop remains the one that is.
- `data/probe_live/brandshop.json` (live, 2026-12-03): 20 cards, `totalCount=82005`, prices real
  (e.g. 44,000 → 17,000 KRW, -61%); the 9-field schema fills 14/15 internal fields, `seller` still null.
