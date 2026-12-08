# Coupang Product & Deals Collection — Analysis & Solution Design

> **English** | [中文](ANALYSIS-AND-DESIGN.zh-CN.md)

**Target:** Coupang Android app `com.coupang.mobile` 9.5.1 (base 160 MB + 2 splits), API host `cmapi.coupang.com`
**Scope:** publicly accessible product catalog / promotional data, low-volume, analysis-focused
**Result in one line:** the crypto + protocol layers are fully reproduced and the **brand-shop modular route delivers 7 of the 9 target fields with no login**; the 403 on high-value routes (PDP / search) was initially hypothesized to be device hardware integrity, but real-device testing (2026-12-06) disproved that — the actual gate is an **L5 gateway path-template matching defect** (`;x` / `;matrix` mid-segment flips 403→200, zero signature, device-independent), so PDP is reachable and yields all 9 fields. Signature reversal and data access are **orthogonal**: the signing work is a protocol-RE result; data reach comes from the routing defect (a single gateway-normalization fix closes it). See `PDP-ROUTING-BYPASS.md`.

---

## Part 1 — Target Analysis

### 1.1 Methodology
Static → dynamic → native → device-oracle → end-to-end, each stage falsifying the previous stage's hypothesis:
1. **Static** — `apktool` + `jadx` on base/splits; map the networking stack (`CoupangNetworkImpl`, `SignatureHeaderOkHttpInterceptor`), header builders, and `networkSecurityConfig`.
2. **Dynamic** — mitmproxy on a real device to capture the on-wire header set and the server-driven-UI responses.
3. **Native** — Unicorn/Frida on `libcdssdk.so` to recover the `x-cp-s` token internals (14-segment canonical; `s1` later proven to be a **keyless 3-stage SHA-256 cascade** over public request data — no device key / keystore / ECDH / AES-GCM). 2287 runtime-decrypted constants recovered; `s1` now reproduced device-free end-to-end for `home/main` (16/16) via Unicorn emulation of the shipped `.so`.
4. **Device oracle** — a thin in-app probe that invokes the app's *own* signer by broadcast, turning the device into an offline signing service for research (an alternative backend now that signing is device-free).
5. **Controlled A/B** — route-admission matrix across same-IP / same-signature / path-spelling variants to isolate *what actually gates* each route — which is how the `;x` path-template defect was found.

### 1.2 API / data-source discovery
Coupang uses a **server-driven UI (SDP/RDS)** model. Two endpoint families on `cmapi.coupang.com`:
```
GET /modular/v1/pages/{pageId}/{pageName}        # page skeleton + product lists
GET /modular/v1/endpoints/{endpointId}/{resource} # ~280 enumerable endpoints
```
Key routes (full table in `API-INVENTORY.md`):

| Route | Purpose | Login | Device trust | Observed |
|---|---|---|---|---|
| `/modular/v1/pages/11/products/brand-shop?brandName=` | **brand product list (structured)** | no | low | **200** ✅ |
| `/v3/intro` | session bootstrap → `sid` | no | low | 200 ✅ |
| `/modular/v1/pages/32/home/main` | home feed (paged) | no | low | 200 ✅ |
| `/v3/categories/all` | category tree (237 nodes) | no | low | 200 ✅ |
| `endpoints/2333/.../sdp/.../products/{id}` | **PDP (seller, options, brand)** | no | low* | **403 → 200 via `;x`** ✅ |
| `endpoints/12384/.../search` | search | no | low* | **403** (route-dependent; see below) |

\* The 403 on these routes is **not** a device-trust gate (see §1.4 / §1.5). It is an **L5 path-template matching defect**: a `;x` mid-segment on the SDP-platform routes flips 403→200 with zero signature and a non-matching device. PDP then returns all 9 fields. `GenericPageResolver` routes (`search-home`, `link-categories`) are `;x`-immune, and the search main link still returns `RET9999` pending further smali RE.

**Finding:** the brand-shop route returns a *flat, fully-typed* product list (`entityList[i].type == PRODUCT_VITAMIN → entity.displayItem`) — no RDS tree to walk, prices/options/ratings pre-parsed. This is the cleanest *structured* collection surface and the basis of the PoC; PDP (reached via `;x`) supplies the remaining `seller` detail.

### 1.3 Authentication requirements
- **No login needed** for the catalog surface (home feed, brand-shop, categories). A guest session (`sid` from `/v3/intro`) binds requests via `cartSessionId`; a stale `sid` yields 403 / empty shells.
- Login (OAuth + **DPoP** proof-of-possession) only unlocks user-scoped routes; it is **not** what gates PDP/search (proven by same-account multi-device A/B).

### 1.4 Anti-bot controls observed (8-layer defense-in-depth)
| Layer | Control | Gates | Breakable in software? |
|---|---|---|---|
| L1 Edge | **Akamai** (JA3/JA4 TLS fp, `_abck`/`bm_sz`) | naked clients / plain curl | ✅ real-app TLS fp (curl_cffi `chrome`) |
| L2 Geo | **Korea egress IP** + `TARGET-MARKET=KR` | non-KR IP → app won't even load | ✅ KR proxy pool (11 IPs, SKT/KT/LG U+ mobile + KT broadband; verified) |
| L3 Sig | **`X-Signature`** = `SHA-256(ts + pcid.takeLast(n))`, keyless | tamper / replay | ✅ offline (17/17 match) |
| L3 Sig | **`x-cp-s`** = 14-segment canonical + keyless 3-stage SHA-256 cascade (`s1`) + monotonic counter | forged requests | ✅ device-free (Unicorn emulation of the `.so`; `home/main` 16/16) |
| L4 Session | **`sid`** guest session | no / stale session | ✅ refresh |
| L5 Gateway | **path-template routing** admission | high-value routes (PDP / search) | ⚠️ **defective** — a `;x` / `;matrix` mid-segment bypasses it (zero signature, device-independent) |
| ~~L6 Device~~ | ~~Play Integrity `STRONG` + hardware Key Attestation~~ (**hypothesis disproven 2026-12-06**) | — | PDP 403 is L5 path-spelling, **not** device trust — proven on a real Play-certified device (PKB110). Read endpoints don't even verify the `x-cp-s` cryptographic value. |
| L7 Fraud | **Incognia** 3rd-party device risk; app self-reads `ro.kernel.qemu` etc. | high-risk device profile | 🟡 hookable, not the primary gate |

### 1.5 Security measures — what's confirmed
- **No certificate pinning** (`networkSecurityConfig` has no pin-set, no `CertificatePinner`) — so a clean device + mitmproxy can observe PDP traffic once L6 is satisfied.
- `X-Signature` is **keyless and fully offline** (verified 17/17 against captures). `signer.sign_x_signature()` reproduces it.
- `x-cp-s`'s `c7` is a bare 91-byte P-256 public key with **no cert chain / no attestation extension** — it is *not* a hardware-attestation carrier.
- **Root cause (corrected 2026-12-06 by real-device testing):** the PDP 403 is **not** a device-integrity gate. On a factory-locked Play-certified phone (PKB110) the *same* PDP request still returned 403 — so device trust was never the discriminator. The real cause is an **L5 gateway path-template matching defect**: the router blacklists the exact PDP path template, but a `;x` / `;matrix` mid-segment (ignored when the path is dispatched, but not when it is matched) slips past the blacklist → 403→200, with **zero signature and a non-matching device descriptor**. Read endpoints do not validate the `x-cp-s` cryptographic value at all (even a corrupted `s1` returns 200). The gate is a *path-spelling* flaw, not the device. (This corrected the earlier "L6 hardware wall" hypothesis; full write-up and remediation in `PDP-ROUTING-BYPASS.md`.)

---

## Part 2 — Solution Design

### 2.1 Security-bypass strategy
Split the problem by layer honesty:
- **L1–L4 (algorithm/protocol problems) — solved in software.** Real-app TLS fingerprint (curl_cffi), offline `X-Signature`, device-free `x-cp-s` (keyless `s1`, Unicorn emulation of the `.so` — the on-device Frida oracle is now only an alternative backend), fresh guest `sid`, and a **Korea egress pool** (`crawler/proxies.py` — QuantumProxies mobile sticky-per-SID across SKT/KT/LG U+ + a Geonode KR endpoint, rotated per page; 11/11 verified returning KR carrier IPs). This unlocks the entire **catalog surface** (home feed, brand-shop, categories) anonymously.
- **L5 high-value routes (PDP / search) — reached via a gateway routing defect, not a device bypass.** The 403 is an L5 path-template matching flaw, not device trust (see §1.5). A `;x` / `;matrix` mid-segment on the SDP-platform routes flips 403→200 with **zero signature and a non-matching device descriptor**, so PDP returns all 9 fields. This is *orthogonal* to the signing work and would be closed by a single gateway path-normalization fix. Honest limits: it is route-dependent (`GenericPageResolver` routes such as `search-home` / `link-categories` are `;x`-immune; the search main link still returns `RET9999`), and params / POST / login / pagination remain untouched — real data coverage ≈15%. We explicitly do **not** recommend keybox injection / TEE key extraction; they are unnecessary here (no device gate to defeat) and collapse the moment Google revokes the keybox.
- **For defenders (the useful takeaway):** canonicalize the path *before* route-admission matching (strip matrix params), and have read endpoints actually verify the `x-cp-s` cryptographic value rather than only its structural presence. See `PDP-ROUTING-BYPASS.md` for the full remediation.

### 2.2 Data-acquisition strategy
- **Primary route:** `GET /modular/v1/pages/11/products/brand-shop?brandName={brand}` → paginate by `rData.nextPageKey` (e.g. `"123|20"`). Each `PRODUCT_VITAMIN` card's `displayItem` yields: productId, name, options (`itemName`), original/sale price, discount%, rating, thumbnail.
- **Field mapping to the 9 requested fields:**

  | Field | Source | Status |
  |---|---|---|
  | productId | `displayItem.id` | ✅ |
  | name | `displayItem.title` | ✅ |
  | options | `displayItem.itemName` | ✅ (≈55% of cards carry it) |
  | brand | request parameter (`brandName`) | ✅ |
  | category | crawl context (per-category PLP) + `categories/all` tree | ✅ (derived) |
  | listPrice | `displayItem.originalPrice` | ✅ (present when discounted) |
  | salePrice | `displayItem.salesPrice` | ✅ |
  | discountPct | `displayItem.discountRateValue` | ✅ |
  | **seller** | PDP only (endpoint 2333) | ✅ via `;x` routing bypass |

  **7 of 9 fields collected anonymously from the structured brand-shop surface;** `seller` lives only on PDP, which is reachable via the `;x` routing defect (§1.5 / §2.1) — zero signature, device-independent. `category` is known from the crawl axis rather than the card body. The original PDP 403 was an *L5 path-spelling* boundary, not device integrity and not an engineering failure.

### 2.3 Error handling
- Classify by signal: `403` + `errors.edgesuite.net` (Akamai/edge — rotate IP/fp) vs `403` JSON from gateway (route admission — retry with a `;x` path variant on `;x`-vulnerable routes) vs `RET####` business codes vs stale-`sid` empty shells. Each class routes to a different remediation, never a blind retry.
- Signing failures (oracle returns `code != 0`, or no x-cp-s) fail fast with a clear message rather than sending an unsigned request that burns the IP's reputation.

### 2.4 Retry strategy
- Exponential backoff with jitter on 5xx / transient edge 403; on gateway route-admission 403, **do not blind-retry the same path** — retry once with the `;x` path variant (deterministic fix on vulnerable routes), otherwise treat as a hard route block.
- Refresh `sid` on empty-shell responses before retrying content.
- Respect the monotonic `x-cp-s` counter: one signature per request, never replay.

### 2.5 Scalability considerations
- Collection is **embarrassingly parallel by brand/category** — shard the brand list across workers, each with its own KR IP + `sid`.
- The scaling bottleneck is **not** parsing, bandwidth, or device supply (PDP needs no `STRONG` device — see §2.1); it is the supply of **Korea egress IPs** and `sid`/`x-cp-s` freshness. Stateless parser workers do the fan-out, each with its own KR IP + `sid`.
- Keep to the assignment's low-volume rule: the design scales, the demo does not crawl aggressively.

### 2.6 Monitoring & observability
- Per-route **admission dashboard** (200 vs 403-edge vs 403-gateway vs empty-shell) — the first alarm when Coupang changes the route×trust matrix or rotates the signing algorithm version (watch `x-cp-s` `s2` = `1.1.0`).
- **Field fill-rate** time series per field (the crawler already prints this coverage table) — a sudden drop flags a response-schema change.
- Credential health: `x-cp-s` monotonic-counter drift, `sid` TTL, and **a canary PDP probe with/without `;x`** — the day the `;x` variant stops returning 200 is the day Coupang shipped the gateway path-normalization fix.

### 2.7 Data-quality validation
Implemented in `coupang_crawler.validate()`:
- required-field presence (productId, name, salePrice);
- deduplication by productId;
- price sanity (`salePrice ≤ listPrice`), discount range `0–100`;
- **cross-check:** reported `discountPct` vs. derived `(list−sale)/list` within ±2 pts — catches silent schema/price drift. (Nike fixture: 20 cards, **0 warnings**.)

---

## Deliverables map
- One-pager → **this file**
- Runnable crawler → `../crawler/coupang_crawler.py` (offline demo needs no network/device)
- Signing reproduction → `../crawler/signer.py`
- Layered security model → `SECURITY-MODEL.md`
- Endpoint & route-admission inventory → `API-INVENTORY.md`
