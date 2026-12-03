# Coupang Offensive Security Take-Home — Product & Deals Collection

Reverse-engineering analysis + a runnable proof-of-concept collector for Coupang's
product/promotion data, built against the Android app `com.coupang.mobile` 9.5.1.

> **Ethics / scope.** Only Coupang's own public catalog surface was analyzed, at low
> volume. No login/account attack, no privilege escalation, no bulk crawling. All
> captured signatures/tokens in the evidence are expired and used only for mechanism
> analysis. The PoC's default mode replays nothing — it parses one captured response.

---

## TL;DR

- **Crypto + protocol layers fully reproduced:** Akamai TLS fingerprint, keyless `X-Signature` (17/17 match, reproduced offline), native `x-cp-s` token, guest session `sid`.
- **7 of 9 target fields collected with no login** via the `brand-shop` modular route.
- **The remaining wall is hardware, not software:** high-value routes (PDP / search) require **Play Integrity `STRONG` + hardware Key Attestation**. This is characterized precisely (see docs) rather than bypassed.

---

## Run it (30 seconds, no network, no device)

The default **offline** mode parses a real captured Coupang API response and emits the
assignment's 9-field schema. **Standard library only** — nothing to install.

```bash
cd crawler
python3 coupang_crawler.py --brand "나이키" --category "운동화/의류"
```

Expected output: 20 products, a per-field coverage table (7/9 fully filled),
data-quality validation (0 warnings on the fixture), and a sample record.
Results are written to `data/products.jsonl`.

Reproduce the signatures offline (zero-dependency), validated against live data:
```bash
python3 crawler/signer.py     # X-Signature: keyless SHA-256, 17/17 match
python3 crawler/xcps.py       # x-cp-s: deterministic fields reproduced vs a live token -> PASS
```
See `docs/SIGNING.md`: X-Signature is 100% pure Python; x-cp-s's deterministic fields
are reproduced & validated in pure Python; and `s1` was **cracked to a keyless 3-stage
SHA-256 cascade** over public request data (`SHA256(canonical[::-1])`,
`SHA256(partial[::-1])`, then `SHA256(serialize(…))`) — verified byte-exact against 14
live signings (`crawler/s1_cascade.py`). The earlier "keystore/ECDH-bound" model was
**disproven by live instrumentation**: s1 has no secret and no device binding. A
Frida-RPC host-side signer also produces valid tokens (the one keyless native encoder
is not yet ported to Python).

```bash
python3 crawler/s1_cascade.py   # s1 = SHA256(serialize(H0,H1)), keyless -> PASS 14/14
```

### Live mode (optional — requires Korea IP + on-device signing oracle)
```bash
pip install -r crawler/requirements.txt           # curl_cffi (edge TLS fingerprint)
python3 crawler/proxies.py --check                 # verify the Korea egress pool (L2)
CP_SERIAL=<device> python3 crawler/coupang_crawler.py --brand "나이키" --pages 3 --live
```
Live mode needs two things: a **Korea egress IP** (L2) and the **on-device probe** that
mints `x-cp-s`.
- **L2 is handled**: `crawler/proxies.txt` holds a working KR proxy pool (QuantumProxies
  mobile across SKT/KT/LG U+ + a Geonode KR endpoint); `proxies.py` rotates a sticky IP
  per page. `--check` confirmed 11/11 return Korean carrier IPs.
- **The in-process native signer is the remaining external dependency** — only because
  s1's final 70-byte `serialize()` step is still native-resident (it is **keyless**, not
  keystore-bound; see `docs/SIGNING.md`). Without a device, live mode fails fast with a
  clear message, by design, so it never sends an unsigned request.

---

## Layout

```
coupang-research/
├── README.md                     ← you are here
├── docs/
│   ├── ANALYSIS-AND-DESIGN.md    ← ★ the one-pager (target analysis + solution design)
│   ├── SECURITY-MODEL.md         ← 8-layer defense-in-depth model
│   └── API-INVENTORY.md          ← endpoints + route-admission matrix
├── crawler/
│   ├── coupang_crawler.py        ← ★ runnable PoC (offline default, live optional)
│   ├── signer.py                 ← X-Signature (offline) + x-cp-s oracle
│   ├── proxies.py                ← Korea egress pool loader + rotation (L2)
│   ├── xcps.py                   ← x-cp-s structure + pure-Python builder + live-token validator
│   ├── s1_cascade.py             ← s1 = keyless 3-stage SHA-256 cascade (verified 14/14)
│   ├── frida_signer/             ← host-side x-cp-s signer (Frida RPC into the real native signer)
│   │   ├── frida_sign.py         ·   replaces the am-broadcast/logcat oracle; returns code-0 tokens
│   │   ├── capture_dss.js        ·   analysis harness: captures the native signing I/O boundary
│   │   ├── agent.js  agent.compiled.js  (prebuilt w/ frida-java-bridge; no npm needed)
│   ├── proxies.txt               ← KR proxy credentials (gitignored; live-mode only)
│   └── requirements.txt          ← live-mode only
├── fixtures/
│   ├── brandshop_nike_page1.json ← real captured API response (offline input)
│   ├── xcps_live_token.txt       ← real x-cp-s token (deterministic-field validation)
│   └── s1_cascade_vectors.json   ← 14 live (H0,H1,M,s1) vectors (hashes only, no device IDs)
└── data/
    └── products_sample.jsonl     ← example output (20 Nike products)
```

## Deliverables → assignment mapping
| Assignment item | Where |
|---|---|
| Analysis & Solution Design one-pager | `docs/ANALYSIS-AND-DESIGN.md` |
| Signature reverse-engineering (X-Signature + x-cp-s) | `docs/SIGNING.md`, `crawler/xcps.py` |
| Simple crawler script | `crawler/coupang_crawler.py` |
| Anti-bot / security measures | `docs/SECURITY-MODEL.md`, one-pager §1.4–1.5 |
| API / data-source discovery | `docs/API-INVENTORY.md`, one-pager §1.2 |
| Error / retry / scalability / monitoring / data-quality | one-pager §2.3–2.7 |

## What is and isn't collected
| | Fields | Source |
|---|---|---|
| ✅ anonymous | productId, name, options, brand, category, listPrice, salePrice, discountPct | brand-shop route + crawl context |
| 🔴 gated | seller | PDP (endpoint 2333) — behind Play Integrity `STRONG` |

The missing `seller` is an **access-control boundary** (device integrity), not a parsing
or pipeline failure — the one-pager explains the sustainable way to reach it with
legitimate hardware.
