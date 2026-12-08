# Coupang Offensive Security Take-Home — Product & Deals Collection

> **English** | [中文](README.zh-CN.md)

Reverse-engineering analysis + a runnable proof-of-concept collector for Coupang's
product/promotion data, built against the Android app `com.coupang.mobile` 9.5.1.

> **Ethics / scope.** Only Coupang's own public catalog surface was analyzed, at low
> volume. No login/account attack, no privilege escalation, no bulk crawling. All
> captured signatures/tokens in the evidence are expired and used only for mechanism
> analysis. The PoC's default mode replays nothing — it parses one captured response.

---

## TL;DR

- **Crypto + protocol layers fully reproduced:** Akamai TLS fingerprint, keyless `X-Signature` (17/17 match, reproduced offline), native `x-cp-s` token, guest session `sid`.
- **`x-cp-s` `s1` reproduced device-free end-to-end** (`home/main` route, 16/16, `SHA256(M)==s1`): keyless; the `enc` core runs in a Unicorn emulation of the shipped `.so` — no device, no keystore, no network.
- **7 of 9 target fields collected with no login** via the `brand-shop` modular route; the `brand-shop` surface remains the cleanest *structured* list and the basis of the PoC.
- **High-value routes (PDP / search) are reachable — the gate is an L5 routing flaw, not a hardware wall.** The PDP 403 was re-investigated on a real Play-certified device (PKB110, 2026-12-06) and is **not** Play Integrity `STRONG`: it is an **L5 gateway path-template matching defect** — inserting a `;x` / `;matrix` mid-segment flips 403→200 with **zero signature and a non-matching device**. PDP then yields all 9 fields (incl. `seller`). Read endpoints do not verify the `x-cp-s` cryptographic value (even a corrupted `s1` returns 200). Real data confirmed on 6 surfaces; honest real coverage ≈15% (params / POST / login / pagination untouched). See `docs/PDP-ROUTING-BYPASS.md`.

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
**disproven by live instrumentation**: s1 has no secret and no device binding.

**`s1` is now reproduced device-free end-to-end** for the `home/main` route (16/16,
`SHA256(M)==s1`): the keyless `enc` transform runs in a **Unicorn emulation of the shipped
`libcdssdk.so`** (no device, no Frida, no network), and the inputs, seam, assembly and final
SHA are pure Python. A Frida-RPC host-side signer remains an alternative backend.

```bash
python3 crawler/s1_cascade.py    # s1 = SHA256(serialize(H0,H1)), keyless -> PASS 14/14
python3 crawler/verify_s1_e2e.py # home/main s1 device-free end-to-end -> 16/16 (needs the .so; $CDSSDK_SO)
```

### Live mode (optional — requires Korea IP; signing no longer needs a device)
```bash
pip install -r crawler/requirements.txt           # curl_cffi (edge TLS fingerprint)
python3 crawler/proxies.py --check                 # verify the Korea egress pool (L2)

# one-time: freeze the device credentials from a capture into .env (gitignored)
python3 crawler/make_env.py
# then crawl any brand, auto-paging — .env is sourced for you by the wrapper:
./crawl.sh --brand "나이키" --pages 5 --out data/nike.jsonl
```
`crawl.sh` sources `.env` and runs `coupang_crawler.py --live`; all flags pass through.
For an arbitrary `home/main`-family path (not just brand-shop), `crawler/live_fetch.py`
mints a fresh `x-cp-s` + `X-Signature` per request from the same `.env`. The on-device
Frida backend (`CP_SERIAL=<device> … --live`) stays supported as an alternative.
Live mode needs two things: a **Korea egress IP** (L2) and the **on-device probe** that
mints `x-cp-s`.
- **L2 is handled**: `crawler/proxies.txt` holds a working KR proxy pool (QuantumProxies
  mobile across SKT/KT/LG U+ + a Geonode KR endpoint); `proxies.py` rotates a sticky IP
  per page. `--check` confirmed 11/11 return Korean carrier IPs.
- **Signing no longer requires a device.** s1's `enc`/`serialize` step is keyless native
  code, and it now runs in a **Unicorn emulation of the shipped `libcdssdk.so`** — so a valid
  `x-cp-s` can be minted with only the `.so` (no device, no Frida). For `home/main` this is
  verified device-free end-to-end, 16/16 (`crawler/verify_s1_e2e.py`; see `docs/SIGNING.md §2`
  and `docs/HOME-MAIN-BREAKTHROUGH.md §8`). The Frida-RPC on-device signer
  (`CP_SERIAL=<device> … --live`) remains supported as an alternative backend. Either way,
  without a working signer live mode fails fast by design, so it never sends an unsigned request.

---

## Layout

```
coupang-android-research-report/
├── README.md                     ← you are here
├── FINDINGS.md                   ← one-screen summary of what was reproduced / what's gated
├── pyproject.toml  uv.lock       ← env (optional; the offline PoC is stdlib-only)
├── crawl.sh                      ← live-crawl wrapper: source .env → coupang_crawler.py --live
├── tools/grab_credential.md      ← how to capture the 5 one-time device credentials
├── docs/
│   ├── ANALYSIS-AND-DESIGN.md    ← ★ the one-pager (target analysis + solution design)
│   ├── SECURITY-MODEL.md         ← 8-layer defense-in-depth model (L6 归因已于 2026-12-06 修正)
│   ├── PDP-ROUTING-BYPASS.md     ← ★ PDP 403 真因:L5 路由模板匹配缺陷(;x 中间段绕过),真机独立复现
│   ├── API-INVENTORY.md          ← endpoints + route-admission matrix
│   ├── SIGNING.md                ← ★ X-Signature + x-cp-s + the keyless s1 cascade, end to end
│   ├── HOME-MAIN-BREAKTHROUGH.md ← ★ device-free s1 for home/main (Stage 0–2 derivation)
│   ├── ENDPOINT-LIVE-TEST.md     ← ★ 33 routes re-probed with FRESH signatures (which really return data)
│   └── RUNBOOK.md                ← step-by-step repro / live-mode operator guide
├── crawler/
│   ├── coupang_crawler.py        ← ★ runnable PoC (offline default, live optional)
│   ├── make_env.py               ← freeze device creds from a capture into .env (for --live)
│   ├── live_fetch.py             ← ★ device-free fetch of ANY cmapi path (fresh x-cp-s per request)
│   ├── signer.py                 ← X-Signature (offline) + x-cp-s oracle
│   ├── xcps.py                   ← x-cp-s structure + pure-Python builder + live-token validator
│   ├── s1_cascade.py             ← s1 = keyless 3-stage SHA-256 cascade (verified 14/14)
│   ├── verify_s1_e2e.py          ← ★ device-free s1 end-to-end for home/main (16/16; needs the .so)
│   ├── verify_s1_parity.py       ← offline s1 vs device native signer across 6 paths (6/6)
│   ├── verify_s1_homemain.py · verify_s1_shaM.py · verify_s1_v2.py · test_seam_parity.py
│   │                              ← home/main Stage 0–2 verification drivers (see HOME-MAIN-BREAKTHROUGH.md)
│   ├── probe_endpoints.py        ← ★ live probe: every studied route, freshly signed, KR/direct
│   ├── grab_home_headers.py · replay_home.py · fetch_async_widgets.py · home_normalize.py · live_headers.py
│   │                              ← home/main live-capture + replay + product normalization track
│   ├── proxies.py                ← Korea egress pool loader + rotation (L2)
│   ├── frida_signer/             ← host-side x-cp-s signer (two backends)
│   │   ├── frida_sign.py         ·   Frida-RPC backend: real native signer; returns code-0 tokens
│   │   ├── capture_dss.js        ·   analysis harness: captures the native signing I/O boundary
│   │   ├── agent.js · cap_*.js (+ prebuilt *.compiled.js; frida-java-bridge, no npm)
│   │   └── enc_oracle/           ·   device-free backend: Unicorn enc oracle + pure-Python s1 assembly
│   │       ├── enc_full.py · enc_emu.py   · enc via Unicorn emulation of the shipped .so (no device)
│   │       ├── enc_input.py · s1_assemble.py · s1_signer.py  · pure-Python inputs, seam, M, SHA
│   │       ├── snapenc.json · snapenc_B.json · dataseg.json  · one-time native snapshots (inputs)
│   │       ├── ROUNDS.md · TAIL-ANALYSIS.md                  · the reversing notes
│   │       └── libs_all/…/libcdssdk.so                       · vendored native lib (so a fresh clone runs)
│   ├── proxies.txt               ← KR proxy credentials (gitignored; live-mode only)
│   └── requirements.txt          ← live-mode only
├── fixtures/
│   ├── brandshop_nike_page1.json ← real captured API response (offline input)
│   ├── xcps_live_token.txt       ← real x-cp-s token (deterministic-field validation)
│   ├── s1_cascade_vectors.json   ← 14 live (H0,H1,M,s1) vectors (hashes only, no device IDs)
│   ├── home_main_M_vectors.json  ← 16 home/main vectors for the device-free e2e check
│   └── seam_len_vectors.json     ← seam/length parity vectors
├── data/                         ← captured evidence + run outputs cited by docs/
│   ├── products_sample.jsonl     ← example output (20 Nike products)
│   ├── endpoint_probe_*.json · probe_live/   ← live-probe results per route
│   └── home_feed_live_*.json · home_request_capture.json · home_products*.jsonl
└── research/                     ← archived reversing scratch (not part of the deliverable; see research/README.md)
    ├── enc-oracle-scratch/       ← one-shot analysis scripts + capture dumps
    └── frida-scratch/            ← orphaned prebuilt Frida bundle
```

## Deliverables → assignment mapping
| Assignment item | Where |
|---|---|
| Analysis & Solution Design one-pager | `docs/ANALYSIS-AND-DESIGN.md` |
| Signature reverse-engineering (X-Signature + x-cp-s) | `docs/SIGNING.md`, `crawler/xcps.py` |
| Simple crawler script | `crawler/coupang_crawler.py` |
| Anti-bot / security measures | `docs/SECURITY-MODEL.md`, one-pager §1.4–1.5 |
| PDP 取数 / 路由层绕过(403 真因) | `docs/PDP-ROUTING-BYPASS.md` |
| API / data-source discovery | `docs/API-INVENTORY.md`, one-pager §1.2 |
| Error / retry / scalability / monitoring / data-quality | one-pager §2.3–2.7 |

## What is and isn't collected
| | Fields | Source |
|---|---|---|
| ✅ anonymous (structured) | productId, name, options, brand, category, listPrice, salePrice, discountPct | brand-shop route + crawl context |
| ✅ via routing bypass | seller (+ full PDP detail) | PDP (endpoint 2333) reached with a `;x` mid-segment — zero signature, device-independent |

`seller` lives only on the PDP route, which originally returned 403. That 403 is **not**
a device-integrity boundary: it is an **L5 gateway path-template matching defect** — a
`;x` / `;matrix` mid-segment on the SDP-platform routes flips 403→200, so PDP is
reachable with no valid signature and a non-matching device descriptor, yielding all 9
fields. See `docs/PDP-ROUTING-BYPASS.md` for the real-device (PKB110, 2026-12-06)
reproduction, the honest coverage accounting (≈15% real; params / POST / login /
pagination untouched; some `GenericPageResolver` routes are `;x`-immune), and the
defender-side remediation.
