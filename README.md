**English** | [中文](README.zh-CN.md)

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
- **`x-cp-s` `s1` reproduced device-free end-to-end** (`home/main` route, 16/16, `SHA256(M)==s1`): keyless; the `enc` core runs in a Unicorn emulation of the shipped `.so` — no device, no keystore, no network.
- **7 of 9 target fields collected with no login** via the `brand-shop` modular route.
- **The remaining wall is hardware, not software:** high-value routes (PDP / search) require **Play Integrity `STRONG` + hardware Key Attestation**. This is characterized precisely (see docs) rather than bypassed.

---

## Documentation — English / 中文

Every document in this repo ships as a bilingual pair: the same content in English and in
Simplified Chinese, one file each (`X.md` + `X.zh-CN.md`; where the canonical file is Chinese,
the English counterpart is `X.en.md`). Both sides are maintained in step: code, commands,
paths, numbers and hashes are identical across the pair; only the prose — including
explanatory comments inside code blocks — is translated.

| Document | English | 中文 |
|---|---|---|
| Overview — README | **this file** | [`README.zh-CN.md`](README.zh-CN.md) |
| One-screen findings (what was reproduced / what is gated) | [`FINDINGS.en.md`](FINDINGS.en.md) | [`FINDINGS.md`](FINDINGS.md) |
| Analysis & solution design one-pager | [`ANALYSIS-AND-DESIGN.md`](docs/ANALYSIS-AND-DESIGN.md) | [`ANALYSIS-AND-DESIGN.zh-CN.md`](docs/ANALYSIS-AND-DESIGN.zh-CN.md) |
| 8-layer security model | [`SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) | [`SECURITY-MODEL.zh-CN.md`](docs/SECURITY-MODEL.zh-CN.md) |
| API & route-admission inventory | [`API-INVENTORY.md`](docs/API-INVENTORY.md) | [`API-INVENTORY.zh-CN.md`](docs/API-INVENTORY.zh-CN.md) |
| Request signing (X-Signature + x-cp-s + keyless s1) | [`SIGNING.md`](docs/SIGNING.md) | [`SIGNING.zh-CN.md`](docs/SIGNING.zh-CN.md) |
| Device-free `s1` for `home/main` | [`HOME-MAIN-BREAKTHROUGH.en.md`](docs/HOME-MAIN-BREAKTHROUGH.en.md) | [`HOME-MAIN-BREAKTHROUGH.md`](docs/HOME-MAIN-BREAKTHROUGH.md) |
| Live re-test of all 33 routes | [`ENDPOINT-LIVE-TEST.en.md`](docs/ENDPOINT-LIVE-TEST.en.md) | [`ENDPOINT-LIVE-TEST.md`](docs/ENDPOINT-LIVE-TEST.md) |
| Operator runbook | [`RUNBOOK.en.md`](docs/RUNBOOK.en.md) | [`RUNBOOK.md`](docs/RUNBOOK.md) |
| `enc` decoded architecture (rounds) | [`ROUNDS.md`](crawler/frida_signer/enc_oracle/ROUNDS.md) | [`ROUNDS.zh-CN.md`](crawler/frida_signer/enc_oracle/ROUNDS.zh-CN.md) |
| `enc` tail analysis (5 rounds) | [`TAIL-ANALYSIS.md`](crawler/frida_signer/enc_oracle/TAIL-ANALYSIS.md) | [`TAIL-ANALYSIS.zh-CN.md`](crawler/frida_signer/enc_oracle/TAIL-ANALYSIS.zh-CN.md) |
| `enc` oracle (device-free backend) | [`README.md`](crawler/frida_signer/enc_oracle/README.md) | [`README.zh-CN.md`](crawler/frida_signer/enc_oracle/README.zh-CN.md) |
| Host-side signer | [`README.md`](crawler/frida_signer/README.md) | [`README.zh-CN.md`](crawler/frida_signer/README.zh-CN.md) |
| One-time device credentials how-to | [`grab_credential.md`](tools/grab_credential.md) | [`grab_credential.zh-CN.md`](tools/grab_credential.zh-CN.md) |
| Scrapy collector | [`README.md`](scrapy_coupang/README.md) | [`README.zh-CN.md`](scrapy_coupang/README.zh-CN.md) |
| Archived reversing scratch | [`README.md`](research/README.md) | [`README.zh-CN.md`](research/README.zh-CN.md) |
| Agent skill: oracle-divergence-debug | [`SKILL.md`](.claude/skills/oracle-divergence-debug/SKILL.md) | [`SKILL.zh-CN.md`](.claude/skills/oracle-divergence-debug/SKILL.zh-CN.md) |
| Skill reference: the `enc_B` off-by-one worked example | [`coupang-enc-b.md`](.claude/skills/oracle-divergence-debug/references/coupang-enc-b.md) | [`coupang-enc-b.zh-CN.md`](.claude/skills/oracle-divergence-debug/references/coupang-enc-b.zh-CN.md) |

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
├── README.zh-CN.md               ← 中文版 (Chinese translation)
├── FINDINGS.md                   ← one-screen summary of what was reproduced / what's gated
├── pyproject.toml  uv.lock       ← env (optional; the offline PoC is stdlib-only)
├── crawl.sh                      ← live-crawl wrapper: source .env → coupang_crawler.py --live
├── tools/grab_credential.md      ← how to capture the 5 one-time device credentials
├── docs/
│   ├── ANALYSIS-AND-DESIGN.md    ← ★ the one-pager (target analysis + solution design)
│   ├── SECURITY-MODEL.md         ← 8-layer defense-in-depth model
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

Every `.md` file in this tree is bilingual — the English and Chinese versions sit next to each
other (`X.md` ↔ `X.zh-CN.md`, or `X.en.md` when the canonical file is Chinese). The full pair
index is at the top of this file.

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
