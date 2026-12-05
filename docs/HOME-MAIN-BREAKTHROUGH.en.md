**English** | [中文](HOME-MAIN-BREAKTHROUGH.md)

# Personalized Home `/modular/v1/pages/32/home/main` Breakthrough Report

**Date**: 2026-12-03  ·  **Target app**: `com.coupang.mobile` 9.5.1  ·  **Host**: `cmapi.coupang.com`
**Result**: ✅ the personalized home page returns **HTTP 200 / `rCode=RET0000` / `성공`**, with real data (skeleton + products + pagination).

---

## 1. Summary

The personalized home page `/modular/v1/pages/32/home/main` is a home feed that needs no login state and has
low device-trust requirements. Building on the existing `x-cp-s`/`s1` and `X-Signature` reversing results,
this round closed the gap on signature verification and actual data retrieval for that route, and made it work
end to end.

All four real requests returned 200; data is stored in `data/home_feed_live_*.json`:

| File | Size | Contents |
|---|---|---|
| `home_feed_live_0.json` | 137 KB | layout skeleton (`UWIDGET_ENTITY`/`BANNER`/`LINK_GROUP`) + `rData.requestUris.asyncProductUris` (product lazy-load entry) |
| `home_feed_live_1.json` | 61 KB | `DYNAMIC_TEMPLATE` with ~15 products |
| `home_feed_live_2.json` | 55 KB | `UWIDGET_ENTITY` with ~33 products |
| `home_feed_live_3.json` | 4 KB | `curPage=2` pagination |

All carry `nextPageKey`/`nextUrl`, so paging can continue; `asyncProductUris` can pull the full product set
asynchronously.

---

## 2. Signature scheme recap (the parts relevant here)

- **`X-Signature`** = `SHA-256(X-Timestamp + pcid.takeLast(lastDigit(pcid)))`, reproducible in pure Python (`crawler/signer.py::sign_x_signature`).
- **`x-cp-s`** = base64 of `&`-KV (`c1..c9` + `s1..s6`). In it:
  - `c1=1, c2=1.0.1, c5=com.coupang.mobile, c6=9.5.1` are constants; `c3`=epoch-ms; `c8`=`Long.toString(c3,32)`; `c9`=monotonic counter; `s2=1.1.0`; `s3`=`LE(CRC32(path)) ‖ nonce`.
  - **`c4` (~123B device ciphertext) / `c7` (P-256 SPKI public key) / `s6` (65B EC point)** are device-provisioned and bound to a specific install.
  - **`s1`** = 32B, `s1 = SHA256(M)`, `M = enc(A) ‖ seam ‖ enc(B)` (see `s1_assemble.py`). `enc` is the OLLVM byte cipher inside `libcdssdk.so`, run device-free via a Unicorn oracle (`enc_full.EncOracle`).

---

## 3. Key findings this round

### 3.1 The `enc_A` oracle **does generalize** on home/main (corrects an old conclusion)

The old memory said "enc_A oracle does not generalize (Unicorn diverges on long canonical)". **Measurements
overturn that**: signing home/main live on `emulator-5554` and feeding the device's real `A_in` into
`OfflineS1.enc_A` → **byte-exact PASS** (`crawler/verify_s1_homemain.py`, Stage 0). The old worry (which came
from the brand-shop 200B canonical) does not hit on home/main.

### 3.2 `s()`'s arg0 is the **path**, not a 14-segment canonical

A live capture of `DeviceSecuritySdk.s(arg0, arg1, ts, bool, ver)` shows **arg0 = `/modular/v1/pages/32/home/main?apiCall=true` (43B, i.e. the path itself)**, not the 14-segment `method|host|path|…` string.
Therefore **`s1` binds only path + partial(c1..c8) and does not bind `coupang-app`/`x-cmg-dco` or any other header value at all**.
- `enc_input_A(path, c3, variant="reversed") == device A_in` (Stage 0 verification True).
- `live_headers.py` passing `canonical` into `s1()` is a naming confusion; on home/main `canonical==path` happens to be harmless.

### 3.3 `partial` construction confirmed

`partial` = the token's own `c1..c8` joined with `&` (370B), **== the app's real arg1** (`verify_s1_v2.py`: `rebuilt==real` True).

### 3.4 Offline end-to-end `s1` was still one mile short (**now closed, see §8 fixes 1–4**; below is the state at the time)

> ⚠ This section is a mid-attack record; it is now **fully closed** (end-to-end device-free 16/16, `SHA256(M)==s1`), see **§8**.

`SHA256(assemble_M(encA, encB)) != token s1` (`verify_s1_v2.py` FAIL). Root cause:
- `hook_both.js` reads `*(sp+0xf8)@CALLOFF`, whose **`M[38:70]` on home/main is dirty pointer data** (`enc_oracle/TAIL-ANALYSIS.md` line 477 already recorded this pitfall), and `SHA256(device M) != s1` (Stage 0).
- The 38/38 `M = encA‖seam‖encB` layout was only verified on `/v3/ablist` vectors; the real M for home/main must be captured from **the input of the SHA256 core @ `+0x165e78`** before one can pinpoint layer by layer whether the `enc_B` oracle, `seam[0:2]`, or the M layout differs on this route.
- The `enc_A` side is fully correct; the gap is in the **B chain/assembly**. This is follow-up polish and does not block data retrieval.

### 3.5 install binding (the decisive constraint for live fire)

`x-cp-s`'s `c4/c7/s6` bind the device key. The frozen `coupang-app` in `vmp-research-dsh/.../hfetch.py` comes
from a **physical MI 8 / `Asia/Shanghai` / SERIAL `9dddab12`**, which is **not the same install** as
`emulator-5554`. The server checks that `x-cp-s` (c4/c7) and `coupang-app` (pcid) are consistent, so **mixing
them is always rejected**. → The **whole set from the same install** must be used together: signature + headers.

---

## 4. The pipeline actually made to work (self-consistent, sidesteps the offline-signing gap)

Because 3.4's offline signing was not closed and 3.5 requires a whole same-install set, the approach was
"**capture the complete request headers the app builds itself → replay them verbatim through a KR proxy**":

1. **`crawler/grab_home_headers.py`** — `am start` to bring up the app → `attach(pid)` → load the okhttp hook
   `frida_signer/cap_grab.compiled.js` (hooks `okhttp3.internal.http.CallServerInterceptor`, dumping at the end
   of the request chain once headers are complete) → `adb input swipe` to pull-to-refresh and trigger the app's
   own home/main → capture the **whole self-consistent header set** (`coupang-app` + `x-cp-s` + `X-Signature`,
   same emulator install, Android 14 / `sdk_gphone64_arm64` / `ko-KR`) → save to `data/home_request_capture.json`
   (28 cmapi requests, including 4 home/main).

2. **`crawler/replay_home.py`** — for each home/main, replay **its own full URL + its own headers verbatim**
   through `crawler/proxies.txt` (QuantumProxies KR). Key point: `x-cp-s`'s `s3=CRC32(path)` and
   `enc_input_A(path)` both bind the path, so **the path cannot be swapped**; the `X-Timestamp`/`c3` freshness
   window is a few minutes, so replay as soon as the capture is done.

Environment notes: app cold start is slow → `frida.spawn` times out; switched to `am start .../.activity.SplashActivity` + `pidof` + `attach(pid)`.

---

## 5. Reproduction steps

Prerequisites: `emulator-5554` online + `frida-server` (root) running + app 9.5.1 installed + host `frida` 17.x + a working KR proxy.

```bash
# (A) capture the app's own full home/main request headers (self-consistent, same install)
python3 crawler/grab_home_headers.py          # -> data/home_request_capture.json

# (B) replay them verbatim through a KR proxy as soon as possible, to get the real personalized home feed
python3 crawler/replay_home.py                # -> data/home_feed_live_*.json  (expect STATUS 200)
```

Signature-research verification (optional, needs a real device):
```bash
python3 crawler/verify_s1_homemain.py   # Stage 0: OfflineS1.enc_A(A_in)==device encA -> PASS
python3 crawler/verify_s1_v2.py         # offline end-to-end (currently FAIL; gap in 3.4)
```

Recompiling the frida agents (if needed):
```bash
# needs node + a local node_modules/frida-java-bridge (see below)
frida-compile crawler/frida_signer/cap_grab.js -o crawler/frida_signer/cap_grab.compiled.js
```

---

## 6. Files added/changed this round

**Code (`crawler/`)**
- `verify_s1_homemain.py` — Stage 0: live signing + layered validation of `OfflineS1` against the device's `A_in/B_in/M` (proves enc_A generalizes).
- `verify_s1_v2.py` — pure-offline end-to-end `s1` diagnosis using `s()`'s real `partial` (locates the B/assembly gap).
- `grab_home_headers.py` — hooks okhttp to capture the complete request headers of the app's own home/main.
- `replay_home.py` — verbatim replay through a KR proxy to fetch personalized home data.

**frida agents (`crawler/frida_signer/`)**
- `cap_s.js` / `cap_s.compiled.js` — hook `DeviceSecuritySdk.s` to capture the real `(path, partial, token)` + rpc `sign(path)`.
- `cap_grab.js` / `cap_grab.compiled.js` — hook `CallServerInterceptor` to capture the complete headers sent to cmapi.
- `hook_both.compiled.js` — build output of the existing `enc_oracle/hook_both.js` (returns device `A_in/B_in/M`).
- Build dependency: `frida-java-bridge` (frida 17 removed the built-in Java bridge). This round used a temporary node project, `npm install frida-java-bridge@7.1.0` then `frida-compile`.

**Data (`data/`)**
- `home_feed_live_0..3.json` — real personalized home responses (products are public information).
- `home_request_capture.json` — ⚠️ **sensitive**: contains device identity credentials (valid `x-cp-s`/`c4`/`c7`, FCM token inside `coupang-app`, device UUID, `pcid`, `sid`). **Do not distribute/commit**; local reproduction only.

**Docs/memory**
- This file, `docs/HOME-MAIN-BREAKTHROUGH.en.md`.
- Auto-memory `home-main-progress.md` (also corrected the old enc_A claim in `live-data-access`).

---

## 7. Open items / follow-up

1. ~~**Pure-offline device-free signing closure**~~ ✅ **Done (see §8)**: home/main reproduces token s1 end to
   end device-free, 16/16 (`SHA256(M)==s1`), signing with no live-device trigger needed.
2. **Full product crawl**: follow `rData.requestUris.asyncProductUris` to asynchronously pull each widget's full
   product set, page along `nextPageKey`/`nextUrl`, and normalize into a product schema (see the brand-shop
   normalization in `coupang_crawler.py`).
3. **Freshness/automation**: chain `grab → replay` into one step (replay immediately after capture) to shrink
   the `c3` freshness-window risk.

---

## 8. Pure-offline signing progress (2026-12-03, layer-by-layer localization via real M capture)

Using `crawler/frida_signer/enc_oracle/cap_shaM.js` (hooks the SHA256 core `+0x165e78`, signature
`sha256(x0=msg, x1=len, x2=out)`; **the input of calls with len=70 is the real M, the output is s1**) we
captured home/main's **ground-truth M** (16 records, self-proven by `SHA256(M)==device s1`), diffed `OfflineS1`
layer by layer, and located and fixed two previously unknown "home/main generalization" differences. Driver
script `crawler/verify_s1_shaM.py`.

### Fix 1 — enc-input hash direction is gated by c3 parity (unified for A/B)
The native SHA core **reverses the input buffer in place**; which direction it uses is decided by the **parity
of that signature's c3 millisecond timestamp**:

> **c3 even → forward `SHA256(x)`; c3 odd → reversed `SHA256(x[::-1])`**, and the **same rule** applies to both
> `enc_input_A` (path hash) and `enc_input_B` (partial hash).

Verified layer by layer on 16 real M records. The device itself emits both (depending on c3), so **the offline
signer picking its own c3** is enough to fix the direction.
See `enc_input.variant_for_c3()`; `OfflineS1.s1()` applies it automatically.
(Correction: the old `enc_input_B` was fixed to forward, and the old judgement "enc_A does not generalize on
long canonical" — it was actually a wrong direction choice, not divergence.)

### Fix 2 — seam[1]'s XOR constant is the path length, not a fixed 0x07
`seam = [ encB[2], encB[3] ^ K, crc32_le(encA‖encB) ]`, where

> **K = len(path) ^ 0x0d** (path being the byte length of the signed string).

All 6 different paths hit: `/v3/ablist`(10)→0x07, home/main(43)→0x26, lapse async endpoint(56)→0x35,
brand-shop(55)→0x3a, home/main without query(30)→0x13, `/v3/ablist?x=1`(14)→0x03.
**The old "fixed 0x07" was merely a coincidence of `/v3/ablist` at len=10 (10^0x0d==0x07)**, with zero
regression against the 38/38 ablist vectors.
See `s1_assemble._seam_const() / build_seam(encA,encB,path)`. Offline self-test `crawler/test_seam_parity.py` → 38/38.

### Fix 3 — enc_input_A's no-zero rule is nzxor, not nz(a^b) (A layer closed)
Using **round-by-round capture without Stalker** (`cap_rounds.js`: FIRSTXF on each enc_B/enc_A round to grab
buflo(32) + SHA core to grab the real encB/encA + token) to obtain the device's enc input and per-round state,
we found that at 3/24 of the A-layer failures `enc_input_A` happened to compute
`0x01` (= `nz(0)`), while the device had a real shared value (e.g. 0x36/0x31). Root cause: the producer's no-zero rule is

> **`out[i] = nzxor(src0[i], k[i&3])`**: when `src0[i]==key` it takes the **shared value** (native `cmp/csel/bic/bic/orr`),
> not the 1 of `nz(a^b)`. It only surfaces when some byte collides with its key byte (about once every few signatures).

After changing `nz(a^b)→nzxor`, **enc_input_A == device enc_A input 24/24**, A layer 100% end to end (zero
regression on the ablist self-test).
See `enc_input.enc_input_A`.

### Fix 4 — enc_B extraction point read one beat early (**fully closed, end-to-end 16/16**)
After the first three fixes `OfflineS1.s1()` was stuck at **~79% per run**, the only remaining failures being
~15-25% of inputs "off by 1 byte" in enc_B finalize.
It was once misdiagnosed as "the separate enc_A/enc_B snapshots lose the adjacent layout on the device stack
(`x0_A=x0_B+0x20`), so finalize reads a stale neighborhood through the `sp+0x80` pointer array", and the plan
was to merge both into one shared memory and refactor `enc_full.py`. **That premise was wrong** — deeper
instrumentation refuted it:

- **The divergence is only at the read moment, not in emulation**. On entry to finalize (`+0x161930`) the
  oracle's `buflo[0:32]` is **byte-for-byte identical** to the device (`prerev 20/20`); running the emulation to
  `CALLOFF` (`+0x127d28`) and reading the buffer directly, the 4 failing vectors **all matched** (trace-proven).
- **The real root cause is a one-line extraction bug**: `enc_full.py` variant-B used to `uc.mem_read(buflo,32)`
  inside the `UC_HOOK_MEM_WRITE` callback to take "the last enc-window write". But **Unicorn's write hook fires
  before the store commits**, so the snapshot **missed the byte written by finalize's last store**. It only
  surfaces when that last reversal store actually changes the target byte (otherwise it is a harmless no-op
  coincidence), hence the "random ~21% off by 1 byte" symptom. This also explains the earlier result "forcing
  encA over `buflo[0x20:0x40]` all the way still gives 0/4" — **nothing to do with neighbors**.
- **Fix**: variant-B now reads the **committed** buffer inside the `CALLOFF` code hook (the B branch of
  `enc()` in `enc_full.py`). The enc_B emulation itself was always byte-exact; finalize is indeed an
  OLLVM-flattened comparison-driven permutation (`ldrsb`+`cmp`+`csel` via `+0x363420`), but since its input
  already equals the device's, the output naturally matches too.
- `snapenc_B.json`'s original run0/run4 `encout` values were also stale, captured with the old early-read
  method (idx30 `06`→`08`, idx27 `06`→`62`); corrected, and variant-B's self-test recovered to **5/5**.

> **Result (fully closed)**: for the 16 records in `fixtures/home_main_M_vectors.json`, device-free oracle-built encA/encB → `assemble_M`
> → `SHA256`: **encA 16/16, encB 16/16, M 16/16, `SHA256(M)==s1` 16/16**. home/main pure-offline signing **100%**,
> no device, no self-chosen c3 retry, no capture-replay fallback needed (those are kept only as historical record).
> e2e reproduction script in the scratchpad `e2e16.py`.

### New files
- `crawler/frida_signer/enc_oracle/cap_shaM.js` — one-shot capture agent for real M + token + arg1 partial.
- `crawler/frida_signer/enc_oracle/cap_rounds.js` — round-by-round enc_A/enc_B state capture without Stalker (fast).
- `crawler/frida_signer/enc_oracle/cap_prerev.js` — buffer/length capture at the reversal entry `+0x161930`.
- `crawler/verify_s1_shaM.py` — Stage 2 layer-by-layer verifier (driver).
- `crawler/test_seam_parity.py` — device-free offline regression (seam + M layout) 38/38.
- `fixtures/home_main_M_vectors.json` (16 real M records, enc output + hashes only, no device IDs),
  `fixtures/seam_len_vectors.json` (seam/K for 6 paths).
- Code changes: `enc_input.py` (`enc_input_A` nz→**nzxor**, `enc_input_B(variant=)`, `variant_for_c3`),
  `s1_assemble.py` (`build_seam/assemble_M` taking path, `_seam_const`), `s1_signer.py` (automatic parity),
  `enc_full.py` (variant-B extraction point moved to CALLOFF, fix 4), `verify_s1_e2e.py` (device-free e2e regression 16/16).
- Methodology captured: fix 4's debugging flow (the "measurement vs computation" discriminator + the Unicorn
  write-hook commit-ordering pitfall) has been written up as the skill
  `.claude/skills/oracle-divergence-debug/`, with a step-by-step postmortem of this case in `references/coupang-enc-b.md`.
