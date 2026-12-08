# Personalized home `/modular/v1/pages/32/home/main` breakthrough report

> **English** | [中文](HOME-MAIN-BREAKTHROUGH.zh-CN.md)

**Date:** 2026-12-03 · **Target app:** `com.coupang.mobile` 9.5.1 · **Host:** `cmapi.coupang.com`
**Result:** ✅ the personalized home feed returns **HTTP 200 / `rCode=RET0000` / `성공`**, with real data (skeleton + products + pagination).

---

## 1. Overview

The personalized home feed `/modular/v1/pages/32/home/main` is a login-optional, low-device-trust home
information stream. On top of the existing `x-cp-s`/`s1` and `X-Signature` reversal, this work completed the
signature verification and actual data fetch for this route, end to end.

All four real requests returned 200; data saved in `data/home_feed_live_*.json`:

| File | Size | Contents |
|---|---|---|
| `home_feed_live_0.json` | 137 KB | layout skeleton (`UWIDGET_ENTITY`/`BANNER`/`LINK_GROUP`) + `rData.requestUris.asyncProductUris` (product lazy-load entries) |
| `home_feed_live_1.json` | 61 KB | `DYNAMIC_TEMPLATE` with ~15 products |
| `home_feed_live_2.json` | 55 KB | `UWIDGET_ENTITY` with ~33 products |
| `home_feed_live_3.json` | 4 KB | `curPage=2` pagination |

All carry `nextPageKey`/`nextUrl` for further paging; `asyncProductUris` can async-pull all products.

---

## 2. Signing recap (the parts relevant here)

- **`X-Signature`** = `SHA-256(X-Timestamp + pcid.takeLast(lastDigit(pcid)))`, pure-Python reproducible (`crawler/signer.py::sign_x_signature`).
- **`x-cp-s`** = base64 of `&`-KV (`c1..c9` + `s1..s6`). Where:
  - `c1=1, c2=1.0.1, c5=com.coupang.mobile, c6=9.5.1` constants; `c3`=epoch-ms; `c8`=`Long.toString(c3,32)`; `c9`=monotonic counter; `s2=1.1.0`; `s3`=`LE(CRC32(path)) ‖ nonce`.
  - **`c4` (~123B device ciphertext) / `c7` (P-256 SPKI pubkey) / `s6` (65B EC point)** are device-provisioned, bound to a specific install.
  - **`s1`** = 32B, `s1 = SHA256(M)`, `M = enc(A) ‖ seam ‖ enc(B)` (see `s1_assemble.py`). `enc` is the OLLVM byte cipher inside `libcdssdk.so`, run device-free via the Unicorn oracle (`enc_full.EncOracle`).

---

## 3. Key findings this round

### 3.1 The `enc_A` oracle **does generalize** on home/main (correcting an old conclusion)

An old memory recorded "the enc_A oracle doesn't generalize (Unicorn diverges on long canonical)." **Measurement
overturned it:** signing home/main for real on `emulator-5554` and feeding the device's real `A_in` to
`OfflineS1.enc_A` → **byte-exact PASS** (`crawler/verify_s1_homemain.py`, Stage 0). The old worry (which came from
brand-shop's 200B canonical) did not materialize on home/main.

### 3.2 `s()`'s arg0 is the **path**, not the 14-segment canonical

A real-device capture of `DeviceSecuritySdk.s(arg0, arg1, ts, bool, ver)` shows **arg0 =
`/modular/v1/pages/32/home/main?apiCall=true` (43B, i.e. the path itself)**, not the 14-segment
`method|host|path|…` string. So **`s1` binds only path + partial(c1..c8), and does not bind any
`coupang-app`/`x-cmg-dco`/etc. header value at all**.
- `enc_input_A(path, c3, variant="reversed") == device A_in` (Stage 0 verified True).
- `live_headers.py` passing `canonical` into `s1()` is a naming confusion; for home/main `canonical==path` happens to be harmless.

### 3.3 `partial` construction confirmed

`partial` = the token's own `c1..c8` joined by `&` (370B), **== the app's real arg1** (`verify_s1_v2.py`:
`rebuilt==real` True).

### 3.4 Offline end-to-end `s1` was still one mile short (**now closed, see §8 fixes 1–4**; the text below is the state at the time)

> ⚠ This section is a mid-effort record; it is now **fully closed** (device-free end-to-end 16/16,
> `SHA256(M)==s1`), see **§8**.

`SHA256(assemble_M(encA, encB)) != token s1` (`verify_s1_v2.py` FAIL). Root causes:
- `hook_both.js` reading `*(sp+0xf8)@CALLOFF` gets **`M[38:70]` that is pointer garbage on home/main** (this trap was already noted in `enc_oracle/TAIL-ANALYSIS.md`), and `SHA256(device M) != s1` (Stage 0).
- The 38/38 `M = encA‖seam‖encB` layout was only verified on `/v3/ablist` vectors; home/main's real M needs to be captured from the **input to the SHA256 core @ `+0x165e78`** to pinpoint layer by layer whether it's the `enc_B` oracle, `seam[0:2]`, or the M layout that differs on this route.
- The `enc_A` side is fully correct; the gap is in the **B chain / assembly**. This is later polish, not a blocker for data access.

### 3.5 Install binding (the decisive constraint for live fire)

`x-cp-s`'s `c4/c7/s6` bind device keys. The frozen `coupang-app` in `vmp-research-dsh/.../hfetch.py` comes from a
**real MI 8 / `Asia/Shanghai` / SERIAL `9dddab12`**, **not the same install** as `emulator-5554`. The server checks
consistency between `x-cp-s`(c4/c7) and `coupang-app`(pcid), so **mixing them is always rejected.**
→ You must use a **full same-install set** of signature + headers together.

---

## 4. The pipeline that actually works (self-consistent, sidesteps the offline-signing gap)

Because §3.4's offline signing wasn't closed and §3.5 requires a full same-install set, the approach was
"**capture the app's own fully-constructed request headers → replay verbatim via a KR proxy**":

1. **`crawler/grab_home_headers.py`** — `am start` the app → `attach(pid)` → load the okhttp hook
   `frida_signer/cap_grab.compiled.js` (hooks `okhttp3.internal.http.CallServerInterceptor`, dumps at the end of
   the request chain when headers are complete) → `adb input swipe` pull-to-refresh to trigger the app's own
   home/main → capture a **full self-consistent header set** (`coupang-app` + `x-cp-s` + `X-Signature`, same
   emulator install, Android 14 / `sdk_gphone64_arm64` / `ko-KR`) → saved to `data/home_request_capture.json`
   (28 cmapi requests, incl. 4 home/main).

2. **`crawler/replay_home.py`** — for each home/main, replay **with its own full URL + its own headers verbatim**
   via `crawler/proxies.txt` (QuantumProxies KR). Key: `x-cp-s`'s `s3=CRC32(path)` and `enc_input_A(path)` both
   bind the path, so **you can't swap the path**; `X-Timestamp`/`c3` has a ~few-minute validity window, so replay
   promptly after capture.

Env note: cold-start is slow → `frida.spawn` times out; use `am start .../.activity.SplashActivity` + `pidof` +
`attach(pid)` instead.

---

## 5. Reproduction steps

Prerequisites: `emulator-5554` online + `frida-server` (root) running + app 9.5.1 installed + host `frida` 17.x +
a working KR proxy.

```bash
# (A) capture the app's own full home/main request headers (self-consistent, same install)
python3 crawler/grab_home_headers.py          # -> data/home_request_capture.json

# (B) replay verbatim via the KR proxy promptly, fetch the real personalized home
python3 crawler/replay_home.py                # -> data/home_feed_live_*.json  (expect STATUS 200)
```

Signing-research verification (optional, needs a real device):
```bash
python3 crawler/verify_s1_homemain.py   # Stage 0: OfflineS1.enc_A(A_in)==device encA -> PASS
python3 crawler/verify_s1_v2.py         # offline end-to-end (currently FAIL, gap in 3.4)
```

Recompile the frida agent (if needed):
```bash
# needs node + a local node_modules/frida-java-bridge (see below)
frida-compile crawler/frida_signer/cap_grab.js -o crawler/frida_signer/cap_grab.compiled.js
```

---

## 6. Files added/changed this round

**Code (`crawler/`)**
- `verify_s1_homemain.py` — Stage 0: real-device signing + layer-by-layer check of `OfflineS1` with device `A_in/B_in/M` (proves enc_A generalizes).
- `verify_s1_v2.py` — pure-offline end-to-end `s1` diagnosis using `s()`'s real `partial` (locates the B/assembly gap).
- `grab_home_headers.py` — hook okhttp to capture the app's own full home/main request headers.
- `replay_home.py` — verbatim replay via KR proxy, fetch personalized home data.

**frida agents (`crawler/frida_signer/`)**
- `cap_s.js` / `cap_s.compiled.js` — hook `DeviceSecuritySdk.s` to capture real `(path, partial, token)` + rpc `sign(path)`.
- `cap_grab.js` / `cap_grab.compiled.js` — hook `CallServerInterceptor` to capture the full request headers sent to cmapi.
- `hook_both.compiled.js` — compiled output of the existing `enc_oracle/hook_both.js` (returns device `A_in/B_in/M`).
- Build dependency: `frida-java-bridge` (frida 17 removed the built-in Java bridge). This round used a temp node project `npm install frida-java-bridge@7.1.0` then `frida-compile`.

**Data (`data/`)**
- `home_feed_live_0..3.json` — real personalized home responses (products are public info).
- `home_request_capture.json` — ⚠️ **sensitive**: contains device-identity credentials (valid `x-cp-s`/`c4`/`c7`, FCM token inside `coupang-app`, device UUID, `pcid`, `sid`). **Do not distribute/commit**; local reproduction only.

**Docs/memory**
- This file `docs/HOME-MAIN-BREAKTHROUGH.md`.
- Auto-memory `home-main-progress.md` (also corrected `live-data-access`'s old enc_A claim).

---

## 7. Open items / follow-up

1. ~~**Close pure-offline device-free signing**~~ ✅ **done (see §8)**: home/main's token s1 is reproduced
   device-free end-to-end, 16/16 (`SHA256(M)==s1`), signable without triggering a real device.
2. **Full product fetch:** follow `rData.requestUris.asyncProductUris` to async-pull each widget's full products,
   page along `nextPageKey`/`nextUrl`, and normalize to the product schema (cf. `coupang_crawler.py`'s brand-shop
   normalization).
3. **Freshness/automation:** chain `grab → replay` into one step (replay immediately after capture) to shrink the
   `c3` validity-window risk.

---

## 8. Pure-offline signing progress (2026-12-03, real-M capture, layer-by-layer localization)

Using `crawler/frida_signer/enc_oracle/cap_shaM.js` (hooks the SHA256 core `+0x165e78`, signature
`sha256(x0=msg, x1=len, x2=out)`; **the len=70 call's input is the real M, its output is s1**), captured
home/main's **ground-truth M** (16 vectors, self-proven by `SHA256(M)==device s1`), diffed `OfflineS1`
layer by layer, and located + fixed two previously-unknown "home/main generalization" differences. Driver:
`crawler/verify_s1_shaM.py`.

### Fix 1 — the enc-input hash direction is gated by c3 parity (A/B unified)
The native SHA core reverses the input buffer **in place**; which direction is used is decided by the signing's
**c3 ms-timestamp parity**:

> **c3 even → forward `SHA256(x)`; c3 odd → reverse `SHA256(x[::-1])`**, the **same rule** applied to both
> `enc_input_A` (path hash) and `enc_input_B` (partial hash).

Verified layer by layer on 16 real M. The device itself emits both (depending on c3); the **offline signer picks
its own c3**, so it fixes the direction. See `enc_input.variant_for_c3()`, applied automatically by
`OfflineS1.s1()`. (Correction: old `enc_input_B` was fixed-forward, and the old judgment "enc_A doesn't generalize
on long canonical" — was actually the wrong direction chosen, not divergence.)

### Fix 2 — seam[1]'s XOR constant is the path length, not a fixed 0x07
`seam = [ encB[2], encB[3] ^ K, crc32_le(encA‖encB) ]`, where

> **K = len(path) ^ 0x0d** (path = the byte length of the signed string).

6 different paths all hit: `/v3/ablist`(10)→0x07, home/main(43)→0x26, lapse async endpoint(56)→0x35,
brand-shop(55)→0x3a, home/main without query(30)→0x13, `/v3/ablist?x=1`(14)→0x03. **The old "fixed 0x07" was just
a coincidence of `/v3/ablist` at len=10 (10^0x0d==0x07)**, with zero regression on the 38/38 ablist vectors.
See `s1_assemble._seam_const() / build_seam(encA,encB,path)`. Offline self-test `crawler/test_seam_parity.py` → 38/38.

### Fix 3 — enc_input_A's no-zero rule is nzxor, not nz(a^b) (A layer closed)
Using a **Stalker-free per-round capture** (`cap_rounds.js`: per-round FIRSTXF grabs buflo(32) + the SHA core grabs
the real encB/encA + token) got the device's enc inputs and per-round states, and found that at the 3/24 A-layer
failures, `enc_input_A` happened to compute `0x01` (= `nz(0)`), while the device had a real public value (e.g.
0x36/0x31). Root cause: the producer's no-zero rule is

> **`out[i] = nzxor(src0[i], k[i&3])`**: when `src0[i]==key` it takes the **public value** (native
> `cmp/csel/bic/bic/orr`), not `nz(a^b)`'s 1. Only exposed when some byte collides with its key byte (about once
> every few signings).

Changing `nz(a^b)→nzxor` made **enc_input_A == device enc_A input 24/24**, closing the A layer end-to-end (zero
regression on the ablist self-test). See `enc_input.enc_input_A`.

### Fix 4 — enc_B extraction read one step early (**fully closed, end-to-end 16/16**)
After the first three fixes, `OfflineS1.s1()` stalled at **~79%/attempt**; the only failures left were enc_B
finalize's ~15-25% "off-by-one-byte" input. It was once misdiagnosed as "the enc_A/enc_B split-snapshot loses the
device's adjacent stack layout (`x0_A=x0_B+0x20`), so finalize reads a stale neighborhood via the `sp+0x80`
pointer array," and a rewrite of `enc_full.py` merging the two into one shared-memory region was being prepared.
**That premise was wrong** — deeper instrumentation overturned it:

- **The divergence is only at extraction time, not in the emulation.** On entering finalize (`+0x161930`), the
  oracle's `buflo[0:32]` is **byte-identical** to the device (`prerev 20/20`); running the emulation to `CALLOFF`
  (`+0x127d28`) and reading the buffer directly, all 4 failing vectors **match** (trace-proven).
- **The real root cause is a one-line extraction bug:** `enc_full.py` variant-B originally did
  `uc.mem_read(buflo,32)` in the `UC_HOOK_MEM_WRITE` callback to grab the "last enc-window write." But **Unicorn's
  write hook fires before the store commits**, so the snapshot **missed the byte written by finalize's last
  store**. Only exposed when that last reversal store actually changes the target byte (otherwise a no-op
  coincidence), hence the "random ~21% off-by-one-byte." This also explains the earlier "forcing encA into
  `buflo[0x20:0x40]` throughout still 0/4" — **it's unrelated to the neighbor.**
- **Fix:** variant-B now reads the **committed** buffer in the `CALLOFF` code hook (`enc_full.py`'s `enc()` B
  branch). enc_B's emulation was always byte-exact; finalize is indeed an OLLVM-flattened comparison-driven
  permutation (`ldrsb`+`cmp`+`csel` via `+0x363420`), but since its input matches the device, its output matches too.
- `snapenc_B.json`'s original run0/run4 `encout` were also stale values grabbed by the early-read method (idx30
  `06`→`08`, idx27 `06`→`62`), now corrected, restoring variant-B's self-test to **5/5**.

> **Result (fully closed):** for the 16 vectors in `fixtures/home_main_M_vectors.json`, device-free oracle-built
> encA/encB → `assemble_M` → `SHA256`: **encA 16/16, encB 16/16, M 16/16, `SHA256(M)==s1` 16/16**. home/main
> pure-offline signing is **100%**, no device, no self-chosen-c3 retry, no capture-replay fallback (those are kept
> only as historical record). The e2e reproduction script is the scratchpad `e2e16.py`.

### Files added
- `crawler/frida_signer/enc_oracle/cap_shaM.js` — one-shot capture agent for real M + token + arg1 partial.
- `crawler/frida_signer/enc_oracle/cap_rounds.js` — Stalker-free per-round enc_A/enc_B state capture (fast).
- `crawler/frida_signer/enc_oracle/cap_prerev.js` — buffer/length capture at the reversal entry `+0x161930`.
- `crawler/verify_s1_shaM.py` — Stage 2 layer-by-layer verifier (driver).
- `crawler/test_seam_parity.py` — device-free offline regression (seam + M layout) 38/38.
- `fixtures/home_main_M_vectors.json` (16 real M, enc outputs + hashes only, no device IDs),
  `fixtures/seam_len_vectors.json` (seam/K for 6 paths).
- Code changes: `enc_input.py` (`enc_input_A` nz→**nzxor**, `enc_input_B(variant=)`, `variant_for_c3`),
  `s1_assemble.py` (`build_seam/assemble_M` with path, `_seam_const`), `s1_signer.py` (parity automatic),
  `enc_full.py` (variant-B extraction point moved to CALLOFF, fix 4), `verify_s1_e2e.py` (device-free e2e regression 16/16).
- Methodology distilled: fix 4's debugging process (the "measurement vs computation" discriminator + the Unicorn
  write-hook commit-timing trap) is written up as the skill `.claude/skills/oracle-divergence-debug/`, with this
  case's step-by-step retrospective in `references/coupang-enc-b.md`.
