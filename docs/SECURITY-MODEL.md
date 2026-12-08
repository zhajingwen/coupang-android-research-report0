# Coupang Android — Layered Security Model

> **English** | [中文](SECURITY-MODEL.zh-CN.md)

> Condensed from a 23-stage reverse-engineering effort on `com.coupang.mobile` 9.5.1.
> Full method: static (apktool/jadx) → dynamic (mitmproxy) → native (Frida/Unicorn on `libcdssdk.so`) → device signing-oracle → controlled A/B.

> **⚠️ Major correction (2026-12-06).** An earlier version of this doc attributed the 403
> on high-value routes (PDP/search) to an **L6 device-integrity gate (Play Integrity
> `STRONG` + hardware Key Attestation), "unbypassable in software."** That attribution is
> **disproven by real-device testing**: on a bootloader-locked, verified-boot-green KR
> real device (PKB110), a **zero-signature** request without `;` still 403s, while
> **inserting a `;matrix` mid-segment returns 200 with the full PDP document**. The real
> mechanism is an **L5 routing-template matching defect** (the gateway matches the path
> *before* normalization, while the backend `removeSemicolonContent`-normalizes first) —
> **independent of device trust and of the signature**. Full evidence and reproduction in
> [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md). Read the L6 row and the "physics
> problem" claim below with this correction in mind.

## One sentence
The 403 on high-value data (PDP/search) is **not** "verify the hardware" (L6); it is an
**L5 gateway path-template matching defect**: admission does string matching *before* path
normalization, while the backend strips `;matrix` before routing — so on the same compliant
real device, zero-signature, adding a `;x` mid-segment turns 403 into 200 and returns the
full document. The reversal of the signing chain (L3) and the fingerprint (L1) holds at the
protocol layer, but **data access does not depend on them**.

## The 8 layers (outside-in)

| # | Layer | Mechanism | What it blocks | Our status |
|---|---|---|---|---|
| L1 | Edge fingerprint | **Akamai** — TLS JA3/JA4, `_abck`/`bm_sz` cookies; 403 pages cite `errors.edgesuite.net` | plain curl / non-app TLS stacks | ✅ passed via curl_cffi `chrome` impersonation |
| L2 | Geo / network | **Korea egress IP** required; `X-COUPANG-ORIGIN-REGION`/`TARGET-MARKET=KR` | non-KR IP → app shows "Network connection is not working" | ✅ passed via KR proxy |
| L3 | Request signature | **`X-Signature`** = `SHA-256(X-Timestamp + pcid.takeLast(lastDigit))`, **keyless** | tamper / replay | ✅ reproduced offline, 17/17 match |
| L3 | Request signature | **`x-cp-s`** = 14-segment canonical + keyless 3-stage SHA-256 cascade (`s1`) + monotonic counter; algo version `1.1.0` | forged requests | ✅ reproduced device-free (Unicorn emulation) — **but read endpoints don't verify its value**: `home/main` returns 200 with any **structurally valid** token (even a corrupted `s1`), see [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md) §1bis. Data access needs the header **present**, not **correct** |
| L4 | Session | **`sid`** from `/v3/intro` → `cartSessionId` binds content requests | no session / stale `sid` → 403 or empty shell | ✅ refresh |
| **L5** | **Gateway admission** | **Path-template blacklist, matched *before* normalization**; the gateway compares the raw `method+path` string, while the backend strips `;matrix` (`removeSemicolonContent`) before routing | the **literal spelling** of high-value routes (PDP / search / category home) | 🔴 **the real gate — and bypassable via `;x` (parser confusion)**, see [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md) |
| ~~L6~~ | ~~Device integrity~~ | ~~Play Integrity `STRONG` + hardware Key Attestation~~ | — | ✅ **not the data-access wall (disproven)**: a locked/green real device, zero-signature + `;x`, returns 200; the 403 is independent of device trust |
| L7 | Fraud / env | **Incognia** 3rd-party risk score; app self-reads `ro.kernel.qemu=1`, `ro.hardware=ranchu`, `/dev/goldfish*` | high-risk / emulator device profiles | 🟡 hookable but not the primary gate (cutting Incognia alone still 403s PDP) |
| L8 | Behavior / account | rate limits, telemetry (`mercury.coupang.com`), login state | abnormal frequency, anomalous access | ◻️ not a reverse-engineering problem |

## Three takeaways (post-correction)
1. **The 403 gate is at L5, not L6.** The 403 on high-value routes is decided by **route-template
   matching (before normalization)**, not device trust. Same real device, same IP, **zero signature**:
   literal `platform/products/{pid}` → 403, `platform;x/products/{pid}` → 200.
2. **The L1–L3 algorithm/protocol reversal still holds.** Fingerprint, both signatures, and the
   session are all reproduced in software; but **data access does not depend on the signature**
   (reachable with zero signature + `;x`).
3. **L6 is not the data-access wall (disproven).** Play Integrity / Key Attestation are irrelevant
   to reading these routes; the whole keybox/TEE line of effort is useless for the "get the data"
   goal. See [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md).

## ~~Why we don't "bypass" L6~~ → Why L6 never needs to be touched
The real data-access gate is the **L5 route-matching defect**; a `;matrix` mid-segment routes
around it (the whole blacklist+signature pre-filter layer is bypassed wholesale). L6-direction work
(keybox injection / TEE attestation-key extraction) is **unnecessary** for "get the data." With
**no cert pinning**, a clean real device + side-channel mitmproxy already reveals PDP traffic. Note:
this bypass is one gateway-normalization config fix away from death, so any pipeline relying on it
must keep a "fall back to the compliant signing chain" backup (the signing-chain reversal is closed).

## Key corrections (intellectual honesty)
1. **(2026-12-06)** The old claim "L6 hardware gate is the PDP wall, unbypassable in software" was
   **disproven by a positive control on a real device**: a locked/green KR real device, zero signature
   + `;x`, returns 200 with the full PDP. The 403 is independent of device trust — it is an L5
   path-spelling problem.
2. An even earlier hypothesis treated `x-cp-s`'s `c7` as a hardware-attestation carrier. Decoding
   showed it is a **bare 91-byte P-256 public key (SPKI), no cert chain, no attestation extension**,
   identical across routes — the server cannot verify hardware from it. Hardware proof travels
   **out-of-band** (Play Integrity + RKP). The "IP-reputation gates PDP" hypothesis was also disproven
   (a real KR mobile IP + fresh `sid` still 403'd PDP at the time) — now known to be because a
   **literal path** was used: with `;x` added, it likewise returns 200.
