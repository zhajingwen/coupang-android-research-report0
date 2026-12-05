# Coupang Android — Layered Security Model

> Condensed from a 23-stage reverse-engineering effort on `com.coupang.mobile` 9.5.1.
> Full method: static (apktool/jadx) → dynamic (mitmproxy) → native (Frida/Unicorn on `libcdssdk.so`) → device signing-oracle → controlled A/B.

> **⚠️ 重大修正 (2026-12-06).** 本文档旧版把高价值路由(PDP/search)的 403 归因于 **L6 设备完整性门禁
> (Play Integrity `STRONG` + 硬件 Key Attestation)、"软件不可绕"**。该归因**已被真机实测否证**:同一台
> bootloader 锁定、verified-boot green 的 KR 真机(PKB110),**零签名**请求下不带 `;` 同样 403、
> **中间段插 `;matrix` 即 200 并拿满完整 PDP**。真实机制在 **L5 的路由模板匹配缺陷**(网关匹配未规范化
> 路径 vs 后端 `removeSemicolonContent` 归一化不一致),**与设备可信度、签名均无关**。完整证据与复现见
> [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md)。下文的 L6 行与"physics problem"论断按此修正阅读。

## One sentence
高价值数据(PDP/search)的 403 **不是**"verify the hardware"(L6),而是 **L5 网关的路径模板匹配缺陷**:
准入在路径**规范化之前**做字符串匹配,后端却先剥掉 `;matrix` 再路由——同一台合规真机、零签名,
路径中间段加 `;x` 即从 403 变 200 拿到完整文档。签名链(L3)与指纹(L1)的逆向在协议层成立,但**取数不依赖它们**。

## The 8 layers (outside-in)

| # | Layer | Mechanism | What it blocks | Our status |
|---|---|---|---|---|
| L1 | Edge fingerprint | **Akamai** — TLS JA3/JA4, `_abck`/`bm_sz` cookies; 403 pages cite `errors.edgesuite.net` | plain curl / non-app TLS stacks | ✅ passed via curl_cffi `chrome` impersonation |
| L2 | Geo / network | **Korea egress IP** required; `X-COUPANG-ORIGIN-REGION`/`TARGET-MARKET=KR` | non-KR IP → app shows "Network connection is not working" | ✅ passed via KR proxy |
| L3 | Request signature | **`X-Signature`** = `SHA-256(X-Timestamp + pcid.takeLast(lastDigit))`, **keyless** | tamper / replay | ✅ reproduced offline, 17/17 match |
| L3 | Request signature | **`x-cp-s`** = ECDH(P-256) + AES-GCM + monotonic counter; signs a 14-segment canonical (not just path); algo version `1.1.0` | forged requests | ✅ reproduced via native/device oracle — **但读接口服务端不验其值**:home/main 带**任意结构合法**(甚至 s1 改烂)的 token 即 200,见 [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md) §一bis。取数只需头**在场**,不需值正确 |
| L4 | Session | **`sid`** from `/v3/intro` → `cartSessionId` binds content requests | no session / stale `sid` → 403 or empty shell | ✅ refresh |
| **L5** | **Gateway admission** | **路径模板黑名单,匹配发生在规范化之前**;网关比对原始 `method+path` 字符串,后端先剥 `;matrix`(`removeSemicolonContent`)再路由 | high-value routes (PDP / search / category home) 的**原样拼写** | 🔴 **真正的门 —— 且可被 `;x` 绕过(parser confusion)**,见 [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md) |
| ~~L6~~ | ~~Device integrity~~ | ~~Play Integrity `STRONG` + hardware Key Attestation~~ | — | ✅ **非取数的墙(已否证)**:locked/green 真机零签名 + `;x` 即 200;403 与设备可信度无关 |
| L7 | Fraud / env | **Incognia** 3rd-party risk score; app self-reads `ro.kernel.qemu=1`, `ro.hardware=ranchu`, `/dev/goldfish*` | high-risk / emulator device profiles | 🟡 hookable but not the primary gate (cutting Incognia alone still 403s PDP) |
| L8 | Behavior / account | rate limits, telemetry (`mercury.coupang.com`), login state | abnormal frequency, anomalous access | ◻️ not a reverse-engineering problem |

## Three takeaways (修正后)
1. **403 的门在 L5,不是 L6。** 高价值路由的 403 由**路由模板匹配(规范化之前)**决定,不是设备可信度。
   同一真机、同 IP、**零签名**:原样 `platform/products/{pid}` → 403,`platform;x/products/{pid}` → 200。
2. **L1–L3 的算法/协议逆向仍成立。** 指纹、两种签名、会话都已软件复现;但**取数不依赖签名**(可零签名 + `;x` 通)。
3. **L6 不是取数的墙(已否证)。** Play Integrity / Key Attestation 与读取这些路由无关;整条 keybox/TEE
   投入线对"取数据"目标无效。详见 [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.md)。

## ~~Why we don't "bypass" L6~~ → 为什么不需要碰 L6
取数的真实门在 **L5 路由匹配缺陷**,`;matrix` 中间段即可旁路(做黑名单+签名的前置过滤层被整体绕过)。
Keybox 注入 / TEE attestation-key 提取等 L6 方向对"取数据"**无必要**。**无证书固定(no cert pinning)**,
干净真机 + side-channel mitmproxy 本就能看到 PDP 流量。注:此绕过是一次网关归一化配置修复之隔的命,
依赖它的管线须保留"回落到合规签名链"的后备(签名链逆向已闭合)。

## Key corrections (intellectual honesty)
1. **(2026-12-06)** 旧版"L6 硬件门禁是 PDP 的墙、软件不可绕"——**被真机阳性对照否证**:locked/green KR
   真机零签名 + `;x` 即 200 拿满完整 PDP。403 与设备可信度无关,是 L5 路径拼写问题。
2. 更早的假设曾把 `x-cp-s` 的 `c7` 当作硬件 attestation 载体。解码显示它是**裸 91 字节 P-256 公钥(SPKI),
   无证书链、无 attestation 扩展**,各路由一致——服务端无法据此验硬件。硬件证明走**带外**(Play Integrity
   + RKP)。"IP 声誉门禁 PDP"的假设也曾被否证(真 KR 移动 IP + 新 `sid` 当时仍 403 PDP)——现知那正是
   因为用的是**原样路径**:加 `;x` 后同样 200。
