[English](SECURITY-MODEL.md) | **中文**

# Coupang Android —— 分层安全模型

> 摘自针对 `com.coupang.mobile` 9.5.1 的 23 阶段逆向工作。
> 完整方法链：静态（apktool/jadx）→ 动态（mitmproxy）→ 原生（Frida/Unicorn 打 `libcdssdk.so`）→ 设备签名 oracle → 受控 A/B。

## 一句话
Coupang 把防御从**“校验请求”（L1–L5，软件层可击穿）**升级成了**“校验硬件”（L6，软件层击不穿）**。高价值数据（PDP/搜索）的门禁不看请求做得多完美，而看设备是不是一台 Google 认证、出厂锁定的手机。

## 8 层防线（由外而内）

| # | 层 | 机制 | 拦什么 | 我们的状态 |
|---|---|---|---|---|
| L1 | 边缘指纹 | **Akamai** —— TLS JA3/JA4、`_abck`/`bm_sz` cookie；403 页面引用 `errors.edgesuite.net` | 裸 curl / 非 App 的 TLS 栈 | ✅ 用 curl_cffi `chrome` 模拟通过 |
| L2 | 地理 / 网络 | 必须**韩国出口 IP**；`X-COUPANG-ORIGIN-REGION`/`TARGET-MARKET=KR` | 非 KR IP → App 直接报 “Network connection is not working” | ✅ 走 KR 代理通过 |
| L3 | 请求签名 | **`X-Signature`** = `SHA-256(X-Timestamp + pcid.takeLast(lastDigit))`，**无密钥** | 篡改 / 重放 | ✅ 离线复现，17/17 一致 |
| L3 | 请求签名 | **`x-cp-s`** = ECDH(P-256) + AES-GCM + 单调计数器；对 14 段规范字符串签名（不只是 path）；算法版本 `1.1.0` | 伪造请求 | ✅ 通过原生/设备 oracle 复现 |
| L4 | 会话 | **`sid`**（来自 `/v3/intro`）→ `cartSessionId` 绑定内容请求 | 无会话 / `sid` 过期 → 403 或空壳 | ✅ 刷新 |
| L5 | 网关准入 | **`method + path-template` × 设备信任**矩阵；同一 IP 上按路由 200 与 403 并存 | 高价值路由（PDP / PLP 入口 / 搜索 / 类目首页） | ⚠️ 门禁就在这一层 |
| **L6** | **设备完整性** | **Play Integrity `STRONG`**（Google 签名的判定）+ **硬件 Key Attestation / RKP**（TEE 上报真实的 `verifiedBootState`/`deviceLocked`） | 模拟器（只能到 `DEVICE`）、root/解 BL 的 ROM（被 TEE 暴露） | 🔴 **核心壁垒 —— 没有稳定的软件绕过** |
| L7 | 风控 / 环境 | **Incognia** 第三方风险评分；App 自读 `ro.kernel.qemu=1`、`ro.hardware=ranchu`、`/dev/goldfish*` | 高风险 / 模拟器设备画像 | 🟡 可 hook，但不是主门禁（单切 Incognia，PDP 照样 403） |
| L8 | 行为 / 账号 | 限流、遥测（`mercury.coupang.com`）、登录态 | 异常频率、异常访问 | ◻️ 不是逆向问题 |

## 三点结论
1. **门禁是二维矩阵（路由 × 设备信任），不是一个开关。** 同一设备、同一 IP、同一签名：低价值路由（首页 feed / brand-shop / 遥测）→ 200；高价值路由 → 403。
2. **L1–L5 是算法/协议问题 —— 全部拿下。** 指纹、两个签名、会话都已在软件层复现。
3. **L6 是物理问题 —— 真正的墙。** Google 私钥给判定签名（hook 伪不出来），服务端验签（本地伪造必然失败），TEE 如实上报启动状态（改过的设备一定露馅）。

## 为什么我们不去“绕过” L6
Keybox 注入（`TrickyStore` + 泄露的 keybox）或 TEE 证明密钥提取能到 `DEVICE` 级，但 **`STRONG` 依赖 Google 后端的硬件评估，keybox 一被吊销就当场作废** —— 对这类必须 `STRONG` 的目标不可靠。可持续的路是拿真正的锁定硬件去*满足* L6，并把插桩挪到不破坏它的层面（见 `ANALYSIS-AND-DESIGN.zh-CN.md` §2.1）。另外值得一提：**这里没有证书绑定**，所以过了 L6 之后，一台干净设备 + 旁路 mitmproxy 就能把 PDP 流量彻底看穿。

## 关键纠正（知识诚实）
早期假设把 `x-cp-s` 的 `c7` 当成硬件证明的载体。解码后发现它只是一个**裸的 91 字节 P-256 公钥（SPKI），没有证书链、也没有证明扩展**，而且所有路由完全一致 —— 服务端不可能靠它验证硬件。硬件证明走的是**带外**通道（Play Integrity + RKP + `setAttestationChallenge`）。同样，“IP 信誉决定了 PDP 门禁”这个假设也被**证伪**：真实韩国移动 IP（SKT/LG U+）配上全新 `sid`，PDP 依旧 403。
