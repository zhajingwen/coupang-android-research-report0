# frida_signer — 经 in-process 原生调用得到宿主侧 x-cp-s

> [English](README.md) | **中文**

两个 Frida 工具，都建立在关键使能点之上：**frida 17 移除了内置 Java 桥，所以这些 agent 用
`frida-compile` 打包 `frida-java-bridge` 构建**（预构建的 `*.compiled.js` 已入库——跑起来无需 npm）。

## 1. frida_sign.py + agent.js — 签名器（取代 am-broadcast/logcat oracle）
在 in-process 调用 app 真实的 `SignatureGeneratorImpl.signData(path, …)`，对任意 path 返回一枚
有效的 `x-cp-s`（code 0）。每枚 token 都再经纯 Python 层（`../xcps.py`）重校验。
```
python3 frida_sign.py /v3/intro
```

## 2. capture_dss.js — 分析 harness（s1 是怎么被钉死的）
hook 精确的 Java→native 边界 `DeviceSecuritySdk.s(headers, partialToken, ts, …) -> "code|x-cp-s"`。
原生侧追加 c9/s3/s1。抓 (input→output) 对正是证明 s1 是一个**无密钥三段 SHA-256 级联**、基于公开请求数据
（无设备密钥 / keystore / ECDH；早先"keyed, nonced"的猜测已被否证——见 `../../docs/SIGNING.zh-CN.md` §2d 与
`../../FINDINGS.zh-CN.md`）的手段。`s1` 现已端到端设备无关复现（`home/main` 16/16），所以这个 Frida 签名器
只是备用后端。构建：`frida-compile capture_dss.js -o capture_dss.compiled.js`。

> 抓到的 `headers` 含 live 设备标识（FCM token、设备 UUID）——原始的 (input→output) 对敏感，**刻意不入库**。

## 依赖
一台装了 app 的模拟器/设备 + 运行中的 frida-server，宿主侧 `frida` +（要重建 agent 时）带
`frida-java-bridge` 的 `frida-compile`。若非默认模拟器，设 `CP_SERIAL`。
