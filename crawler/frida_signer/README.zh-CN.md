[English](README.md) | **中文**

# frida_signer — 主机侧经进程内原生调用获取 x-cp-s

两个 Frida 工具，都建立在同一个关键前提上：**frida 17 移除了内建的 Java 桥，因此
agent 改用 `frida-compile` 打包 `frida-java-bridge` 来构建**（预构建的
`*.compiled.js` 已提交进仓库——运行时无需 npm）。

## 1. frida_sign.py + agent.js  — 签名器（取代 am-broadcast/logcat oracle）
在进程内调用 App 真实的 `SignatureGeneratorImpl.signData(path, …)`，为任意 path 返回
合法的 `x-cp-s`（code 0）。每个令牌都会经纯 Python 层（`../xcps.py`）再校验一遍。
```
python3 frida_sign.py /v3/intro
```

## 2. capture_dss.js  — 分析用 harness（s1 就是这样被锁定的）
Hook 精确的 Java→原生边界 `DeviceSecuritySdk.s(headers, partialToken, ts,
…) -> "code|x-cp-s"`。原生侧负责加上 c9/s3/s1。正是（输入→输出）配对的捕获，才让我们
证明 s1 是一种带密钥、带 nonce 的 SHA-256 构造（见 ../../docs/SIGNING.zh-CN.md §2d）。构建：
`frida-compile capture_dss.js -o capture_dss.compiled.js`。

> 捕获到的 `headers` 含真实设备标识（FCM 令牌、设备 UUID）——原始配对属于敏感数据，
> 有意不提交到仓库。

## 环境要求
一台安装了该 App 并运行着 frida-server 的模拟器/设备，宿主机上的 `frida`，以及（重建
agent 时）带 `frida-java-bridge` 的 `frida-compile`。若用的不是默认模拟器，设置
`CP_SERIAL`。
