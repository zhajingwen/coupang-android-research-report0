[English](grab_credential.md) | **中文**

# 获取一次性设备凭据

`crawler/live_headers.py` / `crawler/live_fetch.py` **用纯 Python** 铸造一整套服务端
可校验的请求头（`s1` 核心在随仓库附带的 `libcdssdk.so` 上以 Unicorn 脱离设备运行）。
签名里的一切都由代码生成，*唯独*五个值来自一次真实的下发安装。你只需**捕获一次**；
此后整个流程不再涉及设备。

| 环境变量           | 是什么                                       | 来源                 |
|-------------------|----------------------------------------------|---------------------|
| `CP_PCID`         | 设备安装 ID（参与签 `X-Signature`）          | `coupang-app` 字段 |
| `CP_C4`           | 下发的 x-cp-s 凭据（base64）                 | 捕获到的 `x-cp-s`   |
| `CP_C7`           | 下发的 EC 公钥（base64，SPKI）               | 捕获到的 `x-cp-s`   |
| `CP_S6`           | 下发的 x-cp-s 凭据（base64）                 | 捕获到的 `x-cp-s`   |
| `CP_COUPANG_APP`  | `coupang-app` 描述符那一行                   | 请求头              |

这些值在请求时都不涉及密钥派生——`s1` **不**使用 `c4/c7/s6`
（见 FINDINGS.md）；它们只是随令牌信封一起携带。唯一会消耗凭据（`pcid`）的是
`X-Signature`，而它是无密钥的 SHA-256。

## 1. 捕获一个请求（每次安装一次）

把 App 自身的首页加载走一遍代理，抓一条带请求头的 `home/main` GET 存到
`data/home_request_capture.json`：

```bash
python3 crawler/grab_home_headers.py      # produces data/home_request_capture.json
```

任意一条已认证的 `home/main` GET 都可以；只需要一条。

## 2. 提取这五个值

五个值都在那一次捕获里。提取已由 `crawler/live_fetch.py:load_creds_from_capture()`
替你完成，但规则如下：

### `coupang-app` → pcid  （最不直观的一个）

`coupang-app` 请求头是一个以 `|` 连接的描述符，例如：

```
COUPANG|Android|14|9.5.1||<fcm>|<uuid-v4>|Y|<model>|<uuid-hex>|<cart-uuid>|XXHDPI|17957745415263935439341|0||wifi|-1|||Asia/Shanghai|<sha1>||1080|440|-1|1.0|true
            0        1   2    3  4    5       6       7    8        9           10        11          12 (= pcid)      ...
```

**`pcid = coupang-app.split('|')[12]`** — 那段很长的**数字**字符串。它*不是*
`parts[6]`（UUID-v4），也*不是* `parts[9]`（32 字符十六进制 uuid）；那些是别的设备
id。用复算 `X-Signature` 的方式确认你取对了字段：

```
X-Signature = SHA256( x-timestamp + pcid.takeLast( int(pcid[-1]) ) )     # hex digest
```

使用捕获请求中的 **`x-timestamp`** 头（不是 `c3`，也不是 `x-cp-app-req-time`）。若
结果与捕获到的 `X-Signature` 逐字节一致，pcid 就是正确的。
（`crawler/signer.py:sign_x_signature` 实现了这一步。）

### `x-cp-s` → c4, c7, s6

```python
import base64
plain = base64.b64decode(captured_x_cp_s).decode("latin1")     # c1=..&c2=..&..&s6=..
kv = dict(p.split("=", 1) for p in plain.split("&") if "=" in p)
c4, c7, s6 = kv["c4"], kv["c7"], kv["s6"]
```

## 3. 导出并使用

```bash
export CP_PCID=17957745415263935439341
export CP_C4='...'  CP_C7='...'  CP_S6='...'
export CP_COUPANG_APP='COUPANG|Android|14|9.5.1|...'
export CDSSDK_SO="$PWD/crawler/frida_signer/enc_oracle/libs_all/lib/arm64-v8a/libcdssdk.so"

# mint fresh tokens for ANY path, device-free:
python3 crawler/live_fetch.py '/modular/v1/pages/32/home/main?apiCall=false&...'
```

或者干脆跳过导出——`live_fetch.py` 会直接从 `data/home_request_capture.json` 读出全部
五个值（可用 `$CP_CAPTURE` 覆盖）。

## 有效期 / 限制

- `c4/c7/s6/coupang-app` 与那一次安装绑定。它们会一直可用，直到该安装被轮换或在
  服务端被打上风险标记；重跑第 1 步即可刷新。
- `c9`（防重放计数器）由签名器为每个请求现场生成并递增，因此铸造出的令牌不是重放，
  也不会撞上 nonce 窗口。
- 请求本身仍需韩国出口（地域门禁，L2）——这与凭据无关。见 `crawler/proxies.txt`。
- 已实网验证 2026-12-05：以这种方式提取的凭据铸造出的令牌，对任意未被捕获的路径都
  被网关接受（HTTP 200 RET0000）。
