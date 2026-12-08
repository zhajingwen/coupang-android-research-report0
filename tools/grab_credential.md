# Grabbing the one-time device credentials

> **English** | [中文](grab_credential.zh-CN.md)

`crawler/live_headers.py` / `crawler/live_fetch.py` mint a complete, server-valid
header set **in pure Python** (the `s1` core runs device-free under Unicorn on the
shipped `libcdssdk.so`). Everything in the signature is generated from code *except*
five values that come from one real provisioned install. You capture them **once**;
after that no device is in the loop.

| env var           | what it is                                   | where it comes from |
|-------------------|----------------------------------------------|---------------------|
| `CP_PCID`         | device install id (signs `X-Signature`)      | `coupang-app` field |
| `CP_C4`           | provisioned x-cp-s credential (base64)       | captured `x-cp-s`   |
| `CP_C7`           | provisioned EC public key (base64, SPKI)     | captured `x-cp-s`   |
| `CP_S6`           | provisioned x-cp-s credential (base64)       | captured `x-cp-s`   |
| `CP_COUPANG_APP`  | the `coupang-app` descriptor line            | request header      |

None of these is secret-derived at request time — `s1` does **not** use `c4/c7/s6`
(see FINDINGS.md); they only ride along in the token envelope. `X-Signature` is the
only one that consumes a credential (`pcid`), and it is a keyless SHA-256.

## 1. Capture one request (once per install)

Run the app's own home load through a proxy and dump one `home/main` GET with its
headers to `data/home_request_capture.json`:

```bash
python3 crawler/grab_home_headers.py      # produces data/home_request_capture.json
```

Any single authenticated `home/main` GET works; you only need one.

## 2. Extract the five values

All five live in that one capture. The extraction is done for you by
`crawler/live_fetch.py:load_creds_from_capture()`, but the rules are:

### `coupang-app` → pcid  (the non-obvious one)

The `coupang-app` header is a `|`-joined descriptor, e.g.:

```
COUPANG|Android|14|9.5.1||<fcm>|<uuid-v4>|Y|<model>|<uuid-hex>|<cart-uuid>|XXHDPI|17957745415263935439341|0||wifi|-1|||Asia/Shanghai|<sha1>||1080|440|-1|1.0|true
            0        1   2    3  4    5       6       7    8        9           10        11          12 (= pcid)      ...
```

**`pcid = coupang-app.split('|')[12]`** — the long **digit** string. It is *not*
`parts[6]` (a UUID-v4) and *not* `parts[9]` (a 32-char hex uuid); those are other
device ids. Confirm you picked the right field by reproducing `X-Signature`:

```
X-Signature = SHA256( x-timestamp + pcid.takeLast( int(pcid[-1]) ) )     # hex digest
```

using the captured request's **`x-timestamp`** header (not `c3`, not
`x-cp-app-req-time`). If it matches the captured `X-Signature` byte-for-byte, the
pcid is correct. (`crawler/signer.py:sign_x_signature` implements this.)

### `x-cp-s` → c4, c7, s6

```python
import base64
plain = base64.b64decode(captured_x_cp_s).decode("latin1")     # c1=..&c2=..&..&s6=..
kv = dict(p.split("=", 1) for p in plain.split("&") if "=" in p)
c4, c7, s6 = kv["c4"], kv["c7"], kv["s6"]
```

## 3. Export and go

```bash
export CP_PCID=17957745415263935439341
export CP_C4='...'  CP_C7='...'  CP_S6='...'
export CP_COUPANG_APP='COUPANG|Android|14|9.5.1|...'
export CDSSDK_SO="$PWD/crawler/frida_signer/enc_oracle/libs_all/lib/arm64-v8a/libcdssdk.so"

# mint fresh tokens for ANY path, device-free:
python3 crawler/live_fetch.py '/modular/v1/pages/32/home/main?apiCall=false&...'
```

Or skip the exports entirely — `live_fetch.py` reads all five straight out of
`data/home_request_capture.json` (override with `$CP_CAPTURE`).

## Lifetime / limits

- `c4/c7/s6/coupang-app` are tied to that one install. They keep working until the
  install is rotated or risk-flagged server-side; re-run step 1 to refresh.
- `c9` (anti-replay counter) is generated fresh and bumped per request by the
  signer, so minted tokens are not replays and do not hit the nonce window.
- A Korean egress (the geo gate, L2) is still required for the request itself —
  that is independent of the credentials. See `crawler/proxies.txt`.
- Validated live 2026-12-05: credentials extracted this way minted tokens that the
  gateway accepted (HTTP 200 RET0000) for arbitrary, un-captured paths.
