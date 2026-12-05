#!/usr/bin/env python3
"""live_fetch.py — device-free, on-demand fetch of ANY cmapi path.

This is the real collection entry (vs. replay_home.py, which can only re-send the
exact URLs that were captured). It:

  1. extracts the 5 one-time device-provisioned credentials
     (pcid, c4, c7, s6, coupang-app) from ONE real capture, and
  2. mints a FRESH x-cp-s + X-Signature in pure Python for whatever path you ask
     for — the s1 core runs device-free under Unicorn on the shipped libcdssdk.so
     (no phone, no Frida) — sending each over a rotating KR proxy.

Because every request is signed on demand with fresh c3/c9/s1, it is not bound to
the captured URLs and does not depend on x-cp-s replay windows.

Validated live 2026-12-05 (home-main-offline-signer): the original home/main path,
a hand-edited `&curPage=4`, and a server-issued `nextUrl` — none of them a verbatim
replay — all returned HTTP 200 RET0000 with real feed data. A different pageId
(/pages/16/home/main) returned RET0002 ("no such page") rather than 401/403,
confirming the gateway accepts the offline signature for arbitrary paths.

Credentials come from ONE provisioned install; see tools/grab_credential.md.

Usage:
  python3 crawler/live_fetch.py '/modular/v1/pages/32/home/main?...'   # any path or full URL
  python3 crawler/live_fetch.py --from-capture        # all captured home paths, freshly re-signed
  python3 crawler/live_fetch.py --from-capture --page 4   # + append &curPage=N to each

Env:
  CP_CAPTURE   capture JSON to read creds from   (default data/home_request_capture.json)
  CDSSDK_SO / CP_SO   path to libcdssdk.so        (default: the vendored arm64 copy)
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

from proxies import ProxyPool                              # noqa: E402
from curl_cffi import requests as creq                     # noqa: E402

HOST = "cmapi.coupang.com"
DEFAULT_CAPTURE = os.path.join(_HERE, "..", "data", "home_request_capture.json")
DEFAULT_SO = os.path.join(_HERE, "frida_signer", "enc_oracle",
                          "libs_all", "lib", "arm64-v8a", "libcdssdk.so")
OUTDIR = os.path.join(_HERE, "..", "data")
DROP = {"host", "connection", "accept-encoding", "content-length"}


def load_creds_from_capture(capture_path: str) -> dict:
    """Pull the 5 one-time device credentials out of one captured request.

    pcid is coupang-app.split('|')[12] (the long DIGIT string — NOT the parts[6]/[9]
    UUID/hex). c4/c7/s6 are base64 fields inside the captured x-cp-s. Returns a dict
    ready to feed os.environ as CP_PCID/CP_C4/CP_C7/CP_S6/CP_COUPANG_APP.
    """
    grab = json.load(open(capture_path))["grab"]
    g = next(x for x in grab if "home/main" in x["url"] and x["method"] == "GET")
    H = {k.lower(): v for k, v in g["headers"].items()}
    app = H["coupang-app"]
    parts = app.split("|")
    if len(parts) <= 12:
        raise RuntimeError(f"unexpected coupang-app shape: {len(parts)} fields")
    pcid = parts[12]
    kv = dict(p.split("=", 1) for p in base64.b64decode(H["x-cp-s"]).decode("latin1").split("&") if "=" in p)
    for f in ("c4", "c7", "s6"):
        if not kv.get(f):
            raise RuntimeError(f"capture x-cp-s missing {f}")
    return {
        "CP_PCID": pcid, "CP_C4": kv["c4"], "CP_C7": kv["c7"],
        "CP_S6": kv["s6"], "CP_COUPANG_APP": app,
    }


def captured_home_paths(capture_path: str) -> list[str]:
    grab = json.load(open(capture_path))["grab"]
    out = []
    for x in grab:
        if x["method"] == "GET" and "home/main" in x["url"]:
            out.append("/" + x["url"].split("//", 1)[1].split("/", 1)[1])
    return out


def _to_path(url_or_path: str) -> str:
    if url_or_path.startswith("http"):
        return "/" + url_or_path.split("//", 1)[1].split("/", 1)[1]
    return url_or_path if url_or_path.startswith("/") else "/" + url_or_path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="path or full URL to fetch (any number)")
    ap.add_argument("--from-capture", action="store_true",
                    help="fetch all home/main paths found in the capture, freshly signed")
    ap.add_argument("--page", type=int, default=None,
                    help="append &curPage=N to each path (demonstrates arbitrary params)")
    ap.add_argument("--save", action="store_true", help="save 200 bodies to data/live_fetch_*.json")
    args = ap.parse_args()

    capture = os.environ.get("CP_CAPTURE", DEFAULT_CAPTURE)
    so = os.environ.get("CDSSDK_SO") or os.environ.get("CP_SO") or DEFAULT_SO
    if not os.path.exists(so):
        print(f"[fatal] libcdssdk.so not found at {so}; set $CDSSDK_SO."); return 2

    # 1) one-time device creds -> env, before importing the signer
    creds = load_creds_from_capture(capture)
    os.environ.update(creds)
    os.environ.setdefault("CP_SO", so)
    print(f"[creds] pcid={creds['CP_PCID']}  (c4/c7/s6/coupang-app from {os.path.relpath(capture)})")

    import live_headers as LH  # noqa: E402  (imported after env is set)

    # 2) resolve the target paths
    paths = [_to_path(p) for p in args.paths]
    if args.from_capture:
        paths += captured_home_paths(capture)
    if not paths:
        print("[fatal] no path given; pass a path/URL or --from-capture."); return 2
    if args.page is not None:
        paths = [f"{p}&curPage={args.page}" for p in paths]

    pool = ProxyPool()
    os.makedirs(OUTDIR, exist_ok=True)
    ok = 0
    for i, path in enumerate(paths):
        url = f"https://{HOST}{path}"
        hdrs = LH.build_offline_headers("GET", path)          # <-- fresh x-cp-s + X-Signature
        tag = path.split("home/main", 1)[-1][:46] if "home/main" in path else path[:46]
        print(f"\n[{i}] {tag}")
        for _ in range(min(8, len(pool.urls) or 1)):
            proxy = pool.next()
            try:
                r = creq.get(url, headers=hdrs, proxies=ProxyPool.as_dict(proxy),
                             impersonate="chrome", timeout=40, allow_redirects=False)
            except Exception as e:
                print(f"    proxy err: {str(e)[:60]}"); continue
            j = {}
            try:
                j = r.json()
            except Exception:
                pass
            rd = j.get("rData") or {}
            widgets = rd.get("entityList") or rd.get("widgetList") or []
            print(f"    STATUS {r.status_code}  len={len(r.content)}  rCode={j.get('rCode')} "
                  f"widgets={len(widgets) if isinstance(widgets, list) else '-'} "
                  f"pageUUID={rd.get('pageUUID')}")
            if r.status_code == 200 and j.get("rCode") == "RET0000":
                ok += 1
                if args.save:
                    fn = os.path.join(OUTDIR, f"live_fetch_{i}.json")
                    open(fn, "wb").write(r.content)
                    print(f"    saved -> {os.path.relpath(fn)}")
                break
            if r.status_code in (401, 403):
                break  # auth/geo — another proxy rarely helps
    print(f"\nRESULT: {ok}/{len(paths)} returned 200 RET0000 (fresh device-free tokens)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
