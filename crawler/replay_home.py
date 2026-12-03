#!/usr/bin/env python3
"""Replay the emulator's own captured home/main requests from a Korean IP.
Each request carries its own path-bound x-cp-s + X-Signature + self-consistent
coupang-app (one install), so we send each URL with its OWN headers, verbatim,
over a rotating KR proxy. A 200 with rData is the personalized-home打通."""
from __future__ import annotations
import json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from proxies import ProxyPool                                   # noqa: E402
from curl_cffi import requests as creq                          # noqa: E402

JSON = os.environ.get("CP_GRAB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data",
                 "home_request_capture.json"))
OUTDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
# headers curl_cffi manages itself; drop to avoid conflicts
DROP = {"host", "connection", "accept-encoding", "content-length"}


def main():
    grab = json.load(open(JSON))["grab"]
    homes = [g for g in grab if "home/main" in g["url"] and g["method"] == "GET"]
    print(f"{len(homes)} home/main GET requests captured; replaying over KR proxy\n")
    pool = ProxyPool()
    os.makedirs(OUTDIR, exist_ok=True)
    got = False
    for idx, g in enumerate(homes):
        url = g["url"]
        hdrs = {k: v for k, v in g["headers"].items() if k.lower() not in DROP}
        c3 = None
        try:
            import base64
            x = hdrs.get("x-cp-s") or hdrs.get("X-CP-S")
            if x:
                kv = dict(p.split("=", 1) for p in base64.b64decode(x).decode("latin1").split("&") if "=" in p)
                c3 = kv.get("c3")
        except Exception:
            pass
        tag = url.split("home/main", 1)[1][:40]
        print(f"[{idx}] home/main{tag}  (c3={c3})")
        for attempt in range(len(pool.urls) or 1):
            proxy = pool.next()
            try:
                r = creq.get(url, headers=hdrs, proxies=ProxyPool.as_dict(proxy),
                             impersonate="chrome", timeout=40, allow_redirects=False)
            except Exception as e:
                print(f"    proxy err: {str(e)[:70]}"); continue
            status = r.status_code
            body = r.content
            info = ""
            try:
                j = r.json()
                rc = j.get("rCode"); rmsg = j.get("rMessage") or j.get("rErrorMessage")
                rdata = j.get("rData") or {}
                widgets = rdata.get("widgetList") or rdata.get("entityList") or rdata.get("widgets")
                info = f"rCode={rc} rMsg={rmsg} rDataKeys={list(rdata.keys())[:8] if isinstance(rdata,dict) else type(rdata)}"
                if isinstance(widgets, list):
                    info += f" widgets={len(widgets)}"
            except Exception:
                info = f"body[:120]={body[:120]!r}"
            print(f"    STATUS {status}  len={len(body)}  {info}")
            if status == 200 and len(body) > 500:
                fn = os.path.join(OUTDIR, f"home_feed_live_{idx}.json")
                with open(fn, "wb") as f:
                    f.write(body)
                print(f"    saved -> {os.path.relpath(fn)}")
                got = True
                break
            if status in (401, 403):
                # auth/sig/geo problem — trying another proxy won't help much, but
                # a different KR egress sometimes clears an IP-reputation 403
                if attempt >= 2:
                    break
        print()
    print("RESULT:", "打通 — got 200 personalized home feed" if got
          else "no 200 yet (see statuses above)")
    return 0 if got else 1


if __name__ == "__main__":
    sys.exit(main())
