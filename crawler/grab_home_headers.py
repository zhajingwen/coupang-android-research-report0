#!/usr/bin/env python3
"""Grab the emulator app's OWN full home/main request headers (self-consistent
coupang-app + x-cp-s + X-Signature, one install) by hooking okhttp's
CallServerInterceptor and triggering a home-feed pull-to-refresh via input swipe.
The captured header set can then be replayed from a Korean IP."""
from __future__ import annotations
import json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SERIAL = os.environ.get("CP_SERIAL", "emulator-5554")
PKG = "com.coupang.mobile"
HOOK = os.environ.get("CP_HOOK",
    os.path.join(HERE, "frida_signer", "cap_grab.compiled.js"))
OUT = os.environ.get("CP_GRAB_OUT",
    os.path.join(HERE, "..", "data", "home_request_capture.json"))


def _sh(*a, t=True):
    return subprocess.run(["adb", "-s", SERIAL, "shell", *a],
                          capture_output=True, text=t).stdout


def main():
    import frida
    dev = frida.get_device(SERIAL)
    _sh("am", "force-stop", PKG); time.sleep(1)
    _sh("am", "start", "-n", f"{PKG}/.activity.SplashActivity")
    pid = None
    for _ in range(25):
        time.sleep(1)
        out = _sh("pidof", PKG).split()
        if out:
            pid = int(out[0]); break
    if not pid:
        print("app did not start"); return 2
    time.sleep(18)  # reach the home feed
    session = dev.attach(pid)
    msgs = []
    with open(HOOK) as f:
        sc = session.create_script(f.read())
    sc.on("message", lambda m, d: msgs.append(m.get("payload")))
    sc.load(); time.sleep(2)
    print("hook msgs:", [m for m in msgs if m][:8])
    try:
        sc.exports_sync.clear()
    except Exception:
        pass
    # trigger pull-to-refresh on the home feed a few times
    for _ in range(3):
        _sh("input", "swipe", "540", "700", "540", "1750", "300")
        time.sleep(3)
    # also tap the Home tab (bottom-left) to force a reload
    _sh("input", "tap", "110", "2180")
    time.sleep(5)
    grab = sc.exports_sync.grab()
    session.detach()

    print(f"\ncaptured {len(grab)} cmapi requests:")
    home = None
    for g in grab:
        tag = "x-cp-s" if "x-cp-s" in {k.lower() for k in g["headers"]} else "-"
        print(f"  [{tag}] {g['method']} {g['url'][:100]}")
        if "home/main" in g["url"] and home is None:
            home = g
    if home is None:
        # fall back to any request that carries coupang-app, for the descriptor
        for g in grab:
            if any(k.lower() == "coupang-app" for k in g["headers"]):
                home = g; break
    if home:
        with open(OUT, "w") as f:
            json.dump({"grab": grab, "home": home}, f, ensure_ascii=False, indent=2)
        print(f"\nsaved -> {OUT}")
        print("home/main (or coupang-app-bearing) request headers:")
        for k, v in home["headers"].items():
            print(f"  {k}: {v if len(str(v)) < 80 else str(v)[:77] + '...'}")
    else:
        print("NO cmapi request captured — refresh may not have fired")
        with open(OUT, "w") as f:
            json.dump({"grab": grab}, f, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
