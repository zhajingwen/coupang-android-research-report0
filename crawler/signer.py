#!/usr/bin/env python3
"""
Request signing for cmapi.coupang.com — reverse-engineered from com.coupang.mobile 9.5.1.

Coupang's gateway requires two independent signatures on every request:

  1. X-Signature  — keyless, fully reproducible OFFLINE.
       X-Signature = SHA-256( X-Timestamp + pcid.takeLast(lastDigitOfPcid) )
     The only secret input is the PCID (a device install id stored in
     SharedPrefs `wl_pcid`). With the PCID known, this is a pure function.
     Verified 17/17 against on-wire captures.

  2. x-cp-s       — native token (ECDH P-256 + AES-GCM + monotonic counter).
       The canonical string is a 14-segment join of method/host/path + a fixed
       set of request headers (NOT just the path). Path MUST include the query.
       Algorithm version is "1.1.0". Reproducing it requires running the native
       `libcdssdk.so` routine, so in practice we source it from an on-device
       "oracle": a thin probe that invokes the app's own signer via broadcast
       and logs "code|base64" back over logcat/adb.

This module gives:
  - sign_x_signature()     : the offline keyless signature (runnable now)
  - xcps_from_oracle()     : fetch x-cp-s from the device probe (needs adb + probe app)
  - build_signed_headers() : assemble the full header set for a live request

Nothing here performs a network call; coupang_crawler.py does that in --live mode.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import time
from typing import Optional

PKG = "com.coupang.mobile"
SERIAL = os.environ.get("CP_SERIAL", "")          # device serial for the signing oracle
# A real device/app descriptor captured on wire. Replace PCID/uuid for your device.
COUPANG_APP = os.environ.get(
    "CP_APP_HEADER",
    "COUPANG|Android|15|9.5.1||<fcm>|<uuid>|Y|MI 8|<pcid>|<cart-uuid>|XXHDPI|"
    "<seq>|0||wifi|-1|||Asia/Seoul|<pcid>||1080|420|-1|1.0|true",
)
_TS_RE = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d\d\d)")


# --------------------------------------------------------------------------- #
# 1. X-Signature — offline, keyless, pure function
# --------------------------------------------------------------------------- #
def sign_x_signature(timestamp_ms: str, pcid: str) -> str:
    """SHA-256(timestamp + pcid.takeLast(lastDigit(pcid))).

    The suffix length equals the numeric value of the PCID's last character
    (0 -> empty suffix). This matched 17/17 real captures.
    """
    try:
        take = int(pcid[-1])
    except (ValueError, IndexError):
        take = 0
    suffix = pcid[-take:] if take else ""
    return hashlib.sha256((timestamp_ms + suffix).encode()).hexdigest()


# --------------------------------------------------------------------------- #
# 2. x-cp-s — from the on-device signing oracle
# --------------------------------------------------------------------------- #
def _adb(*args: str) -> str:
    cmd = ["adb"] + (["-s", SERIAL] if SERIAL else []) + list(args)
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def _device_now() -> str:
    return _adb("shell", "date", "+%m-%d %H:%M:%S.%3N").strip()


def xcps_from_oracle(path_with_query: str, timeout_s: int = 15) -> Optional[str]:
    """Ask the on-device probe to sign `path_with_query`; return the x-cp-s base64.

    Requires: an attached device (CP_SERIAL) running the probe app, which exposes
    `com.coupang.probe.RUN` and logs the result on tag CPPROBE as "code|data".
    """
    t0 = _device_now()
    _adb("shell", "am", "broadcast", "-a", "com.coupang.probe.RUN",
         "-p", PKG, "--es", "p", path_with_query)
    for _ in range(max(1, timeout_s // 2)):
        time.sleep(2)
        out = _adb("shell", "logcat", "-d", "-s", "CPPROBE")
        lines = [re.sub(r"^.*CPPROBE\s*:\s*", "", l, count=1)
                 for l in out.splitlines()
                 if (m := _TS_RE.match(l)) and m.group(1) >= t0]
        if lines and "|" in lines[-1]:
            code, data = lines[-1].strip().split("|", 1)
            return data.strip() if code == "0" else None
    return None


# --------------------------------------------------------------------------- #
# 3. Full header assembly for a live request
# --------------------------------------------------------------------------- #
def build_signed_headers(method: str, path_with_query: str, view: str = "/home") -> dict:
    """Assemble the complete signed header set for a cmapi request.

    X-Signature is computed offline; x-cp-s is fetched from the oracle.
    The PCID is read from the coupang-app descriptor (segment index 9).
    """
    ts = str(int(time.time() * 1000))
    pcid = COUPANG_APP.split("|")[9] if COUPANG_APP.count("|") >= 9 else "0"

    headers = {
        "coupang-app": COUPANG_APP,
        "X-COUPANG-FONT-SCALE": "1.0",
        "run-mode": "production",
        "X-COUPANG-APP-REQUEST": "true",
        "baggage": "enable-upstream-tti-info=true",
        "x-cp-app-req-time": ts,
        "x-view-name": view,
        "X-COUPANG-TARGET-MARKET": "KR",
        "X-COUPANG-APP-NAME": "coupang",
        "X-CP-APP-ID": PKG,
        "X-CMG-DCO": "1792550221000|411|1.0",
        "X-COUPANG-ORIGIN-REGION": "KR",
        "X-COUPANG-ACCEPT-LANGUAGE": "en-US",
        "X-Timestamp": ts,
        "X-Signature": sign_x_signature(ts, pcid),
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 15; MI 8 Build/BP1A.250505.005)",
    }

    xcps = xcps_from_oracle(path_with_query)
    if not xcps:
        raise RuntimeError(
            "x-cp-s oracle unavailable — set CP_SERIAL to a device running the probe app. "
            "X-Signature was computed offline; see signer.py docstring.")
    headers["x-cp-s"] = xcps
    return headers


# --------------------------------------------------------------------------- #
# self-test: X-Signature is reproducible with zero dependencies
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    ts = "1795596086110"
    for pcid in ("17956205302139971905220", "9a0b1c2d3"):  # last digit 0 vs 3
        take = int(pcid[-1]) if pcid[-1].isdigit() else 0
        print(f"pcid={pcid}  lastDigit={pcid[-1]}  suffix={pcid[-take:] if take else '(empty)'!r}")
        print(f"  X-Signature = {sign_x_signature(ts, pcid)}")
