#!/usr/bin/env python3
"""
live_headers.py — assemble a COMPLETE, server-targeted header set for a cmapi
request fully in Python, using the device-free offline s1 signer.

This is the "run it and hit the network" entry: coupang_crawler.py --live calls
build_offline_headers() instead of the on-device oracle. Everything here is pure
Python EXCEPT the s1 core, which runs device-free under Unicorn (OfflineS1 ->
enc_full.EncOracle; needs `unicorn`, the enc_oracle snapshot files and libcdssdk.so).

What still CANNOT come from code — the one-time device bootstrap (provide via env):
    CP_PCID          device install id (for X-Signature)                [required]
    CP_C4 CP_C7 CP_S6  server-provisioned x-cp-s credential (base64)     [required]
    CP_COUPANG_APP   the 'coupang-app' descriptor line for this install  [required]
  optional:
    CP_SO            path to libcdssdk.so (else OfflineS1's default)
    CP_C9_START      starting anti-replay counter (default: epoch-based, bumps per call)
    CP_AUTH          authorization header value (default: '' -> '-' in canonical)

These are read ONCE from a real provisioned install (see tools/grab_credential.md).
Whether the server then accepts a replayed credential + a fresh counter is the only
thing a live fire can decide; this module makes that fire a single python command.
"""
from __future__ import annotations

import base64
import os
import time

from xcps import (CANONICAL_HEADERS, base32_timestamp, canonical_string,
                  s3_bytes)
from signer import sign_x_signature

# the device-free s1 signer lives under frida_signer/enc_oracle/
import sys
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "frida_signer", "enc_oracle"))
from s1_signer import OfflineS1  # noqa: E402

PKG = "com.coupang.mobile"
APP_VERSION = "9.5.1"
HOST = "cmapi.coupang.com"

# One shared signer (builds the two enc oracles once). Lazily constructed.
_SIGNER: OfflineS1 | None = None


def _signer() -> OfflineS1:
    global _SIGNER
    if _SIGNER is None:
        _SIGNER = OfflineS1(os.environ.get("CP_SO") or None)
    return _SIGNER


def _require_env(name: str) -> str:
    v = os.environ.get(name)
    if not v:
        raise RuntimeError(
            f"missing {name}: the one-time device-provisioned material is required "
            f"(see tools/grab_credential.md). It cannot be generated from code.")
    return v


class LiveSigner:
    """Builds complete signed headers for cmapi requests, fully offline s1."""

    def __init__(self):
        self.pcid = _require_env("CP_PCID")
        self.c4 = _require_env("CP_C4")
        self.c7 = _require_env("CP_C7")
        self.s6 = _require_env("CP_S6")
        self.coupang_app = _require_env("CP_COUPANG_APP")
        self.auth = os.environ.get("CP_AUTH", "")
        # anti-replay counter: start above a plausible device value, bump per request
        self._c9 = int(os.environ.get("CP_C9_START", str(int(time.time()) % 1000000)))
        self.signer = _signer()

    def _partial(self, fields: dict) -> str:
        """c1..c8 joined by '&' — exactly the 370-byte SHA-256 input enc_input_B hashes."""
        return "&".join(f"c{i}={fields['c%d' % i]}" for i in range(1, 9))

    def build(self, method: str, path_with_query: str) -> dict:
        ts = int(time.time() * 1000)
        ts_s = str(ts)
        self._c9 += 1

        # 1) the HTTP headers we will actually send (canonical is reconstructed from these)
        headers = {
            "coupang-app": self.coupang_app,
            "x-coupang-font-scale": "1.0",
            "x-coupang-app-request": "true",
            "x-cp-app-req-time": ts_s,
            "x-coupang-target-market": "KR",
            "x-coupang-app-name": "coupang",
            "x-cp-app-id": PKG,
            "x-cmg-dco": "1792550221000|411|1.0",
            "x-coupang-origin-region": "KR",
            "x-coupang-accept-language": "en-US",
            "authorization": self.auth,          # '' -> canonical uses '-'
        }

        # 2) canonical = method|host|path|<CANONICAL_HEADERS...>  (what s1 signs; arg0)
        canonical = canonical_string(method, HOST, path_with_query, headers)

        # 3) deterministic x-cp-s fields c1..c9 (+s2,s3), then partial for s1
        fields = {
            "c1": "1", "c2": "1.0.1", "c3": ts_s, "c4": self.c4,
            "c5": PKG, "c6": APP_VERSION, "c7": self.c7,
            "c8": base32_timestamp(ts), "c9": str(self._c9),
        }
        partial = self._partial(fields)

        # 4) s1 — DEVICE-FREE. enc_input_A signs the full canonical (arg0), B signs partial.
        s1 = self.signer.s1(canonical, ts, partial)

        fields["s1"] = base64.b64encode(s1).decode()
        fields["s2"] = "1.1.0"
        fields["s3"] = base64.b64encode(s3_bytes(path_with_query)).decode()
        fields["s6"] = self.s6
        order = ["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9",
                 "s1", "s2", "s3", "s6"]
        plain = "&".join(f"{k}={fields[k]}" for k in order)
        xcps = base64.b64encode(plain.encode()).decode()

        # 5) finalize the wire header set (X-Signature offline; x-cp-s assembled above)
        out = {k: v for k, v in headers.items() if v}   # drop empty authorization
        out.update({
            "x-timestamp": ts_s,
            "x-signature": sign_x_signature(ts_s, self.pcid),
            "x-cp-s": xcps,
            "user-agent": "Dalvik/2.1.0 (Linux; U; Android 15; MI 8 Build/BP1A.250505.005)",
        })
        return out


def build_offline_headers(method: str, path_with_query: str,
                          _singleton: list = []) -> dict:
    """Convenience: one cached LiveSigner, build headers for a request."""
    if not _singleton:
        _singleton.append(LiveSigner())
    return _singleton[0].build(method, path_with_query)


# --------------------------------------------------------------------------- #
# Anonymous mode — VALIDATED LIVE 2026-12-03
# --------------------------------------------------------------------------- #
# The anonymous modular product endpoints (e.g. brand-shop) are accepted by the
# gateway with ONLY X-Signature + the device 'coupang-app' descriptor over a Korean
# IP — NO x-cp-s token. Confirmed: a fresh X-Signature (sign_x_signature, 16/16 vs
# device) on GET /modular/v1/pages/11/products/brand-shop returned HTTP 200 with the
# full product list (60 cards over 3 pages). So the heavy x-cp-s/s1 chain is not
# needed for read-only product collection; it gates other (authenticated) surfaces.
def build_anon_headers(method: str, path_with_query: str) -> dict:
    """Minimal signed headers for anonymous modular product routes (no x-cp-s).

    Needs env CP_PCID (device install id) and CP_COUPANG_APP (the 'coupang-app'
    descriptor captured once from a real install). X-Signature is pure Python.
    """
    pcid = _require_env("CP_PCID")
    coupang_app = _require_env("CP_COUPANG_APP")
    accept_lang = os.environ.get("CP_ACCEPT_LANGUAGE", "ko-KR")
    ua = os.environ.get("CP_UA",
                        "Dalvik/2.1.0 (Linux; U; Android 14; sdk_gphone64_arm64 "
                        "Build/UE1A.230829.036.A4)")
    ts = str(int(time.time() * 1000))
    return {
        "X-Timestamp": ts,
        "coupang-app": coupang_app,
        "X-COUPANG-FONT-SCALE": "1.0",
        "run-mode": "production",
        "X-COUPANG-APP-REQUEST": "true",
        "x-cp-app-req-time": ts,
        "x-view-name": "/home",
        "X-COUPANG-TARGET-MARKET": "KR",
        "X-COUPANG-APP-NAME": "coupang",
        "X-CP-APP-ID": PKG,
        "X-COUPANG-ORIGIN-REGION": "KR",
        "X-Signature": sign_x_signature(ts, pcid),
        "X-COUPANG-ACCEPT-LANGUAGE": accept_lang,
        "User-Agent": ua,
    }


if __name__ == "__main__":
    # Dry run: assemble a token WITHOUT networking, to prove the pure-Python path.
    hdr = build_offline_headers("GET",
        "/modular/v1/pages/11/products/brand-shop?brandName=%EB%82%98%EC%9D%B4%ED%82%A4")
    import json
    red = dict(hdr)
    for k in ("x-cp-s", "x-signature"):
        if k in red:
            red[k] = red[k][:48] + "...(%d)" % len(red[k])
    print(json.dumps(red, ensure_ascii=False, indent=2))
    print("\n[ok] assembled a complete signed header set in pure Python (s1 device-free).")
