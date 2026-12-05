"""Downloader middlewares: fresh per-request signing + Korea proxy rotation.

Both reuse the repo's existing building blocks (via _crawlerlib) rather than
re-implementing anything. Signing runs inside process_request so that EVERY
attempt — including Scrapy retries — gets a freshly minted x-cp-s (new c3/c9/s1),
which sidesteps the token's anti-replay window.
"""
from __future__ import annotations

import logging
from urllib.parse import urlsplit

from ._crawlerlib import ProxyPool, build_offline_headers, ensure_credentials

logger = logging.getLogger(__name__)

CMAPI_HOST = "cmapi.coupang.com"


def _path_with_query(url: str) -> str:
    s = urlsplit(url)
    return s.path + (("?" + s.query) if s.query else "")


class CoupangSignMiddleware:
    """Mint a complete signed header set (x-cp-s + X-Signature + app headers) for
    every cmapi request, device-free, in pure Python."""

    def __init__(self):
        self._checked = False

    @classmethod
    def from_crawler(cls, crawler):
        return cls()

    def process_request(self, request, spider=None):
        if urlsplit(request.url).hostname != CMAPI_HOST:
            return None
        if not self._checked:
            ensure_credentials()  # fail fast on the first real request, not offline runs
            self._checked = True
        path = _path_with_query(request.url)
        method = request.method.upper()
        try:
            headers = build_offline_headers(method, path)
        except Exception as e:
            logger.error("offline signing failed for %s: %s", path, e)
            raise
        # overwrite any stale signature headers; keep Scrapy-managed ones intact
        for k, v in headers.items():
            request.headers[k] = v
        return None


class KRProxyMiddleware:
    """Rotate a Korean egress proxy per request (L2 geo gate). scrapy-impersonate
    honours request.meta['proxy']."""

    def __init__(self):
        self.pool = ProxyPool()  # loads crawler/proxies.txt
        if not self.pool:
            logger.warning(
                "no Korea proxy in crawler/proxies.txt — the L2 geo gate will "
                "likely block cmapi requests (expect 403).")
        else:
            logger.info("Korea egress pool: %d proxies", len(self.pool))

    @classmethod
    def from_crawler(cls, crawler):
        return cls()

    def process_request(self, request, spider=None):
        if urlsplit(request.url).hostname != CMAPI_HOST:
            return None
        proxy = self.pool.next()
        if proxy:
            request.meta["proxy"] = proxy
        return None
