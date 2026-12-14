"""HTTP client with per-host rate limits, Retry-After / GitHub rate-limit handling and a SQLite cache."""
from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from .redact import redact_text
from .store import Store

log = logging.getLogger("reporadar.http")

# Requests per second allowed per host. Conservative so a scan never hammers a public API.
HOST_RATES = {
    "api.github.com": 5.0,
    "api.osv.dev": 10.0,
    "api.securityscorecards.dev": 5.0,
    "pypi.org": 10.0,
    "registry.npmjs.org": 10.0,
    "proxy.golang.org": 10.0,
    "crates.io": 1.0,  # crates.io asks crawlers for at most 1 request per second
    "repo1.maven.org": 5.0,
    "raw.githubusercontent.com": 5.0,
    "api.anthropic.com": 2.0,
}
DEFAULT_RATE = 5.0
USER_AGENT = "repo-radar/0.1 (+supply-chain risk scanner)"


class RateLimiter:
    def __init__(self):
        self._next: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> float:
        rate = HOST_RATES.get(host, DEFAULT_RATE)
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next.get(host, 0.0))
            self._next[host] = slot + 1.0 / rate
        delay = slot - now
        if delay > 0:
            time.sleep(delay)
        return delay

    def block_until(self, host: str, epoch: float) -> None:
        with self._lock:
            mono = time.monotonic() + max(0.0, epoch - time.time())
            self._next[host] = max(self._next.get(host, 0.0), mono)


class HttpError(Exception):
    def __init__(self, status: int, url: str, body: str = ""):
        super().__init__(f"HTTP {status} for {redact_text(url)}")
        self.status = status
        self.body = body


class Http:
    def __init__(self, store: Optional[Store], github_token: str = "", timeout: float = 30.0,
                 cache_seconds: float = 24 * 3600, client: Optional[httpx.Client] = None):
        self.store = store
        self.github_token = github_token
        self.cache_seconds = cache_seconds
        self.limiter = RateLimiter()
        self.client = client or httpx.Client(timeout=timeout, follow_redirects=True,
                                             headers={"User-Agent": USER_AGENT})
        self.requests_made = 0

    def _headers(self, url: str, extra: Optional[dict]) -> dict:
        h = dict(extra or {})
        host = urlparse(url).hostname or ""
        if host == "api.github.com":
            h.setdefault("Accept", "application/vnd.github+json")
            h.setdefault("X-GitHub-Api-Version", "2022-11-28")
            if self.github_token:
                h["Authorization"] = f"Bearer {self.github_token}"
        return h

    def request(self, method: str, url: str, *, json_body: Any = None, headers: Optional[dict] = None,
                cache: bool = True, retries: int = 3) -> httpx.Response:
        host = urlparse(url).hostname or ""
        cache_key = url if method == "GET" else f"{method} {url} {json.dumps(json_body, sort_keys=True)}"
        if cache and self.store is not None:
            hit = self.store.cache_get(cache_key, self.cache_seconds)
            if hit:
                status, body, hdrs = hit
                return httpx.Response(status, content=body, headers=hdrs, request=httpx.Request(method, url))
        attempt = 0
        while True:
            attempt += 1
            self.limiter.wait(host)
            try:
                resp = self.client.request(method, url, json=json_body, headers=self._headers(url, headers))
            except httpx.TransportError as e:
                if attempt > retries:
                    raise HttpError(0, url, redact_text(str(e))) from e
                time.sleep(min(2 ** attempt, 30))
                continue
            self.requests_made += 1
            log.debug("%s %s -> %s", method, redact_text(url), resp.status_code)
            if host == "api.github.com" and resp.headers.get("x-ratelimit-remaining") == "0":
                reset = float(resp.headers.get("x-ratelimit-reset", time.time() + 60))
                self.limiter.block_until(host, reset)
            if resp.status_code in (429, 502, 503, 504) or (
                    resp.status_code == 403 and "rate limit" in resp.text.lower()):
                if attempt > retries:
                    raise HttpError(resp.status_code, url, resp.text[:300])
                ra = resp.headers.get("retry-after")
                wait = float(ra) if ra and ra.isdigit() else min(2 ** attempt, 60)
                self.limiter.block_until(host, time.time() + wait)
                continue
            if cache and self.store is not None and resp.status_code in (200, 404):
                keep = {k: v for k, v in resp.headers.items() if k.lower() in ("content-type", "link")}
                self.store.cache_put(cache_key, resp.status_code, resp.content, keep)
            return resp

    def get_json(self, url: str, **kw) -> Any:
        resp = self.request("GET", url, **kw)
        if resp.status_code != 200:
            raise HttpError(resp.status_code, url, resp.text[:300])
        return resp.json()

    def post_json(self, url: str, body: Any, **kw) -> Any:
        resp = self.request("POST", url, json_body=body, **kw)
        if resp.status_code not in (200, 201):
            raise HttpError(resp.status_code, url, resp.text[:300])
        return resp.json()
