"""Thread-safe JSON disk cache and polite rate-limited HTTP client."""

from __future__ import annotations

import hashlib
import json
import os
import random
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    errors: int = 0


class CachedHTTPClient:
    """Thin wrapper over httpx with atomic disk JSON caching, per-host pacing, and retries."""

    def __init__(
        self,
        cache_dir: Path,
        timeout_s: float = 20.0,
        max_retries: int = 3,
        host_min_intervals: dict[str, float] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.cache_dir = cache_dir
        self.max_retries = max_retries
        self.host_min_intervals = host_min_intervals or {
            "api.deps.dev": 0.04,
            "api.scorecard.dev": 0.08,
            "api.osv.dev": 0.08,
        }
        self._client = client or httpx.Client(
            timeout=timeout_s,
            headers={"User-Agent": "bear-poc/0.1 (OpenSSF LFX prototype)"},
            follow_redirects=True,
        )
        self._owns_client = client is None
        self._host_locks: dict[str, threading.Lock] = {}
        self._host_last_call: dict[str, float] = {}
        self._lock = threading.Lock()
        self.stats = CacheStats()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> CachedHTTPClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _cache_path(self, namespace: str, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / namespace / digest[:2] / f"{digest}.json"

    def _read_cache(self, namespace: str, key: str) -> tuple[int, Any] | None:
        path = self._cache_path(namespace, key)
        if not path.is_file():
            return None
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            if record.get("key") != key:
                return None
            return (int(record["status_code"]), record.get("data"))
        except (OSError, ValueError, KeyError):
            return None

    def _write_cache(self, namespace: str, key: str, status_code: int, data: Any) -> None:
        path = self._cache_path(namespace, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "key": key,
            "status_code": status_code,
            "fetched_at": datetime.now(UTC).isoformat(),
            "data": data,
        }
        tmp = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, path)

    def _wait_rate_limit(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        min_interval = self.host_min_intervals.get(host, 0.05)
        if min_interval <= 0:
            return
        with self._lock:
            host_lock = self._host_locks.setdefault(host, threading.Lock())
        with host_lock:
            now = time.monotonic()
            last = self._host_last_call.get(host, 0.0)
            sleep_for = min_interval - (now - last)
            if sleep_for > 0:
                time.sleep(sleep_for)
            self._host_last_call[host] = time.monotonic()

    def _request_with_retry(
        self,
        method: str,
        url: str,
        json_body: Any | None = None,
    ) -> tuple[int, Any, str]:
        last_err = ""
        for attempt in range(self.max_retries + 1):
            self._wait_rate_limit(url)
            try:
                if method == "GET":
                    resp = self._client.get(url)
                else:
                    resp = self._client.post(url, json=json_body)
            except httpx.HTTPError as exc:
                last_err = str(exc)
                if attempt < self.max_retries:
                    time.sleep((0.4 * (2**attempt)) + random.uniform(0.0, 0.25))
                    continue
                return (0, None, last_err)

            if resp.status_code in RETRYABLE_STATUS_CODES:
                last_err = f"HTTP {resp.status_code}"
                if attempt < self.max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    delay = (
                        float(retry_after)
                        if retry_after and retry_after.isdigit()
                        else (0.5 * (2**attempt)) + random.uniform(0.0, 0.3)
                    )
                    time.sleep(min(delay, 10.0))
                    continue
                return (resp.status_code, None, last_err)

            if resp.status_code == 200:
                try:
                    return (200, resp.json(), "")
                except ValueError as exc:
                    return (resp.status_code, None, f"Invalid JSON: {exc}")

            return (resp.status_code, None, f"HTTP {resp.status_code}")

        return (0, None, last_err or "request failed")

    def get_json(self, namespace: str, url: str) -> tuple[int, Any, str]:
        """GET JSON with disk caching for 200 and 404 responses."""
        cached = self._read_cache(namespace, url)
        if cached is not None:
            with self._lock:
                self.stats.hits += 1
            status_code, data = cached
            err = "" if status_code == 200 else f"HTTP {status_code}"
            return (status_code, data, err)

        with self._lock:
            self.stats.misses += 1
        status_code, data, err = self._request_with_retry("GET", url)
        if status_code in (200, 404):
            self._write_cache(namespace, url, status_code, data)
        else:
            with self._lock:
                self.stats.errors += 1
        return (status_code, data, err)

    def post_json(
        self, namespace: str, cache_key: str, url: str, payload: Any
    ) -> tuple[int, Any, str]:
        """POST JSON with disk caching keyed by caller-provided canonical key."""
        cached = self._read_cache(namespace, cache_key)
        if cached is not None:
            with self._lock:
                self.stats.hits += 1
            status_code, data = cached
            err = "" if status_code == 200 else f"HTTP {status_code}"
            return (status_code, data, err)

        with self._lock:
            self.stats.misses += 1
        status_code, data, err = self._request_with_retry("POST", url, json_body=payload)
        if status_code == 200:
            self._write_cache(namespace, cache_key, status_code, data)
        else:
            with self._lock:
                self.stats.errors += 1
        return (status_code, data, err)
