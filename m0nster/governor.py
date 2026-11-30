"""Noise governor + target health monitor (APTS SC-004 / SC-010).

Per-host token bucket shared by every caller inside the gate process, jitter,
in-flight cap, Retry-After aware backoff, and an automatic halt when a host's
error ratio says we are hurting it."""
from __future__ import annotations

import random
import threading
import time
from collections import deque

from .config import NOISE_PROFILES


class HostBucket:
    def __init__(self, rps: float, burst: int, inflight: int):
        self.rps, self.burst = rps, burst
        self.tokens = float(burst)
        self.last = time.monotonic()
        self.sem = threading.BoundedSemaphore(max(1, inflight))
        self.blocked_until = 0.0
        self.samples: deque = deque(maxlen=400)
        self.sent = 0
        self.lock = threading.Lock()

    def take(self) -> float:
        with self.lock:
            nowm = time.monotonic()
            self.tokens = min(self.burst, self.tokens + (nowm - self.last) * self.rps)
            self.last = nowm
            wait = 0.0
            if self.blocked_until > nowm:
                wait = self.blocked_until - nowm
            if self.tokens < 1:
                wait = max(wait, (1 - self.tokens) / self.rps)
                self.tokens = 0
            else:
                self.tokens -= 1
            self.sent += 1
            return wait


class Governor:
    def __init__(self, profile: str = "balanced", health: dict | None = None):
        self.set_profile(profile)
        self.buckets: dict[str, HostBucket] = {}
        self.health = health or {"error_ratio": 0.6, "min_samples": 25, "window_s": 60, "halt_s": 300}
        self.lock = threading.Lock()

    def set_profile(self, profile: str) -> None:
        self.profile = profile if profile in NOISE_PROFILES else "balanced"
        self.p = NOISE_PROFILES[self.profile]

    def bucket(self, host: str) -> HostBucket:
        with self.lock:
            b = self.buckets.get(host)
            if b is None or b.rps != self.p["rps"]:
                b = self.buckets[host] = HostBucket(self.p["rps"], self.p["burst"], self.p["inflight"])
            return b

    def acquire(self, host: str) -> HostBucket:
        b = self.bucket(host)
        wait = b.take()
        jitter = random.uniform(0, self.p["jitter_ms"]) / 1000.0
        if wait + jitter > 0:
            time.sleep(min(wait + jitter, 60))
        b.sem.acquire()
        return b

    def release(self, host: str, status: int | None, error: str | None = None,
                retry_after: str | None = None) -> str | None:
        """Returns a halt reason when the host should be auto-halted."""
        b = self.bucket(host)
        try:
            b.sem.release()
        except ValueError:
            pass
        t = time.monotonic()
        bad = bool(error) or (status is not None and (status >= 500 or status == 429))
        b.samples.append((t, bad))
        if status in (429, 503):
            delay = 5.0
            if retry_after and retry_after.strip().isdigit():
                delay = min(float(retry_after), 300.0)
            b.blocked_until = max(b.blocked_until, t + delay)
        win = self.health["window_s"]
        recent = [s for s in b.samples if t - s[0] <= win]
        if len(recent) >= self.health["min_samples"]:
            ratio = sum(1 for s in recent if s[1]) / len(recent)
            if ratio >= self.health["error_ratio"]:
                b.samples.clear()
                return f"{ratio:.0%} of the last {len(recent)} requests failed/5xx/429 within {win}s"
        return None

    def stats(self) -> dict:
        out = {}
        t = time.monotonic()
        for h, b in self.buckets.items():
            recent = [s for s in b.samples if t - s[0] <= 60]
            out[h] = {"sent": b.sent, "last_min": len(recent),
                      "errors_last_min": sum(1 for s in recent if s[1]),
                      "backoff_s": max(0.0, round(b.blocked_until - t, 1))}
        return {"profile": self.profile, **self.p, "hosts": out}
