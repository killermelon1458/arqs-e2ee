"""Clocks for invitation expiry and the persistent wall-clock high-water mark (section 6.1)."""
from __future__ import annotations

import threading
import time
from typing import Protocol

_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


class Clock(Protocol):
    def now_ms(self) -> int:
        """Wall-clock milliseconds since the Unix epoch."""

    def monotonic(self) -> tuple[str, int] | None:
        """(time-domain id, nanoseconds) from a monotonic clock, or None if unavailable.

        Values are only comparable when the domain ids are equal (same boot).
        """


def _boot_domain() -> str | None:
    try:
        with open(_BOOT_ID_PATH, "r", encoding="ascii") as f:
            v = f.read().strip()
        return "linux-boot:" + v if v else None
    except OSError:
        return None


class SystemClock:
    def __init__(self) -> None:
        self._domain = _boot_domain()

    def now_ms(self) -> int:
        return time.time_ns() // 1_000_000

    def monotonic(self) -> tuple[str, int] | None:
        if self._domain is None:
            return None
        return self._domain, time.monotonic_ns()

    def __repr__(self) -> str:
        return "SystemClock()"


class ManualClock:
    """Test clock. Wall and (optional) monotonic time are set explicitly."""

    def __init__(self, now_ms: int, *, monotonic_domain: str | None = None, monotonic_ns: int = 0) -> None:
        self._lock = threading.Lock()
        self._now = now_ms
        self._domain = monotonic_domain
        self._mono = monotonic_ns

    def now_ms(self) -> int:
        with self._lock:
            return self._now

    def monotonic(self) -> tuple[str, int] | None:
        with self._lock:
            return None if self._domain is None else (self._domain, self._mono)

    def set(self, now_ms: int) -> None:
        with self._lock:
            self._now = now_ms

    def advance(self, ms: int, *, monotonic: bool = True) -> None:
        with self._lock:
            self._now += ms
            if monotonic:
                self._mono += ms * 1_000_000

    def advance_monotonic(self, ms: int) -> None:
        with self._lock:
            self._mono += ms * 1_000_000

    def reboot(self, domain: str) -> None:
        with self._lock:
            self._domain = domain
            self._mono = 0
