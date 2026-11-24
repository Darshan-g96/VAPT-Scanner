"""
Token bucket rate limiter for polite scanning.
"""

import asyncio
import time
from threading import Lock


class RateLimiter:
    """
    Thread-safe token bucket rate limiter.
    Allows burst up to bucket size, then enforces steady rate.
    """

    def __init__(self, requests_per_second: float = 10, burst: int = None):
        self.rate = requests_per_second
        self.burst = burst or max(1, int(requests_per_second * 2))
        self.tokens = float(self.burst)
        self.last_update = time.monotonic()
        self._lock = Lock()

    def acquire(self, tokens: int = 1) -> None:
        """Blocking acquire - waits until tokens available."""
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self.last_update
                self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
                self.last_update = now

                if self.tokens >= tokens:
                    self.tokens -= tokens
                    return

                # Calculate wait time
                wait_time = (tokens - self.tokens) / self.rate

            # Wait outside lock
            time.sleep(min(wait_time, 0.1))

    async def acquire_async(self, tokens: int = 1) -> None:
        """Async acquire - yields control while waiting."""
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self.last_update
                self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
                self.last_update = now

                if self.tokens >= tokens:
                    self.tokens -= tokens
                    return

                wait_time = (tokens - self.tokens) / self.rate

            await asyncio.sleep(min(wait_time, 0.1))

    def __call__(self):
        """Allow use as context manager or decorator."""
        return self