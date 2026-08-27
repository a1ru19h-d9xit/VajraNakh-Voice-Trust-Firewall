#!/usr/bin/env python3
from __future__ import annotations

import statistics
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

BASE = "http://127.0.0.1:8000"
REQUESTS = 120
WORKERS = 20


def one(path: str) -> tuple[int, float]:
    started = time.perf_counter()
    with urllib.request.urlopen(BASE + path, timeout=5) as response:  # nosec B310 - fixed local CI endpoint
        response.read(512)
        status = response.status
    return status, time.perf_counter() - started


def main() -> int:
    paths = ["/api/health" if i % 3 else "/" for i in range(REQUESTS)]
    timings: list[float] = []
    failures: list[str] = []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(one, path) for path in paths]
        for future in as_completed(futures):
            try:
                status, duration = future.result()
                timings.append(duration)
                if status != 200:
                    failures.append(f"HTTP {status}")
            except Exception as exc:
                failures.append(str(exc))

    assert not failures, f"load smoke failures: {failures[:5]}"
    ordered = sorted(timings)
    p95 = ordered[max(0, int(len(ordered) * 0.95) - 1)]
    assert p95 < 3.0, f"p95 latency too high for local smoke: {p95:.3f}s"
    print(f"VAJRANAKH load smoke passed: n={len(timings)} median={statistics.median(timings):.3f}s p95={p95:.3f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
