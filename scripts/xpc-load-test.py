#!/usr/bin/env python3
"""Measure a bounded burst of real CLI-to-launchd XPC status requests."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import os
from pathlib import Path
import statistics
import stat
import secrets
import subprocess
import sys
import time


def percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[max(0, math.ceil(quantile * len(ordered)) - 1)]


def request(client: str, config: str, worker: int, sequence: int,
            runner=subprocess.run) -> dict:
    started = time.perf_counter()
    try:
        result = runner([client, '--lab-config', config, 'status'],
                        capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as error:
        return {'worker': worker, 'sequence': sequence,
                'elapsedMilliseconds': round((time.perf_counter() - started) * 1000, 3),
                'ok': False, 'error': str(error)[:512]}
    elapsed = round((time.perf_counter() - started) * 1000, 3)
    if result.returncode != 0:
        return {'worker': worker, 'sequence': sequence, 'elapsedMilliseconds': elapsed,
                'ok': False, 'exitCode': result.returncode, 'error': (result.stderr or '')[:512]}
    try:
        report = json.loads(result.stdout)
    except (ValueError, TypeError) as error:
        return {'worker': worker, 'sequence': sequence, 'elapsedMilliseconds': elapsed,
                'ok': False, 'error': 'invalid JSON response: ' + str(error)[:480]}
    observation = report.get('observation') if isinstance(report, dict) else None
    if not isinstance(report, dict) or report.get('protocolVersion') != 1 or not isinstance(observation, dict) or observation.get('compliant') is not True:
        return {'worker': worker, 'sequence': sequence, 'elapsedMilliseconds': elapsed,
                'ok': False, 'error': 'status returned an invalid or noncompliant report'}
    return {'worker': worker, 'sequence': sequence, 'elapsedMilliseconds': elapsed, 'ok': True}


def write_private(path: Path, payload: str) -> None:
    temporary = path.with_name(f'.{path.name}.{secrets.token_hex(8)}.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
            raise OSError('result path is not a private regular file')
        os.fchmod(descriptor, 0o600)
        data = payload.encode()
        view = memoryview(data)
        while view:
            count = os.write(descriptor, view)
            if count <= 0:
                raise OSError('short write while saving XPC workload results')
            view = view[count:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client', required=True)
    parser.add_argument('--config', required=True)
    parser.add_argument('--workers', type=int, default=6)
    parser.add_argument('--requests-per-worker', type=int, default=8)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not 1 <= args.workers <= 12 or not 1 <= args.requests_per_worker <= 20:
        parser.error('workers must be 1–12 and requests per worker must be 1–20')

    started = time.perf_counter()
    tasks = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for worker in range(args.workers):
            for sequence in range(args.requests_per_worker):
                tasks.append(pool.submit(request, args.client, args.config, worker, sequence))
        results = [future.result() for future in as_completed(tasks)]
    results.sort(key=lambda item: (item['worker'], item['sequence']))
    latencies = [item['elapsedMilliseconds'] for item in results]
    failures = [item for item in results if not item['ok']]
    summary = {
        'workers': args.workers,
        'requestsPerWorker': args.requests_per_worker,
        'completed': len(results),
        'failed': len(failures),
        'elapsedMilliseconds': round((time.perf_counter() - started) * 1000, 3),
        'latencyMilliseconds': {
            'min': min(latencies, default=0.0),
            'median': round(statistics.median(latencies), 3) if latencies else 0.0,
            'p95': percentile(latencies, 0.95),
            'max': max(latencies, default=0.0),
        },
        'failures': failures,
    }
    print(f"XPC status workload: {summary['completed']} requests, {summary['workers']} concurrent workers, "
          f"{summary['failed']} failed; latency ms min/median/p95/max = "
          f"{summary['latencyMilliseconds']['min']}/{summary['latencyMilliseconds']['median']}/"
          f"{summary['latencyMilliseconds']['p95']}/{summary['latencyMilliseconds']['max']}")
    if args.output:
        write_private(args.output, json.dumps(summary, indent=2) + '\n')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
