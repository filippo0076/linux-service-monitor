#!/usr/bin/env python3
"""
Lightweight host and service health utility:
  1. TCP socket reachability and connect latency probe
  2. Disk capacity threshold check
  3. OpenSSH auth.log failed-authentication IP counter
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

FAILED_SSH_RE = re.compile(
    r"sshd\[\d+\]: Failed (?:password|publickey) for (?:invalid user )?\S+ from (\d{1,3}(?:\.\d{1,3}){3})"
)


@dataclass
class ProbeResult:
    target: str
    reachable: bool
    latency_ms: Optional[float]
    error: Optional[str] = None


@dataclass
class DiskStatus:
    path: str
    used_percent: float
    free_gb: float
    warning: bool


def check_tcp_endpoint(host: str, port: int, timeout_s: float = 1.5) -> ProbeResult:
    label = f"{host}:{port}"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return ProbeResult(target=label, reachable=True, latency_ms=elapsed_ms)
    except OSError as exc:
        return ProbeResult(target=label, reachable=False, latency_ms=None, error=str(exc))


def check_disk_usage(path: str = ".", warn_percent: float = 85.0) -> DiskStatus:
    usage = shutil.disk_usage(path)
    used_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0
    free_gb = round(usage.free / (1024 ** 3), 2)
    return DiskStatus(
        path=str(Path(path).resolve()),
        used_percent=used_pct,
        free_gb=free_gb,
        warning=used_pct >= warn_percent,
    )


def summarize_failed_ssh(lines: Iterable[str], alert_threshold: int = 3) -> Dict[str, int]:
    counts: Counter[str] = Counter()
    for raw_line in lines:
        # Bound line length to avoid regex pathological input on malformed logs
        safe_line = raw_line[:512]
        match = FAILED_SSH_RE.search(safe_line)
        if match:
            counts[match.group(1)] += 1
    return {ip: count for ip, count in counts.most_common() if count >= alert_threshold}


def parse_host_port(spec: str) -> tuple[str, int]:
    host, sep, port_str = spec.rpartition(":")
    if not sep or not host:
        raise ValueError(f"Expected HOST:PORT format, got '{spec}'")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range: {port}")
    return host, port


def main() -> int:
    parser = argparse.ArgumentParser(description="Check TCP services, disk usage, and SSH auth logs.")
    parser.add_argument(
        "--tcp",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="TCP endpoint to probe (repeatable)",
    )
    parser.add_argument("--auth-log", type=Path, help="Path to OpenSSH auth.log file")
    parser.add_argument("--ssh-threshold", type=int, default=3, help="Min failed logins per IP to flag")
    parser.add_argument("--disk-path", default=".", help="Filesystem path to check")
    parser.add_argument("--disk-warn", type=float, default=85.0, help="Disk usage warning threshold (%)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args()

    probes: List[ProbeResult] = []
    for spec in args.tcp:
        host, port = parse_host_port(spec)
        probes.append(check_tcp_endpoint(host, port))

    disk = check_disk_usage(args.disk_path, warn_percent=args.disk_warn)

    flagged_ips: Dict[str, int] = {}
    if args.auth_log:
        if not args.auth_log.exists():
            print(f"Error: log file not found: {args.auth_log}", file=sys.stderr)
            return 1
        with args.auth_log.open("r", encoding="utf-8", errors="replace") as fh:
            flagged_ips = summarize_failed_ssh(fh, alert_threshold=args.ssh_threshold)

    report = {
        "tcp_probes": [asdict(p) for p in probes],
        "disk": asdict(disk),
        "flagged_ssh_ips": flagged_ips,
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Disk [{disk.path}]: {disk.used_percent}% used ({disk.free_gb} GB free)")
        for p in probes:
            state = f"UP ({p.latency_ms} ms)" if p.reachable else f"DOWN ({p.error})"
            print(f"TCP  [{p.target}]: {state}")
        if args.auth_log:
            print(f"SSH  [threshold >= {args.ssh_threshold}]: {len(flagged_ips)} offending IP(s)")
            for ip, cnt in flagged_ips.items():
                print(f"  - {ip}: {cnt} failed attempts")

    has_down_probe = any(not p.reachable for p in probes)
    return 1 if has_down_probe else 0


if __name__ == "__main__":
    sys.exit(main())
