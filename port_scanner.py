#!/usr/bin/env python3
"""
Basic Network Port Scanner & Service Banner Grabber
---------------------------------------------------
Cross-platform TCP port scanner with a live terminal dashboard.
Standard library only. Runs on Windows and Linux.

Educational use only. Scan systems you own or have written permission to test.
Unauthorized scanning is illegal in most places.
"""

import argparse
import csv
import ipaddress
import json
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Optional


COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 69, 80, 110, 111, 123, 135, 139, 143, 161, 162,
    389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521, 3306, 3389, 5432,
    5900, 6379, 8080, 8443, 27017,
]

PRINT_LOCK = threading.Lock()
RESULT_LOCK = threading.Lock()

# ANSI codes for the live dashboard (work on modern Windows Terminal and Linux)
CLEAR = "\033[2J\033[H"
HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR = "\033[?25h"


class LiveDashboard:
    """Live-updating terminal dashboard drawn with ANSI escape codes."""

    def __init__(self, total: int):
        self.total = total
        self.done = 0
        self.open_ports: List[Dict] = []
        self.lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.start_time = time.time()

    def start(self):
        self._thread.start()

    def update(self, delta: int = 1, entry: Optional[Dict] = None):
        with self.lock:
            self.done += delta
            if entry is not None:
                self.open_ports.append(entry)

    def stop(self):
        self._stop_event.set()
        self._thread.join(timeout=2)
        sys.stdout.write(SHOW_CURSOR)
        sys.stdout.write("\n")
        sys.stdout.flush()

    def _run(self):
        sys.stdout.write(HIDE_CURSOR)
        sys.stdout.flush()
        try:
            while not self._stop_event.is_set() or self.done < self.total:
                self._draw()
                time.sleep(0.4)
            self._draw(final=True)
        finally:
            sys.stdout.write(SHOW_CURSOR)
            sys.stdout.flush()

    def _draw(self, final: bool = False):
        with self.lock:
            done = self.done
            total = self.total
            opens = list(self.open_ports)

        elapsed = time.time() - self.start_time
        pct = (done / total * 100) if total else 0
        bar_width = 34
        filled = int(bar_width * done // total) if total else 0
        bar = "#" * filled + "-" * (bar_width - filled)

        lines = [
            "PORT SCANNER - LIVE DASHBOARD",
            "=" * 50,
            f"Progress : [{bar}] {pct:5.1f}%  ({done}/{total})",
            f"Open     : {len(opens)}",
            f"Elapsed  : {elapsed:6.1f}s",
            "-" * 50,
        ]
        if opens:
            lines.append(f"{'IP':<16} {'PORT':<6} BANNER")
            lines.append("-" * 50)
            for o in opens[-18:]:
                banner = o["banner"][:42] if o["banner"] else ""
                lines.append(f"{o['ip']:<16} {o['port']:<6} {banner}")
        else:
            lines.append("Scanning... (no open ports yet)")
        lines.append("-" * 50)
        lines.append("Scan complete." if final else "Ctrl+C to stop")

        sys.stdout.write(CLEAR + "\n".join(lines))
        sys.stdout.flush()


def parse_ports(ports_arg: Optional[str], top: bool) -> List[int]:
    ports = set()
    if top:
        ports.update(COMMON_PORTS)
    if ports_arg:
        for chunk in ports_arg.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "-" in chunk:
                start_s, end_s = chunk.split("-", 1)
                start, end = int(start_s), int(end_s)
                if not (1 <= start <= 65535) or not (1 <= end <= 65535):
                    raise ValueError(f"Port range out of bounds: {chunk}")
                if start > end:
                    start, end = end, start
                ports.update(range(start, end + 1))
            else:
                p = int(chunk)
                if not (1 <= p <= 65535):
                    raise ValueError(f"Port out of bounds: {p}")
                ports.add(p)
    if not ports:
        ports = set(COMMON_PORTS)
    return sorted(ports)


def expand_targets(targets: List[str]) -> List[str]:
    ips = []
    for t in targets:
        t = t.strip()
        if not t:
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
            ips.extend(str(ip) for ip in net.hosts())
        except ValueError:
            try:
                ip = socket.gethostbyname(t)
                ips.append(ip)
            except socket.gaierror as e:
                print(f"[!] Could not resolve '{t}': {e}", file=sys.stderr)
    seen = set()
    out = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def grab_banner(sock: socket.socket, timeout: float) -> str:
    try:
        sock.settimeout(timeout)
        data = sock.recv(1024)
        if data:
            text = data.decode("utf-8", errors="replace").strip()
            return text.replace("\r\n", " | ").replace("\n", " | ").replace("\r", " | ")
    except socket.timeout:
        pass
    except Exception:
        pass
    return ""


def scan_port(ip: str, port: int, timeout: float, grab: bool) -> Dict:
    result = {
        "ip": ip,
        "port": port,
        "state": "closed",
        "banner": "",
        "error": "",
    }
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            err = s.connect_ex((ip, port))
            if err == 0:
                result["state"] = "open"
                if grab:
                    result["banner"] = grab_banner(s, timeout)
    except Exception as e:
        result["state"] = "error"
        result["error"] = str(e)
    return result


def run_scan(targets: List[str], ports: List[int], timeout: float,
             workers: int, grab: bool, verbose: bool,
             use_dashboard: bool = False) -> List[Dict]:
    ips = expand_targets(targets)
    total = len(ips) * len(ports)
    findings: List[Dict] = []

    dashboard = None
    if use_dashboard:
        dashboard = LiveDashboard(total)
        dashboard.start()

    def worker(ip: str, port: int):
        res = scan_port(ip, port, timeout, grab)
        with RESULT_LOCK:
            findings.append(res)

        if res["state"] == "open":
            entry = {"ip": ip, "port": port, "banner": res["banner"]}
            if dashboard is not None:
                dashboard.update(1, entry)
            else:
                with PRINT_LOCK:
                    tag = res["banner"] if res["banner"] else ""
                    print(f"[{res['state'].upper()}] {ip}:{port} {tag}".strip())
        else:
            if dashboard is not None:
                dashboard.update(1, None)
            elif verbose:
                with PRINT_LOCK:
                    print(f"[closed] {ip}:{port}")

    tasks = [(ip, p) for ip in ips for p in ports]
    print(f"[*] Targets : {len(ips)} host(s)")
    print(f"[*] Ports   : {len(ports)}")
    print(f"[*] Workers : {workers}")
    print(f"[*] Timeout : {timeout}s")
    print(f"[*] Total   : {total} connect checks")
    print(f"[*] Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    if use_dashboard:
        print("[*] Dashboard mode: live terminal view enabled")
    print("-" * 60)

    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(worker, ip, p) for ip, p in tasks]
            for _ in as_completed(futures):
                pass
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        if dashboard is not None:
            dashboard.stop()
        sys.exit(130)

    if dashboard is not None:
        dashboard.stop()

    print("-" * 60)
    open_count = sum(1 for f in findings if f["state"] == "open")
    print(f"[*] Scan complete. Open ports found: {open_count}")
    return findings


def export_results(findings: List[Dict], fmt: Optional[str], path: Optional[str]):
    if not path or not fmt:
        return
    data = [f for f in findings if f["state"] == "open"] if fmt == "open" else findings
    if fmt == "json":
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    elif fmt == "csv":
        with open(path, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(
                fh, fieldnames=["ip", "port", "state", "banner", "error"]
            )
            writer.writeheader()
            writer.writerows(data)
    print(f"[*] Results written to {path}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Basic TCP port scanner with banner grabbing and a live dashboard (Windows + Linux).",
        epilog=(
            "Examples:\n"
            "  python port_scanner.py 127.0.0.1\n"
            "  python port_scanner.py 192.168.1.10 --ports 20-100 --timeout 2 --workers 100\n"
            "  python port_scanner.py 127.0.0.1 --dashboard\n"
            "  python port_scanner.py 10.0.0.0/24 --top --out csv -o results.csv\n"
            "  python port_scanner.py @targets.txt --ports 22,80,443,3389 --out json -o out.json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("targets", nargs="+",
                   help="Target IP, hostname, CIDR, or @file (one target per line)")
    p.add_argument("--ports", default=None,
                   help="Ports: '22,80,443' or '1-1024' or '20-25,80,443' (default: common ports)")
    p.add_argument("--top", action="store_true",
                   help="Scan the common-port list (default when --ports is omitted)")
    p.add_argument("--timeout", type=float, default=1.5,
                   help="Socket timeout in seconds (default: 1.5)")
    p.add_argument("--workers", type=int, default=100,
                   help="Max concurrent threads (default: 100)")
    p.add_argument("--no-banner", action="store_true",
                   help="Skip banner grabbing (faster, fewer detections)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Show closed ports too (noisy)")
    p.add_argument("--dashboard", action="store_true",
                   help="Show a live terminal dashboard while scanning")
    p.add_argument("--out", choices=["json", "csv", "open"], default=None,
                   help="Export format: json, csv, or open (open ports only)")
    p.add_argument("-o", "--output", default=None, help="Output file path")
    return p


def collect_targets(raw_targets: List[str]) -> List[str]:
    targets = []
    for t in raw_targets:
        if t.startswith("@") and len(t) > 1:
            try:
                with open(t[1:], "r", encoding="utf-8") as fh:
                    targets.extend(
                        line.strip() for line in fh
                        if line.strip() and not line.startswith("#")
                    )
            except OSError as e:
                print(f"[!] Could not read target file {t[1:]}: {e}", file=sys.stderr)
                return []
        else:
            targets.append(t)
    return targets


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    targets = collect_targets(args.targets)
    if not targets:
        print("[!] No valid targets provided.", file=sys.stderr)
        return 1

    try:
        ports = parse_ports(args.ports, args.top)
    except ValueError as e:
        print(f"[!] Invalid port specification: {e}", file=sys.stderr)
        return 1

    print("=" * 60)
    print(" BASIC NETWORK PORT SCANNER & BANNER GRABBER")
    print(" Cross-platform (Windows / Linux)  |  stdlib only")
    print("=" * 60)
    print("[!] Educational use only - scan systems you own or are authorized to test.\n")

    findings = run_scan(
        targets, ports, args.timeout, args.workers,
        grab=not args.no_banner, verbose=args.verbose,
        use_dashboard=args.dashboard,
    )
    export_results(findings, args.out, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
