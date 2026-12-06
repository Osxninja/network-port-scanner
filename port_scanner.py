#!/usr/bin/env python3
"""
Basic Network Port Scanner & Service Banner Grabber
---------------------------------------------------
Cross-platform TCP port scanner with an nmap-inspired dashboard,
colorful banner, and live loading screen.
Standard library only. Runs on Mac, Windows, and Linux.

Educational use only. Scan systems you own or have written permission to test.
Unauthorized scanning is illegal in most places.
"""

import argparse
import csv
import ctypes
import ipaddress
import json
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Optional


# ---------------------------------------------------------------------------
# ANSI color palette
# ---------------------------------------------------------------------------
C_RESET   = "\033[0m"
C_BOLD    = "\033[1m"
C_DIM     = "\033[2m"
C_RED     = "\033[91m"
C_GREEN   = "\033[92m"
C_YELLOW  = "\033[93m"
C_BLUE    = "\033[94m"
C_MAGENTA = "\033[95m"
C_CYAN    = "\033[96m"
C_WHITE   = "\033[97m"

HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR  = "\033[?25h"
CLEAR_LINE   = "\033[K"

SPINNER = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

# Colorful ASCII banner
BANNER = f"""{C_MAGENTA}{C_BOLD}
  ██████╗ ███████╗██████╗ ██╗     ███████╗ ██████╗ ██████╗ ███╗   ███╗███████╗
  ██╔══██╗██╔════╝██╔══██╗██║     ██╔════╝██╔═══██╗██╔══██╗████╗ ████║██╔════╝
  ██████╔╝█████╗  ██████╔╝██║     █████╗  ██║   ██║██████╔╝██╔████╔██║███████╗
  ██╔═══╝ ██╔══╝  ██╔══██╗██║     ██╔══╝  ██║   ██║██╔═══╝ ██║╚██╔╝██║╚════██║
  ██║     ███████╗██████╔╝███████╗███████╗╚██████╔╝██║     ██║ ╚═╝ ██║███████║
  ╚═╝     ╚══════╝╚══════╝╚══════╝╚══════╝ ╚═════╝ ╚═╝     ╚═╝     ╚═╝╚══════╝
{C_RESET}{C_CYAN}{C_BOLD}        PORT SCANNER & BANNER GRABBER  |  stdlib only  |  Mac · Win · Linux{C_RESET}
{C_DIM}        Educational use only - scan systems you own or are authorized to test.{C_RESET}
"""

LOADING_FRAMES = [
    f"{C_CYAN}  [■□□□□□□□□□]  Loading scanner...{C_RESET}",
    f"{C_CYAN}  [■■□□□□□□□□]  Loading scanner...{C_RESET}",
    f"{C_CYAN}  [■■■□□□□□□□]  Loading scanner...{C_RESET}",
    f"{C_CYAN}  [■■■■□□□□□□]  Loading scanner...{C_RESET}",
    f"{C_CYAN}  [■■■■■□□□□□]  Loading scanner...{C_RESET}",
    f"{C_GREEN}  [■■■■■■□□□□]  Loading scanner...{C_RESET}",
    f"{C_GREEN}  [■■■■■■■□□□]  Loading scanner...{C_RESET}",
    f"{C_GREEN}  [■■■■■■■■□□]  Loading scanner...{C_RESET}",
    f"{C_GREEN}  [■■■■■■■■■□]  Loading scanner...{C_RESET}",
    f"{C_GREEN}  [■■■■■■■■■■]  Ready!{C_RESET}",
]


def enable_windows_ansi():
    if sys.platform != "win32":
        return
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        kernel32.GetConsoleMode(handle, ctypes.byref(mode))
        mode.value |= 0x0004
        kernel32.SetConsoleMode(handle, mode)
    except Exception:
        pass


def _force_utf8_output():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 69, 80, 110, 111, 123, 135, 139, 143, 161, 162,
    389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521, 3306, 3389, 5432,
    5900, 6379, 8080, 8443, 27017,
]

PRINT_LOCK = threading.Lock()
RESULT_LOCK = threading.Lock()


class ScanState:
    def __init__(self, total: int):
        self.total = total
        self.done = 0
        self.open_ports: List[Dict] = []
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.start_time = time.time()
        self.current_ip = ""
        self.current_port = 0

    def update(self, delta: int = 1, entry: Optional[Dict] = None,
               ip: str = "", port: int = 0):
        with self.lock:
            self.done += delta
            self.current_ip = ip
            self.current_port = port
            if entry is not None:
                self.open_ports.append(entry)

    def snapshot(self):
        with self.lock:
            return {
                "done": self.done,
                "total": self.total,
                "open": list(self.open_ports),
                "elapsed": time.time() - self.start_time,
                "ip": self.current_ip,
                "port": self.current_port,
            }


class LiveDashboard:
    """
    nmap-inspired single-line dashboard.
    Overwrites one line with \r — no screen clears, no scrollback flood.
    """
    def __init__(self, state: ScanState):
        self.state = state
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        sys.stdout.write(HIDE_CURSOR)
        sys.stdout.flush()
        self._thread.start()

    def stop(self):
        self.state.stop_event.set()
        self._thread.join(timeout=2)
        sys.stdout.write("\r" + " " * 100 + "\r")
        sys.stdout.write(SHOW_CURSOR)
        sys.stdout.flush()

    def _run(self):
        try:
            while not self.state.stop_event.is_set() or self.state.done < self.state.total:
                self._draw()
                time.sleep(0.15)
            self._draw(final=True)
            sys.stdout.write("\n")
            sys.stdout.flush()
        finally:
            sys.stdout.write(SHOW_CURSOR)
            sys.stdout.flush()

    def _draw(self, final: bool = False):
        s = self.state.snapshot()
        done = s["done"]
        total = s["total"]
        opens = len(s["open"])
        elapsed = s["elapsed"]

        pct = (done / total * 100) if total else 0
        bar_width = 30
        filled = int(bar_width * done // total) if total else 0
        bar = C_GREEN + "█" * filled + C_YELLOW + "░" * (bar_width - filled) + C_RESET

        spinner = SPINNER[int(elapsed * 8) % len(SPINNER)]
        rate = done / elapsed if elapsed > 0 else 0
        eta = (total - done) / rate if rate > 0 else 0
        ip_port = f"{s['ip']}:{s['port']}" if s["port"] else "—:—"

        status = "COMPLETE" if final else "SCANNING"

        line = (
            f"{C_MAGENTA}{spinner}{C_RESET} {C_BOLD}{status}{C_RESET}  "
            f"{bar} {pct:5.1f}%  "
            f"{C_WHITE}{done}{C_RESET}/{C_WHITE}{total}{C_RESET}  "
            f"{C_GREEN}{opens} open{C_RESET}  "
            f"{C_DIM}| {rate:.1f} conn/s{C_RESET}  "
            f"{C_DIM}| ETA {eta:5.1f}s{C_RESET}  "
            f"{C_DIM}| {ip_port}{C_RESET}"
        )
        sys.stdout.write("\r" + CLEAR_LINE + line)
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
                print(f"{C_RED}[!] Could not resolve '{t}': {e}{C_RESET}", file=sys.stderr)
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


def show_loading_screen():
    """Colorful loading animation before the scan starts."""
    sys.stdout.write(HIDE_CURSOR)
    sys.stdout.flush()
    try:
        for frame in LOADING_FRAMES:
            sys.stdout.write("\r" + CLEAR_LINE + frame)
            sys.stdout.flush()
            time.sleep(0.12)
        sys.stdout.write("\r" + " " * 60 + "\r")
        sys.stdout.flush()
    finally:
        sys.stdout.write(SHOW_CURSOR)
        sys.stdout.flush()


def print_nmap_header(targets: List[str], ports: List[int], timeout: float,
                      workers: int, grab: bool):
    """Print a colorful nmap-style scan header."""
    print(BANNER)
    print()
    print(C_CYAN + C_BOLD + "╭──────────────────────────────────────────────────────────────╮" + C_RESET)
    print(C_CYAN + C_BOLD + "│" + " SCAN INITIALIZED ".center(62) + "│" + C_RESET)
    print(C_CYAN + C_BOLD + "╰──────────────────────────────────────────────────────────────╯" + C_RESET)
    print()
    print(f"{C_WHITE}{C_BOLD}Targets    :{C_RESET} {', '.join(targets)}")
    print(f"{C_WHITE}{C_BOLD}Ports      :{C_RESET} {ports[0]}-{ports[-1]} ({len(ports)} ports)")
    print(f"{C_WHITE}{C_BOLD}Timeout    :{C_RESET} {timeout}s")
    print(f"{C_WHITE}{C_BOLD}Workers    :{C_RESET} {workers}")
    print(f"{C_WHITE}{C_BOLD}Banner grab:{C_RESET} {'on' if grab else 'off'}")
    print(f"{C_WHITE}{C_BOLD}Started    :{C_RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
    print()


def print_nmap_results(findings: List[Dict]):
    """Print a colorful nmap-style results table."""
    opens = [f for f in findings if f["state"] == "open"]
    total = len(findings)
    hosts = len(set(f["ip"] for f in findings))
    ports_scanned = len(set(f["port"] for f in findings))

    print()
    print(C_CYAN + C_BOLD + "╭──────────────────────────────────────────────────────────────╮" + C_RESET)
    print(C_CYAN + C_BOLD + "│" + " SCAN COMPLETE ".center(62) + "│" + C_RESET)
    print(C_CYAN + C_BOLD + "╰──────────────────────────────────────────────────────────────╯" + C_RESET)
    print()
    print(f"{C_WHITE}{C_BOLD}Hosts scanned :{C_RESET} {hosts}")
    print(f"{C_WHITE}{C_BOLD}Ports scanned :{C_RESET} {ports_scanned}")
    print(f"{C_WHITE}{C_BOLD}Total checks  :{C_RESET} {total}")
    print(f"{C_WHITE}{C_BOLD}Open ports    :{C_RESET} {C_GREEN}{len(opens)}{C_RESET}")
    print(f"{C_WHITE}{C_BOLD}Closed/filtered:{C_RESET} {C_RED}{total - len(opens)}{C_RESET}")
    print()

    if opens:
        print(C_MAGENTA + C_BOLD + " OPEN PORTS " + C_RESET)
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
        print(f"{C_CYAN}{'HOST':<16} {'PORT':<6} {'STATE':<7} SERVICE / BANNER{C_RESET}")
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
        for o in opens:
            banner = o["banner"][:42] if o["banner"] else "unknown"
            print(
                f"{C_GREEN}{o['ip']:<16}{C_RESET} "
                f"{C_GREEN}{o['port']:<6}{C_RESET} "
                f"{C_GREEN}open{C_RESET:<7} {banner}"
            )
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
    else:
        print(f" {C_YELLOW}No open ports found.{C_RESET}")
    print()
    print(C_DIM + "Scan finished. " + C_RESET + C_WHITE +
          "Only scan systems you own or are authorized to test." + C_RESET)
    print()


def run_scan(targets: List[str], ports: List[int], timeout: float,
             workers: int, grab: bool, verbose: bool,
             use_dashboard: bool = False) -> List[Dict]:
    ips = expand_targets(targets)
    total = len(ips) * len(ports)
    findings: List[Dict] = []

    state = ScanState(total)
    dashboard = None
    if use_dashboard:
        show_loading_screen()
        dashboard = LiveDashboard(state)
        dashboard.start()

    def worker(ip: str, port: int):
        res = scan_port(ip, port, timeout, grab)
        with RESULT_LOCK:
            findings.append(res)

        if res["state"] == "open":
            entry = {"ip": ip, "port": port, "banner": res["banner"]}
            state.update(1, entry, ip, port)
            if dashboard is None:
                with PRINT_LOCK:
                    tag = res["banner"] if res["banner"] else ""
                    print(f"{C_GREEN}[open]{C_RESET} {ip}:{port} {tag}".strip())
        else:
            state.update(1, None, ip, port)
            if dashboard is None and verbose:
                with PRINT_LOCK:
                    print(f"{C_RED}[closed]{C_RESET} {ip}:{port}")

    tasks = [(ip, p) for ip in ips for p in ports]
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(worker, ip, p) for ip, p in tasks]
            for _ in as_completed(futures):
                pass
    except KeyboardInterrupt:
        print(f"\n{C_RED}[!] Scan interrupted by user.{C_RESET}")
        if dashboard is not None:
            dashboard.stop()
        sys.exit(130)

    if dashboard is not None:
        dashboard.stop()

    open_count = sum(1 for f in findings if f["state"] == "open")
    print(f"{C_GREEN}[*] Scan complete. Open ports found: {open_count}{C_RESET}")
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
    print(f"{C_GREEN}[*] Results written to {path}{C_RESET}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="TCP port scanner with banner grabbing and nmap-style dashboard (Mac, Windows, Linux).",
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
                   help="Show nmap-style live dashboard while scanning")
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
                print(f"{C_RED}[!] Could not read target file {t[1:]}: {e}{C_RESET}", file=sys.stderr)
                return []
        else:
            targets.append(t)
    return targets


def main(argv=None) -> int:
    enable_windows_ansi()
    _force_utf8_output()
    parser = build_parser()
    args = parser.parse_args(argv)

    targets = collect_targets(args.targets)
    if not targets:
        print(f"{C_RED}[!] No valid targets provided.{C_RESET}", file=sys.stderr)
        return 1

    try:
        ports = parse_ports(args.ports, args.top)
    except ValueError as e:
        print(f"{C_RED}[!] Invalid port specification: {e}{C_RESET}", file=sys.stderr)
        return 1

    print_nmap_header(targets, ports, args.timeout, args.workers,
                      grab=not args.no_banner)

    findings = run_scan(
        targets, ports, args.timeout, args.workers,
        grab=not args.no_banner, verbose=args.verbose,
        use_dashboard=args.dashboard,
    )

    print_nmap_results(findings)
    export_results(findings, args.out, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
