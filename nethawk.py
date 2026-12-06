#!/usr/bin/env python3
"""
NetHawk - Network Scanner & Directory Enumerator
================================================
One tool, two features:

  1. NETWORK SCANNING   (Nmap-style TCP port scan + banner grab)
  2. DIRECTORY ENUMERATION (Gobuster-style hidden directory/file brute-force)

Cross-platform: Mac, Windows, Linux. Python standard library only.
Works without root/admin privileges (TCP connect scan).

NOTE ON NMAP "API": There is no public Nmap API service. Nmap is a local
binary. NetHawk replicates Nmap's flags and output format locally instead of
calling a non-existent web API.

Educational use only. Scan systems you own or have written permission to test.
Unauthorized scanning is illegal in most places.
"""

import argparse
import csv
import ctypes
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Optional, Set
from urllib.parse import urljoin, urlparse
import urllib.request
import urllib.error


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

# ---------------------------------------------------------------------------
# Colorful ASCII banner
# ---------------------------------------------------------------------------
BANNER = f"""{C_MAGENTA}{C_BOLD}
  ██████╗ ███████╗██████╗ ██╗     ███████╗ ██████╗ ██████╗ ███╗   ███╗███████╗
  ██╔══██╗██╔════╝██╔══██╗██║     ██╔════╝██╔═══██╗██╔══██╗████╗ ████║██╔════╝
  ██████╔╝█████╗  ██████╔╝██║     █████╗  ██║   ██║██████╔╝██╔████╔██║███████╗
  ██╔═══╝ ██╔══╝  ██╔══██╗██║     ██╔══╝  ██║   ██║██╔═══╝ ██║╚██╔╝██║╚════██║
  ██║     ███████╗██████╗███████╗███████╗╚██████╔╝██║     ██║ ╚═╝ ██║███████║
  ╚═╝     ╚══════╝╚══════╝╚══════╝╚══════╝ ╚═════╝ ╚═╝     ╚═╝╚══════╝
{C_RESET}{C_CYAN}{C_BOLD}        NETHAWK  |  NETWORK SCANNER & DIRECTORY ENUMERATOR{C_RESET}
{C_CYAN}{C_BOLD}        stdlib only  |  Mac · Win · Linux  |  no root required{C_RESET}
{C_DIM}        Educational use only - scan systems you own or are authorized to test.{C_RESET}
"""

LOADING_FRAMES = [
    f"{C_CYAN}  [■□□□□□□□□□]  Initializing NetHawk...{C_RESET}",
    f"{C_CYAN}  [■■□□□□□□□□]  Initializing NetHawk...{C_RESET}",
    f"{C_CYAN}  [■■■□□□□□□□]  Initializing NetHawk...{C_RESET}",
    f"{C_CYAN}  [■■■■□□□□□□]  Initializing NetHawk...{C_RESET}",
    f"{C_CYAN}  [■■■■■□□□□□]  Initializing NetHawk...{C_RESET}",
    f"{C_GREEN}  [■■■■■■□□□□]  Initializing NetHawk...{C_RESET}",
    f"{C_GREEN}  [■■■■■■■□□□]  Initializing NetHawk...{C_RESET}",
    f"{C_GREEN}  [■■■■■■■■□□]  Initializing NetHawk...{C_RESET}",
    f"{C_GREEN}  [■■■■■■■■■□]  Initializing NetHawk...{C_RESET}",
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


# ---------------------------------------------------------------------------
# Nmap-style timing templates (-T0 to -T5)
# ---------------------------------------------------------------------------
TIMING_TEMPLATES = {
    "T0": {"timeout": 10.0,  "workers": 10,  "name": "Paranoid"},
    "T1": {"timeout": 5.0,   "workers": 25,  "name": "Sneaky"},
    "T2": {"timeout": 2.0,   "workers": 50,  "name": "Polite"},
    "T3": {"timeout": 1.0,   "workers": 100, "name": "Normal"},
    "T4": {"timeout": 0.5,   "workers": 200, "name": "Aggressive"},
    "T5": {"timeout": 0.25,  "workers": 300, "name": "Insane"},
}


# ---------------------------------------------------------------------------
# Common ports (nmap top-1000 subset, most relevant)
# ---------------------------------------------------------------------------
COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 69, 80, 110, 111, 123, 135, 139, 143, 161, 162,
    389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521, 3306, 3389, 5432,
    5900, 6379, 8080, 8443, 27017,
]

# Default wordlist for directory enumeration (gobuster-style)
DEFAULT_WORDLIST = [
    "admin", "administrator", "login", "wp-admin", "wp-login", "dashboard",
    "config", "config.php", "backup", "bak", "old", "test", "dev", "staging",
    "api", "v1", "v2", "api/v1", "api/v2", "graphql", "robots.txt", "sitemap.xml",
    ".git", ".svn", ".env", ".htaccess", ".htpasswd", "phpinfo.php", "info.php",
    "server-status", "manager", "console", "shell", "cmd", "exec", "upload",
    "uploads", "files", "file", "images", "img", "css", "js", "assets",
    "static", "media", "download", "downloads", "doc", "docs", "readme",
    "readme.txt", "changelog", "license", "install", "setup", "config.bak",
    "web.config", "crossdomain.xml", "clientaccesspolicy.xml",
]

PRINT_LOCK = threading.Lock()
RESULT_LOCK = threading.Lock()


# ===========================================================================
# SHARED STATE & DASHBOARD (Nmap-inspired, single line)
# ===========================================================================
class ScanState:
    def __init__(self, total: int):
        self.total = total
        self.done = 0
        self.findings: List[Dict] = []
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.start_time = time.time()
        self.current_target = ""

    def update(self, delta: int = 1, entry: Optional[Dict] = None,
               target: str = ""):
        with self.lock:
            self.done += delta
            self.current_target = target
            if entry is not None:
                self.findings.append(entry)

    def snapshot(self):
        with self.lock:
            return {
                "done": self.done,
                "total": self.total,
                "findings": list(self.findings),
                "elapsed": time.time() - self.start_time,
                "target": self.current_target,
            }


class LiveDashboard:
    """Nmap-inspired single-line dashboard. Overwrites one line with \\r."""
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
        sys.stdout.write("\r" + " " * 110 + "\r")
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
        findings = s["findings"]
        opens = sum(1 for f in findings if f.get("state") == "open")
        hits = sum(1 for f in findings if f.get("state") == "found")
        elapsed = s["elapsed"]

        pct = (done / total * 100) if total else 0
        bar_width = 30
        filled = int(bar_width * done // total) if total else 0
        bar = C_GREEN + "█" * filled + C_YELLOW + "░" * (bar_width - filled) + C_RESET

        spinner = SPINNER[int(elapsed * 8) % len(SPINNER)]
        rate = done / elapsed if elapsed > 0 else 0
        eta = (total - done) / rate if rate > 0 else 0
        target = s["target"] if s["target"] else "—:—"
        status = "COMPLETE" if final else "SCANNING"

        line = (
            f"{C_MAGENTA}{spinner}{C_RESET} {C_BOLD}{status}{C_RESET}  "
            f"{bar} {pct:5.1f}%  "
            f"{C_WHITE}{done}{C_RESET}/{C_WHITE}{total}{C_RESET}  "
            f"{C_GREEN}{opens if opens else hits} hits{C_RESET}  "
            f"{C_DIM}| {rate:.1f} conn/s{C_RESET}  "
            f"{C_DIM}| ETA {eta:5.1f}s{C_RESET}  "
            f"{C_DIM}| {target}{C_RESET}"
        )
        sys.stdout.write("\r" + CLEAR_LINE + line)
        sys.stdout.flush()


# ===========================================================================
# LOADING SCREEN
# ===========================================================================
def show_loading_screen():
    sys.stdout.write(HIDE_CURSOR)
    sys.stdout.flush()
    try:
        for frame in LOADING_FRAMES:
            sys.stdout.write("\r" + CLEAR_LINE + frame)
            sys.stdout.flush()
            time.sleep(0.1)
        sys.stdout.write("\r" + " " * 60 + "\r")
        sys.stdout.flush()
    finally:
        sys.stdout.write(SHOW_CURSOR)
        sys.stdout.flush()


# ===========================================================================
# PORT PARSING & TARGET EXPANSION
# ===========================================================================
def parse_ports(ports_arg: Optional[str], top_ports: bool, all_ports: bool,
                fast: bool) -> List[int]:
    ports = set()
    if fast:
        ports.update(COMMON_PORTS[:100])
    elif top_ports:
        ports.update(COMMON_PORTS)
    elif all_ports:
        ports.update(range(1, 65536))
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


# ===========================================================================
# NETWORK SCANNING (Nmap-style)
# ===========================================================================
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
        "service": "",
    }
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            err = s.connect_ex((ip, port))
            if err == 0:
                result["state"] = "open"
                if grab:
                    result["banner"] = grab_banner(s, timeout)
                    result["service"] = detect_service(port, result["banner"])
    except Exception as e:
        result["state"] = "error"
        result["error"] = str(e)
    return result


def detect_service(port: int, banner: str) -> str:
    """Nmap-like service name detection from port + banner."""
    common = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
        80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
        143: "imap", 161: "snmp", 443: "https", 445: "microsoft-ds", 465: "smtps",
        587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
        1433: "ms-sql-s", 1521: "oracle", 3306: "mysql", 3389: "ms-wbt-server",
        5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy",
        8443: "https-alt", 27017: "mongodb",
    }
    if port in common:
        return common[port]
    if banner:
        bl = banner.lower()
        if "ssh" in bl: return "ssh"
        if "http" in bl: return "http"
        if "ftp" in bl: return "ftp"
        if "smtp" in bl: return "smtp"
        if "mysql" in bl: return "mysql"
        if "postgres" in bl: return "postgresql"
        if "redis" in bl: return "redis"
    return "unknown"


def run_network_scan(targets: List[str], ports: List[int], timeout: float,
                     workers: int, grab: bool, verbose: bool,
                     open_only: bool, use_dashboard: bool) -> List[Dict]:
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
            entry = {
                "ip": ip, "port": port, "banner": res["banner"],
                "state": "open", "service": res["service"],
            }
            state.update(1, entry, f"{ip}:{port}")
            if dashboard is None:
                if not open_only or res["state"] == "open":
                    with PRINT_LOCK:
                        tag = res["banner"] if res["banner"] else ""
                        print(f"{C_GREEN}[open]{C_RESET} {ip}:{port} {tag}".strip())
        else:
            state.update(1, None, f"{ip}:{port}")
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


def print_nmap_network_header(targets: List[str], ports: List[int],
                              timeout: float, workers: int,
                              timing_name: str, grab: bool):
    print(BANNER)
    print()
    print(C_CYAN + C_BOLD + "╭──────────────────────────────────────────────────────────────╮" + C_RESET)
    print(C_CYAN + C_BOLD + "│" + " NETHAWK NETWORK SCAN INITIALIZED ".center(58) + "│" + C_RESET)
    print(C_CYAN + C_BOLD + "╰──────────────────────────────────────────────────────────────╯" + C_RESET)
    print()
    print(f"{C_WHITE}{C_BOLD}Targets    :{C_RESET} {', '.join(targets)}")
    print(f"{C_WHITE}{C_BOLD}Ports      :{C_RESET} {ports[0]}-{ports[-1]} ({len(ports)} ports)")
    print(f"{C_WHITE}{C_BOLD}Timeout    :{C_RESET} {timeout}s")
    print(f"{C_WHITE}{C_BOLD}Workers    :{C_RESET} {workers}  ({timing_name})")
    print(f"{C_WHITE}{C_BOLD}Banner grab:{C_RESET} {'on' if grab else 'off'}")
    print(f"{C_WHITE}{C_BOLD}Started    :{C_RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
    print()


def print_nmap_network_results(findings: List[Dict], open_only: bool):
    opens = [f for f in findings if f["state"] == "open"]
    total = len(findings)
    hosts = len(set(f["ip"] for f in findings))

    if open_only:
        opens = [f for f in findings if f["state"] == "open"]
        findings = opens
        total = len(opens)

    print()
    print(C_CYAN + C_BOLD + "╭──────────────────────────────────────────────────────────────╮" + C_RESET)
    print(C_CYAN + C_BOLD + "│" + " NETHAWK SCAN REPORT ".center(60) + "│" + C_RESET)
    print(C_CYAN + C_BOLD + "╰──────────────────────────────────────────────────────────────╯" + C_RESET)
    print()
    print(f"{C_WHITE}{C_BOLD}Hosts scanned :{C_RESET} {hosts}")
    print(f"{C_WHITE}{C_BOLD}Open ports    :{C_RESET} {C_GREEN}{len(opens)}{C_RESET}")
    print(f"{C_WHITE}{C_BOLD}Closed/filtered:{C_RESET} {C_RED}{total - len(opens)}{C_RESET}")
    print()

    if opens:
        print(C_MAGENTA + C_BOLD + " PORT     STATE SERVICE    VERSION/BANNER" + C_RESET)
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
        for o in opens:
            banner = o["banner"][:38] if o["banner"] else "unknown"
            print(
                f"{C_GREEN}{o['port']:<6}{C_RESET} "
                f"{C_GREEN}open{C_RESET}    "
                f"{C_GREEN}{o['service']:<10}{C_RESET} "
                f"{banner}"
            )
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
    else:
        print(f" {C_YELLOW}No open ports found.{C_RESET}")
    print()
    print(C_DIM + "Scan finished. " + C_RESET + C_WHITE +
          "Only scan systems you own or are authorized to test." + C_RESET)
    print()


# ===========================================================================
# DIRECTORY ENUMERATION (Gobuster-style)
# ===========================================================================
def load_wordlist(path: str) -> List[str]:
    if not path or not os.path.isfile(path):
        print(f"{C_YELLOW}[!] Wordlist not found or not specified. Using built-in list.{C_RESET}")
        return list(DEFAULT_WORDLIST)
    words = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            w = line.strip()
            if w and not w.startswith("#"):
                words.append(w)
    if not words:
        return list(DEFAULT_WORDLIST)
    return words


def build_targets(base_url: str, words: List[str], extensions: Optional[str],
                  recursive: bool, max_depth: int) -> List[str]:
    targets = []
    parsed = urlparse(base_url)
    if not parsed.scheme:
        base_url = "http://" + base_url
    if not base_url.endswith("/"):
        base_url += "/"

    ext_list = [e.strip() if e.startswith(".") else "." + e.strip()
                for e in extensions.split(",")] if extensions else []

    level_words = list(words)
    for depth in range(max_depth + 1):
        for w in level_words:
            path = w if w.startswith("/") else "/" + w
            targets.append(base_url + path)
            for ext in ext_list:
                targets.append(base_url + path + ext)
        if recursive and depth < max_depth:
            next_level = [w.rstrip("/") + "/" + w2
                          for w in level_words for w2 in words[:30]]
            level_words = next_level
    return targets


def check_directory(url: str, timeout: float, match_codes: Set[int],
                    filter_codes: Set[int], user_agent: str) -> Optional[Dict]:
    req = urllib.request.Request(url, headers={"User-Agent": user_agent})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.getcode()
            size = resp.headers.get("Content-Length", "unknown")
    except urllib.error.HTTPError as e:
        code = e.code
        size = "unknown"
    except urllib.error.URLError:
        return None
    except Exception:
        return None

    if filter_codes and code in filter_codes:
        return None
    if match_codes and code not in match_codes:
        return None

    return {"url": url, "status": code, "size": size, "state": "found"}


def run_directory_scan(url: str, wordlist_path: str, extensions: Optional[str],
                       threads: int, timeout: float, match_codes: Set[int],
                       filter_codes: Set[int], user_agent: str,
                       recursive: bool, max_depth: int,
                       use_dashboard: bool) -> List[Dict]:
    words = load_wordlist(wordlist_path)
    targets = build_targets(url, words, extensions, recursive, max_depth)
    total = len(targets)
    findings: List[Dict] = []

    state = ScanState(total)
    dashboard = None
    if use_dashboard:
        show_loading_screen()
        dashboard = LiveDashboard(state)
        dashboard.start()

    def worker(target_url: str):
        res = check_directory(target_url, timeout, match_codes,
                              filter_codes, user_agent)
        with RESULT_LOCK:
            if res is not None:
                findings.append(res)
                state.update(1, res, target_url)
            else:
                state.update(1, None, target_url)

    try:
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = [ex.submit(worker, t) for t in targets]
            for _ in as_completed(futures):
                pass
    except KeyboardInterrupt:
        print(f"\n{C_RED}[!] Scan interrupted by user.{C_RESET}")
        if dashboard is not None:
            dashboard.stop()
        sys.exit(130)

    if dashboard is not None:
        dashboard.stop()

    print(f"{C_GREEN}[*] Directory scan complete. Found: {len(findings)}{C_RESET}")
    return findings


def print_gobuster_results(findings: List[Dict]):
    print()
    print(C_CYAN + C_BOLD + "╭──────────────────────────────────────────────────────────────╮" + C_RESET)
    print(C_CYAN + C_BOLD + "│" + " NETHAWK DIRECTORY RESULTS ".center(58) + "│" + C_RESET)
    print(C_CYAN + C_BOLD + "╰──────────────────────────────────────────────────────────────╯" + C_RESET)
    print()
    print(f"{C_WHITE}{C_BOLD}Total found :{C_RESET} {C_GREEN}{len(findings)}{C_RESET}")
    print()

    if findings:
        print(C_MAGENTA + C_BOLD + " STATUS   SIZE   URL" + C_RESET)
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
        for f in findings:
            code_color = C_GREEN if f["status"] in (200, 301, 302) else C_YELLOW
            print(
                f"{code_color}{f['status']:<8}{C_RESET} "
                f"{C_DIM}{f['size']:<8}{C_RESET} "
                f"{C_GREEN}{f['url']}{C_RESET}"
            )
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)
    else:
        print(f" {C_YELLOW}No directories/files found.{C_RESET}")
    print()


# ===========================================================================
# EXPORT (Nmap-style formats: -oN, -oJ, -oX)
# ===========================================================================
def export_results(findings: List[Dict], fmt: Optional[str], path: Optional[str]):
    if not path or not fmt:
        return
    if fmt == "json":
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(findings, fh, indent=2)
    elif fmt == "csv":
        if not findings:
            return
        keys = findings[0].keys()
        with open(path, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(keys))
            writer.writeheader()
            writer.writerows(findings)
    elif fmt == "txt":
        with open(path, "w", encoding="utf-8") as fh:
            for f in findings:
                fh.write(str(f) + "\n")
    print(f"{C_GREEN}[*] Results written to {path}{C_RESET}")


# ===========================================================================
# CLI (Nmap + Gobuster flags)
# ===========================================================================
class NetHawkParser(argparse.ArgumentParser):
    """ArgumentParser that shows the NetHawk banner with --help."""

    def format_help(self):
        help_text = super().format_help()
        return BANNER + "\n" + help_text


def build_parser() -> argparse.ArgumentParser:
    p = NetHawkParser(
        prog="nethawk",
        description=(
            "NetHawk - Network Scanner & Directory Enumerator\n"
            "Nmap-style network scanning + Gobuster-style directory enumeration.\n"
            "One tool, two features. Cross-platform, stdlib only, no root required."
        ),
        epilog=(
            "NETWORK MODE (nmap-style):\n"
            "  python nethawk.py net 192.168.1.10 -p 20-100 -T4 --dashboard\n"
            "  python nethawk.py net 10.0.0.0/24 --top-ports -oN results.txt\n"
            "  python nethawk.py net scanme.nmap.org -p 22,80,443,3389 --no-banner\n"
            "  python nethawk.py net @targets.txt -p- -oJ results.json\n\n"
            "DIRECTORY MODE (gobuster-style):\n"
            "  python nethawk.py dir -u http://example.com -w wordlist.txt -t 50\n"
            "  python nethawk.py dir -u http://example.com -w common.txt -x php,html,txt -mc 200,301,302,403\n"
            "  python nethawk.py dir -u http://example.com -w dirs.txt --recursive --depth 2 -o found.txt\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    sub = p.add_subparsers(dest="mode", help="Scan mode")

    # ---- NETWORK MODE (nmap flags) ----
    net_p = sub.add_parser("net", help="Network port scanning (nmap-style)")
    net_p.add_argument("targets", nargs="+", help="Target IP, hostname, CIDR, or @file")
    net_p.add_argument("-p", "--ports", default=None,
                       help="Ports: '22,80,443' or '1-1024' or '20-25,80'")
    net_p.add_argument("--top-ports", action="store_true",
                       help="Scan common ports (default when -p omitted)")
    net_p.add_argument("-p-", "--all-ports", action="store_true",
                       help="Scan all 65535 ports")
    net_p.add_argument("-F", "--fast", action="store_true",
                       help="Fast scan - top 100 ports only")
    net_p.add_argument("-sT", action="store_true", default=True,
                       help="TCP connect scan (default, no root required)")
    net_p.add_argument("-sS", action="store_true",
                       help="SYN stealth scan (needs root; falls back to -sT)")
    net_p.add_argument("-Pn", action="store_true",
                       help="Skip host discovery (treat all hosts as up)")
    net_p.add_argument("-sV", action="store_true",
                       help="Service/version detection (banner grab)")
    net_p.add_argument("-O", action="store_true",
                       help="OS detection (not available without raw sockets)")
    net_p.add_argument("-A", action="store_true",
                       help="Aggressive scan (enables -sV and script scan)")
    net_p.add_argument("-T", "--timing", default="T3",
                       choices=["T0", "T1", "T2", "T3", "T4", "T5"],
                       help="Timing template (default: T3)")
    net_p.add_argument("--timeout", type=float, default=None,
                       help="Socket timeout in seconds (overrides -T)")
    net_p.add_argument("--workers", type=int, default=None,
                       help="Max concurrent threads (overrides -T)")
    net_p.add_argument("--no-banner", action="store_true",
                       help="Skip banner grabbing")
    net_p.add_argument("--open", action="store_true",
                       help="Show only open ports")
    net_p.add_argument("-v", "--verbose", action="store_true",
                       help="Show closed ports too (noisy)")
    net_p.add_argument("--dashboard", action="store_true",
                       help="Show live dashboard")
    net_p.add_argument("-oN", dest="output_normal", default=None,
                       help="Normal output file")
    net_p.add_argument("-oJ", dest="output_json", default=None,
                       help="JSON output file")
    net_p.add_argument("-oX", dest="output_xml", default=None,
                       help="XML output file (written as JSON)")

    # ---- DIRECTORY MODE (gobuster flags) ----
    dir_p = sub.add_parser("dir", help="Directory enumeration (gobuster-style)")
    dir_p.add_argument("-u", "--url", required=True, help="Target URL")
    dir_p.add_argument("-w", "--wordlist", default=None,
                       help="Wordlist file (default: built-in list)")
    dir_p.add_argument("-x", "--extensions", default=None,
                       help="File extensions: php,html,txt")
    dir_p.add_argument("-t", "--threads", type=int, default=50,
                       help="Max concurrent threads (default: 50)")
    dir_p.add_argument("--timeout", type=float, default=5.0,
                       help="Request timeout in seconds (default: 5.0)")
    dir_p.add_argument("-mc", "--match-codes", default="200,204,301,302,307,401,403",
                       help="Match status codes (default: 200,204,301,302,307,401,403)")
    dir_p.add_argument("-fc", "--filter-codes", default=None,
                       help="Filter status codes (e.g. 404)")
    dir_p.add_argument("--user-agent", default="NetHawk/1.0",
                       help="Custom User-Agent header")
    dir_p.add_argument("-r", "--recursive", action="store_true",
                       help="Recursive directory enumeration")
    dir_p.add_argument("--depth", type=int, default=1,
                       help="Max recursion depth (default: 1)")
    dir_p.add_argument("--dashboard", action="store_true",
                       help="Show live dashboard")
    dir_p.add_argument("-o", "--output", default=None,
                       help="Output file (txt/csv/json)")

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
                print(f"{C_RED}[!] Could not read {t[1:]}: {e}{C_RESET}", file=sys.stderr)
                return []
        else:
            targets.append(t)
    return targets


def main(argv=None) -> int:
    enable_windows_ansi()
    _force_utf8_output()
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.mode:
        print(BANNER)
        print()
        print(f"{C_YELLOW}[!] You must choose a mode: 'net' or 'dir'{C_RESET}")
        print(f"{C_DIM}   python nethawk.py net <target> [options]{C_RESET}")
        print(f"{C_DIM}   python nethawk.py dir -u <url> [options]{C_RESET}")
        parser.print_help()
        return 1

    print(BANNER)

    if args.mode == "net":
        # Handle -A aggressive: implies -sV
        grab = not args.no_banner
        if args.A:
            grab = True

        # Handle -S SYN flag: note it needs root, falls back to -sT
        if args.sS:
            print(f"{C_YELLOW}[!] -sS (SYN stealth) requires root/raw sockets. Using -sT instead.{C_RESET}")

        # Handle -O OS detection: not available without raw sockets
        if args.O:
            print(f"{C_YELLOW}[!] -O (OS detection) requires raw sockets. Not available without root.{C_RESET}")

        # Apply timing template if timeout/workers not explicitly overridden
        timing = TIMING_TEMPLATES[args.timing]
        timeout = args.timeout if args.timeout is not None else timing["timeout"]
        workers = args.workers if args.workers is not None else timing["workers"]

        targets = collect_targets(args.targets)
        if not targets:
            print(f"{C_RED}[!] No valid targets provided.{C_RESET}", file=sys.stderr)
            return 1

        try:
            ports = parse_ports(args.ports, args.top_ports, args.all_ports,
                                args.fast)
        except ValueError as e:
            print(f"{C_RED}[!] Invalid port specification: {e}{C_RESET}", file=sys.stderr)
            return 1

        print(f"{C_CYAN}[*] Targets    :{C_RESET} {', '.join(targets)}")
        print(f"{C_CYAN}[*] Ports      :{C_RESET} {ports[0]}-{ports[-1]} ({len(ports)} ports)")
        print(f"{C_CYAN}[*] Timeout    :{C_RESET} {timeout}s")
        print(f"{C_CYAN}[*] Workers    :{C_RESET} {workers}  ({timing['name']})")
        print(f"{C_CYAN}[*] Banner grab:{C_RESET} {'off' if args.no_banner else 'on'}")
        print(f"{C_CYAN}[*] Started    :{C_RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        if args.dashboard:
            print(f"{C_CYAN}[*] Dashboard  :{C_RESET} live progress (single line, updates in place)")
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)

        findings = run_network_scan(
            targets, ports, timeout, workers,
            grab=grab, verbose=args.verbose,
            open_only=args.open, use_dashboard=args.dashboard,
        )
        print_nmap_network_results(findings, open_only=args.open)

        out_fmt = None
        out_path = None
        if args.output_json:
            out_fmt, out_path = "json", args.output_json
        elif args.output_xml:
            out_fmt, out_path = "json", args.output_xml
        elif args.output_normal:
            out_fmt, out_path = "txt", args.output_normal
        export_results(findings, out_fmt, out_path)

    elif args.mode == "dir":
        match_codes = set(int(c) for c in args.match_codes.split(",") if c.strip())
        filter_codes = set(int(c) for c in args.filter_codes.split(",") if c.strip()) if args.filter_codes else set()

        print(f"{C_CYAN}[*] URL        :{C_RESET} {args.url}")
        print(f"{C_CYAN}[*] Wordlist   :{C_RESET} {args.wordlist or 'built-in'}")
        print(f"{C_CYAN}[*] Extensions :{C_RESET} {args.extensions or 'none'}")
        print(f"{C_CYAN}[*] Threads    :{C_RESET} {args.threads}")
        print(f"{C_CYAN}[*] Timeout    :{C_RESET} {args.timeout}s")
        print(f"{C_CYAN}[*] Match codes:{C_RESET} {','.join(str(c) for c in match_codes)}")
        if filter_codes:
            print(f"{C_CYAN}[*] Filter codes:{C_RESET} {','.join(str(c) for c in filter_codes)}")
        print(f"{C_CYAN}[*] Recursive  :{C_RESET} {args.recursive} (depth {args.depth})")
        print(f"{C_CYAN}[*] Started    :{C_RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        if args.dashboard:
            print(f"{C_CYAN}[*] Dashboard  :{C_RESET} live progress (single line, updates in place)")
        print(C_DIM + "──────────────────────────────────────────────────────────────" + C_RESET)

        findings = run_directory_scan(
            args.url, args.wordlist, args.extensions, args.threads,
            args.timeout, match_codes, filter_codes, args.user_agent,
            args.recursive, args.depth, use_dashboard=args.dashboard,
        )
        print_gobuster_results(findings)

        out_fmt = None
        if args.output:
            ext = os.path.splitext(args.output)[1].lower()
            if ext == ".json":
                out_fmt = "json"
            elif ext == ".csv":
                out_fmt = "csv"
            else:
                out_fmt = "txt"
        export_results(findings, out_fmt, args.output)

    return 0


if __name__ == "__main__":
    sys.exit(main())
