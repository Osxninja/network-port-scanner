# NetHawk - Network Scanner & Directory Enumerator

**Category**: Basic Cybersecurity Projects  
**Difficulty**: ⭐ Basic  
**Language**: Python (standard library only)  
**Platforms**: Mac, Windows, Linux  
**Root required**: No

---

## Answer - what this is, in one sentence

NetHawk is a single Python file that combines **Nmap-style network port scanning** and **Gobuster-style directory enumeration** in one tool, with Nmap flags, Nmap-style output, a colorful banner, loading screen, and live single-line dashboard — no root/admin required, no third-party packages.

---

## What it does (two features, one tool)

**Feature 1 — Network Scanning (`net` mode)**  
TCP connect port scanning against any IP, hostname, or CIDR range — like `nmap -sT`. Grabs service banners and detects service names from open ports. Supports Nmap timing templates (-T0 to -T5), fast scan (-F), all ports (-p-), target files (-iL style with @file), and Nmap output formats (-oN, -oJ, -oX).

**Feature 2 — Directory Enumeration (`dir` mode)**  
Wordlist-based brute-forcing of hidden directories and files on a web server — like `gobuster dir`. Tests paths from a wordlist against a target URL and reports interesting HTTP status codes. Supports Gobuster flags: -u, -w, -x, -t, -mc, -fc, --user-agent, -r recursive, --depth, -o output.

---

## Why this exists (the problem it solves)

**Nmap's problems:**
- Needs root/admin for SYN/stealth scans (raw sockets)
- Slow for pure port discovery
- Complex flag set, steep learning curve
- No built-in directory enumeration

**RustScan / Masscan problems:**
- Speed over accuracy — no service detection, no OS fingerprinting
- Bursty traffic that's easily detected by IDS
- Port status only, no banners

**NetHawk solves these:**
- Works without root (TCP connect scan) on Mac, Windows, Linux
- Single tool with both network + directory features
- Simple, clean design — not over-engineered
- Standard library only — zero installation
- Colorful Nmap/Gobuster-inspired output with live dashboard

---

## NOTE ON NMAP "API"

There is **no public Nmap API**. Nmap is a local binary, not a web service you can query. NetHawk replicates Nmap's flags and output format locally instead of calling a non-existent web API. If you need real Nmap, install Nmap itself; NetHawk is a lightweight, cross-platform alternative that runs anywhere Python does.

---

## Project structure

```
002-Basic-Network-Port-Scanner-Banner-Grabbing/
├── README.md               # this file
├── nethawk.py              # the main tool (stdlib only)
├── requirements.txt        # no third-party deps needed
├── .gitignore
├── LAB_TARGETS.example.txt # example targets file
└── docs/
    └── PORT_REFERENCE.md   # common TCP ports reference
```

---

## Requirements

- Python 3.6+ (tested on 3.11)
- Zero third-party packages. Everything is in the standard library.

---

## Installation

```bash
git clone https://github.com/Osxninja/network-port-scanner.git
cd network-port-scanner
```

No `pip install` needed — standard library only.

### Run without typing `python` every time

**Mac / Linux:**

```bash
chmod +x nethawk
./nethawk net 192.168.1.10 --ports 20-100 --dashboard
```

To run it from anywhere, add the folder to your `PATH`:

```bash
export PATH="$PATH:/path/to/002-Basic-Network-Port-Scanner-Banner-Grabbing"
nethawk net 192.168.1.10 --ports 20-100
```

**Windows:**

```cmd
nethawk.bat net 192.168.1.10 --ports 20-100 --dashboard
```

Or add the folder to your system `PATH` and run:

```cmd
nethawk net 192.168.1.10 --ports 20-100 --dashboard
```

You can still use `python nethawk.py ...` or `python3 nethawk.py ...` if you prefer.

---

## Usage

### Network scanning mode (`net`) — Nmap-style flags

```bash
# Basic scan
python nethawk.py net 192.168.1.10

# Specific ports
python nethawk.py net 127.0.0.1 -p 22,80,443,3389

# Port range
python nethawk.py net 10.0.0.1 -p 1-1024 --timeout 2 --workers 200

# All 65535 ports (like nmap -p-)
python nethawk.py net 192.168.1.5 -p-

# Common ports only (like nmap default)
python nethawk.py net 192.168.1.0/24 --top-ports

# Fast scan - top 100 ports (like nmap -F)
python nethawk.py net 192.168.1.10 -F

# From a target file (@file, like nmap -iL)
python nethawk.py net @targets.txt -p 80,443

# Aggressive timing (like nmap -T4)
python nethawk.py net 127.0.0.1 --ports 20-100 -T4

# Service/version detection (like nmap -sV)
python nethawk.py net 192.168.1.10 --ports 80,443 -sV

# Skip host discovery (like nmap -Pn)
python nethawk.py net 192.168.1.10 -Pn

# Show only open ports (like nmap --open)
python nethawk.py net 127.0.0.1 --open

# With live dashboard
python nethawk.py net 127.0.0.1 --ports 20-100 --dashboard

# Export results (nmap-style formats)
python nethawk.py net 192.168.1.10 --top-ports -oN results.txt
python nethawk.py net 192.168.1.10 --top-ports -oJ results.json
python nethawk.py net 192.168.1.10 --top-ports -oX results.xml
```

**Network flags:**

| Flag | What it does | Default |
|------|--------------|---------|
| `targets` | IP, hostname, CIDR, or `@file.txt` | required |
| `-p` / `--ports` | `22,80,443` or `1-1024` | common ports |
| `--top-ports` | Scan common-port list | off |
| `-p-` / `--all-ports` | Scan all 65535 ports | off |
| `-F` / `--fast` | Fast scan (top 100 ports) | off |
| `-sT` | TCP connect scan | on |
| `-sS` | SYN stealth (needs root; falls back to -sT) | off |
| `-Pn` | Skip host discovery | off |
| `-sV` | Service/version detection | off |
| `-O` | OS detection (not available without root) | off |
| `-A` | Aggressive (enables -sV) | off |
| `-T` / `--timing` | T0-T5 timing template | `T3` |
| `--timeout` | Socket timeout (seconds) | from -T template |
| `--workers` | Concurrent threads | from -T template |
| `--no-banner` | Skip banner grabbing | off |
| `--open` | Show only open ports | off |
| `-v` / `--verbose` | Show closed ports too | off |
| `--dashboard` | Live single-line dashboard | off |
| `-oN` | Normal output file | none |
| `-oJ` | JSON output file | none |
| `-oX` | XML output file (JSON) | none |

---

### Directory enumeration mode (`dir`) — Gobuster-style flags

```bash
# Basic directory scan
python nethawk.py dir -u http://example.com -w wordlist.txt

# With file extensions
python nethawk.py dir -u http://example.com -w common.txt -x php,html,txt

# Match specific status codes
python nethawk.py dir -u http://example.com -w dirs.txt -mc 200,301,302,403

# Filter out 404s
python nethawk.py dir -u http://example.com -w dirs.txt -fc 404

# With more threads
python nethawk.py dir -u http://example.com -w wordlist.txt -t 100

# Custom User-Agent
python nethawk.py dir -u http://example.com -w wordlist.txt --user-agent "Mozilla/5.0"

# Recursive enumeration
python nethawk.py dir -u http://example.com -w wordlist.txt -r --depth 2

# With live dashboard
python nethawk.py dir -u http://example.com -w wordlist.txt --dashboard

# Export results
python nethawk.py dir -u http://example.com -w wordlist.txt -o found.json
```

**Directory flags:**

| Flag | What it does | Default |
|------|--------------|---------|
| `-u` / `--url` | Target URL | required |
| `-w` / `--wordlist` | Wordlist file | built-in list |
| `-x` / `--extensions` | `php,html,txt` | none |
| `-t` / `--threads` | Concurrent threads | `50` |
| `--timeout` | Request timeout (seconds) | `5.0` |
| `-mc` / `--match-codes` | Status codes to show | `200,204,301,302,307,401,403` |
| `-fc` / `--filter-codes` | Status codes to hide | none |
| `--user-agent` | Custom User-Agent | `NetHawk/1.0` |
| `-r` / `--recursive` | Recursive enumeration | off |
| `--depth` | Max recursion depth | `1` |
| `--dashboard` | Live single-line dashboard | off |
| `-o` / `--output` | Output file (txt/csv/json) | none |

---

## Sample output

**Banner + loading screen:**

```
  ██████╗ ███████╗██████╗ ██╗     ███████╗ ...
  ╚═╝     ╚══════╝╚══════╝╚══════╝╚══════╝ ...
        NETHAWK  |  NETWORK SCANNER & DIRECTORY ENUMERATOR
        stdlib only  |  Mac · Win · Linux  |  no root required

  [■■■■■■■■■■]  Ready!
```

**Live dashboard (single line, updates in place):**

```
⠋ SCANNING  ████████████████░░░░░░░░  45.0%  45/100  12 hits  | 2.1 conn/s  | ETA  2.0s  | 192.168.1.10:445
```

**Network scan results (Nmap-style):**

```
╭──────────────────────────────────────────────────────────────╮
│                    NETHAWK SCAN REPORT                     │
╰──────────────────────────────────────────────────────────────╯

Hosts scanned : 1
Open ports    : 1
Closed/filtered: 2

 PORT     STATE SERVICE    VERSION/BANNER
──────────────────────────────────────────────────────────────
445      open    microsoft-ds unknown
──────────────────────────────────────────────────────────────
```

**Directory enumeration results (Gobuster-style):**

```
╭──────────────────────────────────────────────────────────────╮
│                 NETHAWK DIRECTORY RESULTS                    │
╰──────────────────────────────────────────────────────────────╯

Total found : 3

 STATUS   SIZE   URL
──────────────────────────────────────────────────────────────
200      1234   http://example.com/admin
301      567    http://example.com/login
403      89     http://example.com/.git
──────────────────────────────────────────────────────────────
```

---

## Common ports quick reference

| Port | Service | What it usually means |
|------|---------|----------------------|
| 21 | FTP | File transfer |
| 22 | SSH | Remote admin |
| 23 | Telnet | Unencrypted — should not exist |
| 25 | SMTP | Mail server |
| 53 | DNS | Name resolution |
| 80 | HTTP | Unencrypted web |
| 443 | HTTPS | Encrypted web |
| 445 | SMB | Windows file sharing |
| 3389 | RDP | Windows remote desktop |
| 3306 | MySQL | Database |
| 5432 | PostgreSQL | Database |
| 6379 | Redis | In-memory DB |
| 27017 | MongoDB | NoSQL DB |
| 8080 | HTTP alt | Alternate web |

---

## Limitations (be honest)

- **TCP connect only.** No SYN stealth scan, no UDP, no OS fingerprinting without root.
- **No raw sockets.** Cannot do half-open scans without privileges. By design — works everywhere without root.
- **No real Nmap API.** There is no public Nmap API service; output is formatted locally to look like Nmap.
- **Banners lie.** Admins can change or disable banners.
- **Directory enumeration** depends entirely on wordlist quality.
- **Recursive mode** is basic — discovered dirs are combined with word prefixes.

---

## Legal and ethical notice

**Educational use only.**

Run this against systems you own, or against a lab network you have explicit written permission to test. Scanning hosts you do not own or are not authorized to test is illegal in most countries and violates acceptable-use policies at schools and workplaces.

This tool is for learning network reconnaissance and building defensive habits — not for attacking anyone.

---

## References

- Nmap Network Scanning (nmap.org) — TCP connect/SYN scan techniques, timing templates, output formats
- Gobuster directory brute-forcing (gobuster.org) — wordlist-based enumeration
- IANA Service Name and Transport Protocol Port Number Registry — common ports

---

## Bottom line

One tool, two features, one simple design. NetHawk gives you Nmap-style network scanning and Gobuster-style directory enumeration in a single Python file that runs on Mac, Windows, and Linux without root and without installing anything. Use it on your own lab machines, learn what's exposed, and close what shouldn't be there.
