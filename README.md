# NetEnum - Network Scanner & Directory Enumerator

**Category**: Basic Cybersecurity Projects  
**Difficulty**: ⭐ Basic  
**Language**: Python (standard library only)  
**Platforms**: Mac, Windows, Linux  
**Root required**: No

---

## Answer - what this is, in one sentence

NetEnum is a single Python file that combines **nmap-style network port scanning** and **gobuster-style directory enumeration** in one tool, with a colorful banner, loading screen, and live single-line dashboard — no root/admin required, no third-party packages.

---

## What it does (two features, one tool)

**Feature 1 — Network Scanning (`net` mode)**  
TCP connect port scanning against any IP, hostname, or CIDR range. Grabs service banners from open ports. Works like `nmap -sT` without needing root privileges.

**Feature 2 — Directory Enumeration (`dir` mode)**  
Wordlist-based brute-forcing of hidden directories and files on a web server. Works like `gobuster dir`, testing paths from a wordlist and reporting interesting HTTP status codes (200, 301, 302, 403, etc.).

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

**NetEnum solves these:**
- Works without root (TCP connect scan) on Mac, Windows, Linux
- Single tool with both network + directory features
- Simple, clean design — not over-engineered
- Standard library only — zero installation
- Colorful nmap-inspired output with live dashboard

---

## Project structure

```
002-Basic-Network-Port-Scanner-Banner-Grabbing/
├── README.md               # this file
├── netenum.py              # the main tool (stdlib only)
├── port_scanner.py         # original port scanner (kept for reference)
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

No `pip install` needed. Run directly with `python` or `python3`.

---

## Usage

### Network scanning mode (`net`)

```bash
# Basic scan
python netenum.py net 192.168.1.10

# Specific ports
python netenum.py net 127.0.0.1 -p 22,80,443,3389

# Port range
python netenum.py net 10.0.0.1 -p 1-1024 --timeout 2 --workers 200

# All 65535 ports
python netenum.py net 192.168.1.5 -p-

# Common ports only
python netenum.py net 192.168.1.0/24 --top

# From a target file (@file)
python netenum.py net @targets.txt -p 80,443

# With live dashboard
python netenum.py net 127.0.0.1 --ports 20-100 --dashboard

# Export results
python netenum.py net 192.168.1.10 --top -oJ results.json
python netenum.py net 192.168.1.10 --top -oN results.txt
```

**Network flags:**

| Flag | What it does | Default |
|------|--------------|---------|
| `targets` | IP, hostname, CIDR, or `@file.txt` | required |
| `-p` / `--ports` | `22,80,443` or `1-1024` | common ports |
| `--top` | Scan common-port list | off |
| `-p-` / `--all-ports` | Scan all 65535 ports | off |
| `-sT` | TCP connect scan | on |
| `--timeout` | Socket timeout (seconds) | `1.5` |
| `--workers` | Concurrent threads | `100` |
| `--no-banner` | Skip banner grabbing | off |
| `-v` / `--verbose` | Show closed ports too | off |
| `--dashboard` | Live single-line dashboard | off |
| `-oN` | Normal output file | none |
| `-oJ` | JSON output file | none |
| `-oX` | XML output file (JSON) | none |

---

### Directory enumeration mode (`dir`)

```bash
# Basic directory scan
python netenum.py dir -u http://example.com -w wordlist.txt

# With file extensions
python netenum.py dir -u http://example.com -w common.txt -x php,html,txt

# Match specific status codes
python netenum.py dir -u http://example.com -w dirs.txt -mc 200,301,302,403

# Filter out 404s
python netenum.py dir -u http://example.com -w dirs.txt -fc 404

# With more threads
python netenum.py dir -u http://example.com -w wordlist.txt -t 100

# With live dashboard
python netenum.py dir -u http://example.com -w wordlist.txt --dashboard

# Export results
python netenum.py dir -u http://example.com -w wordlist.txt -o found.json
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
| `--user-agent` | Custom User-Agent | `NetEnum/1.0` |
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
        NETENUM  |  NETWORK SCANNER & DIRECTORY ENUMERATOR
        stdlib only  |  Mac · Win · Linux  |  no root required

  [■■■■■■■■■■]  Ready!
```

**Live dashboard (single line, updates in place):**

```
⠋ SCANNING  ████████████████░░░░░░░░  45.0%  45/100  12 hits  | 2.1 conn/s  | ETA  2.0s  | 192.168.1.10:445
```

**Final results table:**

```
╭──────────────────────────────────────────────────────────────╮
│                    NETWORK SCAN RESULTS                      │
╰──────────────────────────────────────────────────────────────╯

Hosts scanned : 1
Open ports    : 1
Closed/filtered: 2

 OPEN PORTS
──────────────────────────────────────────────────────────────
HOST             PORT   STATE   BANNER
──────────────────────────────────────────────────────────────
127.0.0.1        445    open    unknown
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

- **TCP connect only.** No SYN stealth scan, no UDP, no OS fingerprinting.
- **No raw sockets.** Cannot do half-open scans without root. This is by design — works everywhere without privileges.
- **Banners lie.** Admins can change or disable banners.
- **Directory enumeration** depends entirely on wordlist quality.
- **Recursive mode** is basic — discovered dirs are combined with word prefixes, not true crawling.

---

## Legal and ethical notice

**Educational use only.**

Run this against systems you own, or against a lab network you have explicit written permission to test. Scanning hosts you do not own or are not authorized to test is illegal in most countries and violates acceptable-use policies at schools and workplaces.

This tool is for learning network reconnaissance and building defensive habits — not for attacking anyone.

---

## References

- Nmap Network Scanning (nmap.org) — TCP connect/SYN scan techniques
- Gobuster directory brute-forcing (gobuster.org) — wordlist-based enumeration
- IANA Service Name and Transport Protocol Port Number Registry — common ports

---

## Bottom line

One tool, two features, one simple design. NetEnum gives you nmap-style network scanning and gobuster-style directory enumeration in a single Python file that runs on Mac, Windows, and Linux without root and without installing anything. Use it on your own lab machines, learn what's exposed, and close what shouldn't be there.
