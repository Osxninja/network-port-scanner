# 002 - Basic Network Port Scanner & Service Banner Grabber

**Category**: Basic Cybersecurity Projects
**Difficulty**: ⭐ Basic
**Duration**: 1-2 weeks
**Language**: Python (standard library only)
**Platforms**: Windows and Linux

---

## What this is, in one sentence

It is a single Python file that scans TCP ports on one or more hosts, grabs whatever service banner each open port sends back, and shows the results in a live terminal dashboard. Nothing to install beyond Python.

---

## What it does

- Takes targets: a single IP, a hostname, a CIDR block like `192.168.1.0/24`, or a text file (`@file.txt`).
- Scans the ports you pick, or a built-in list of common ports if you don't specify any.
- Attempts a TCP connect to every port on every host.
- When a port is open, tries to read the service banner (the greeting string services like SSH, FTP, SMTP, and HTTP often send the moment you connect).
- Prints live results. With `--dashboard`, it draws a live-updating terminal view showing progress, open ports, and banners as they are found.
- Can export results to JSON or CSV.

No `nmap`, no `masscan`, no admin rights, no raw sockets. Just Python's `socket` module and a thread pool.

---

## Why this matters

Open ports are doors. Every open port is a service listening for input, and every service is code that can have bugs, default credentials, or missing patches. A port scanner is the first thing an attacker runs against a network, and it is the first thing a defender should run too.

If you are administering lab servers or your own machines, this script lets you answer three questions fast:

1. What ports are open?
2. What service is behind each one (from the banner)?
3. Is that service supposed to be there, or is it a forgotten, unpatched thing?

That is the core of network reconnaissance, and it is the foundation for patching, firewall tuning, and reducing attack surface.

---

## How it works

The script uses a **TCP connect scan**, which completes the standard three-way handshake:

1. The scanner sends a `SYN` to a target port.
2. If the port is open, the target answers `SYN-ACK`.
3. The scanner finishes the handshake with an `ACK`. The connection is established.
4. The scanner reads up to 1024 bytes to see if the service sends a banner.
5. The socket is closed.

If the port is closed, the target replies `RST` and `connect_ex` returns a non-zero error code. If a firewall drops the packet, the call times out.

Banner grabbing is passive: the script connects and listens. It does not send service-specific probes, so it is quiet and works the same on Windows and Linux.

---

## Project structure

```
002-Basic-Network-Port-Scanner-Banner-Grabbing/
├── README.md               # this file
├── port_scanner.py         # the scanner (stdlib only)
├── requirements.txt        # no third-party deps needed
├── .gitignore
├── LAB_TARGETS.example.txt # example targets file
└── docs/
    └── PORT_REFERENCE.md   # common TCP ports and what they usually mean
```

---

## Requirements

- Python 3.6+ (tested on 3.11)
- Zero third-party packages. `socket`, `argparse`, `threading`, `ipaddress`, `csv`, `json` are all in the standard library.

---

## Run on Windows

Open PowerShell or Command Prompt:

```powershell
cd "$HOME\Downloads\002-Basic-Network-Port-Scanner-Banner-Grabbing"
python port_scanner.py 127.0.0.1 --ports 20-100 --timeout 2 --workers 100
```

If `python` is not recognized, try `py` or `python3`.

Scan a local lab server with the live dashboard:

```powershell
python port_scanner.py 192.168.1.50 --ports 22,80,443,3389 --timeout 2 --dashboard
```

Export open ports to CSV:

```powershell
python port_scanner.py 10.0.0.0/24 --top --out csv -o scan_results.csv
```

Read targets from a file:

```powershell
python port_scanner.py @LAB_TARGETS.example.txt --ports 1-1024 --out json -o results.json
```

---

## Run on Linux

Open a terminal:

```bash
cd ~/Downloads/002-Basic-Network-Port-Scanner-Banner-Grabbing
python3 port_scanner.py 127.0.0.1 --ports 20-100 --timeout 2 --workers 100
```

Scan a lab server with the live dashboard:

```bash
python3 port_scanner.py 192.168.1.50 --ports 22,80,443,3389 --timeout 2 --dashboard
```

Export to JSON:

```bash
python3 port_scanner.py 10.0.0.0/24 --top --out json -o scan_results.json
```

Skip banner grabbing for speed:

```bash
python3 port_scanner.py 192.168.1.50 --ports 1-65535 --no-banner --workers 200
```

---

## CLI reference

| Flag | What it does | Default |
|------|--------------|---------|
| `targets` | IP, hostname, CIDR, or `@file.txt` | required |
| `--ports` | `22,80,443` or `1-1024` or `20-25,80` | common ports |
| `--top` | Scan the built-in common-port list | off |
| `--timeout` | Socket timeout in seconds | `1.5` |
| `--workers` | Concurrent threads | `100` |
| `--no-banner` | Skip banner grabbing | off |
| `-v` / `--verbose` | Print closed ports too | off |
| `--dashboard` | Show live terminal dashboard | off |
| `--out` | `json`, `csv`, or `open` (open only) | none |
| `-o` / `--output` | Output file path | none |

Sample output (normal mode):

```
[*] Targets : 1 host(s)
[*] Ports   : 81
[*] Workers : 100
[*] Timeout : 1.5s
[*] Total   : 81 connect checks
[*] Started : 2026-12-06 10:15:00
------------------------------------------------------------
[OPEN] 127.0.0.1:22 | SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu1
[OPEN] 127.0.0.1:80 | Apache/2.4.52 (Ubuntu)
[OPEN] 127.0.0.1:3306 | 8.0.30
------------------------------------------------------------
[*] Scan complete. Open ports found: 3
```

With `--dashboard`, you get a live terminal view instead:

```
PORT SCANNER - LIVE DASHBOARD
==================================================
Progress : [#####----------------------]  15.6%  (13/83)
Open     : 2
Elapsed  :  2.10s
--------------------------------------------------
IP              PORT  BANNER
--------------------------------------------------
127.0.0.1       22    SSH-2.0-OpenSSH_8.9p1
127.0.0.1       80    Apache/2.4.52 (Ubuntu)
--------------------------------------------------
Ctrl+C to stop
```

The dashboard updates every few seconds while the scan runs. Press Ctrl+C to stop early.

---

## Common ports quick reference

See `docs/PORT_REFERENCE.md` for the full table. The most important ones to know:

| Port | Service | What it usually means |
|------|---------|----------------------|
| 21 | FTP | File transfer; often anonymous or default creds |
| 22 | SSH | Remote admin; check version, avoid root login |
| 23 | Telnet | Unencrypted remote admin — should not exist |
| 25 | SMTP | Mail server; watch for open relay |
| 53 | DNS | Name resolution |
| 80 | HTTP | Unencrypted web |
| 110 | POP3 | Mail retrieval |
| 135/139/445 | Windows RPC/SMB | Windows file/print sharing; ransomware favorite |
| 443 | HTTPS | Encrypted web |
| 3389 | RDP | Windows remote desktop — brute-force target |
| 5432/3306 | Postgres/MySQL | Databases; should not face the internet |
| 6379 | Redis | In-memory DB; often no auth by default |
| 27017 | MongoDB | NoSQL DB; frequently exposed without auth |

---

## Limitations (be honest about them)

- **TCP connect only.** No SYN stealth scan, no UDP, no service version detection beyond the banner.
- **No OS fingerprinting.** It tells you what port is open, not what OS is behind it.
- **Banners lie.** Administrators can change or disable banners, and some services send nothing until you speak their protocol first.
- **Firewalls and timeouts.** A dropped packet looks like a closed port unless you wait for the timeout. Slow networks need a higher `--timeout`.
- **Thread count.** Too many workers on a slow or heavily firewalled network just means lots of timeouts. 100 is a sane default; raise it only if you have the bandwidth.
- **Localhost behaves differently.** Scanning `127.0.0.1` only shows services bound to loopback, not everything on your LAN.

---

## Legal and ethical notice

Educational use only.

Run this against systems you own, or against a lab network you have explicit written permission to test. Scanning hosts you do not own or are not authorized to test is illegal in most countries and violates acceptable-use policies at schools and workplaces.

This tool is for learning transport-layer concepts and building defensive habits — not for attacking anyone.

---

## References

- Kurose & Ross, *Computer Networking: A Top-Down Approach*, Chapter 3 (Transport Layer & TCP Sockets) — the three-way handshake and TCP sockets this script is built on.
- "Efficient Port Scanning Techniques and Network Reconnaissance" (ACM SIGCOMM, 2015) — scanning trade-offs between speed, reliability, and detection.
- IANA Service Name and Transport Protocol Port Number Registry — the source for the common-port list.

---

## Bottom line

This script works on Windows and Linux, needs nothing but Python, and gives you a real, working port scanner with banner grabbing and a live dashboard in under 200 lines. Use it on your own lab machines, learn what open ports look like, and close the ones that should not be there. That is the whole point of the project.
