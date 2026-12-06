# Common TCP Ports Reference

A quick lookup for what an open port usually means when your scanner finds it. This is a starting point, not a guarantee — banners can be changed and services can run on non-standard ports.

| Port | Service | Typical meaning / risk notes |
|------|---------|------------------------------|
| 20 | FTP data | FTP data transfer |
| 21 | FTP control | File transfer; check for anonymous login and default credentials |
| 22 | SSH | Encrypted remote admin; note the version banner |
| 23 | Telnet | Unencrypted remote admin; should not be exposed |
| 25 | SMTP | Outgoing mail; watch for open relay misconfigurations |
| 53 | DNS | Name resolution (TCP used for zone transfers and large responses) |
| 69 | TFTP | Trivial FTP, no auth; common on network devices |
| 80 | HTTP | Unencrypted web server |
| 110 | POP3 | Mail retrieval |
| 111 | RPCbind | Sun RPC; often a fingerprinting target on Unix |
| 123 | NTP | Time sync; can be abused for amplification DDoS |
| 135 | MSRPC | Windows RPC endpoint mapper |
| 139 | NetBIOS-SSN | Windows file/print sharing (session) |
| 143 | IMAP | Mail access |
| 161 | SNMP | Network monitoring; check community strings (public/private) |
| 162 | SNMP trap | SNMP notifications |
| 389 | LDAP | Directory service; plaintext by default |
| 443 | HTTPS | Encrypted web |
| 445 | SMB | Windows file sharing; heavily targeted by ransomware (EternalBlue, etc.) |
| 465 | SMTPS | SMTP over TLS |
| 587 | SMTP submission | Mail submission with auth |
| 636 | LDAPS | LDAP over TLS |
| 993 | IMAPS | IMAP over TLS |
| 995 | POP3S | POP3 over TLS |
| 1433 | MSSQL | Microsoft SQL Server |
| 1521 | Oracle DB | Oracle listener |
| 3306 | MySQL | MySQL/MariaDB |
| 3389 | RDP | Windows Remote Desktop; frequent brute-force target |
| 5432 | PostgreSQL | Postgres database |
| 5900 | VNC | Remote desktop (RFB) |
| 6379 | Redis | In-memory data store; often exposed without auth |
| 8080 | HTTP alt | Web proxy or alternate web server |
| 8443 | HTTPS alt | Alternate HTTPS |
| 27017 | MongoDB | NoSQL database; frequently exposed without auth |

**How to use this with the scanner:** When `port_scanner.py` reports `[OPEN] 192.168.1.50:3389`, you know RDP is running there. If that machine is not supposed to accept remote desktop connections, that is a finding — close the port or restrict it with a firewall.
