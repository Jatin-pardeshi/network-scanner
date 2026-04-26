# 🔍 Network Scanner

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Educational-orange?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey?style=flat-square)

> A Python-based network reconnaissance tool for **educational and authorised penetration testing purposes only.**  
> Built to demonstrate port scanning, banner grabbing, and service enumeration — core skills in SOC and VA/PT roles.

---

## 📌 What This Tool Does

| Feature | Description |
|--------|-------------|
| **TCP Port Scanning** | Multi-threaded socket-based connect scan |
| **Banner Grabbing** | Retrieves service banners via raw socket |
| **Nmap Integration** | Optional service/version detection via `python-nmap` |
| **Risk Flagging** | Automatically flags high-risk ports (RDP, SMB, Telnet, VNC…) |
| **Remediation Tips** | Prints actionable recommendations for every high-risk finding |
| **Export Support** | Save results as JSON or CSV for reporting |
| **Port Presets** | Built-in `top100` and `top1000` port lists |
| **Coloured Output** | ANSI terminal colours for quick visual triage |

---

## 🛡️ Disclaimer

> **This tool is intended strictly for educational purposes and authorised security testing.**  
> Only scan systems you own or have explicit written permission to test.  
> Unauthorised scanning may violate laws including the **IT Act 2000 (India)** and the **Computer Fraud and Abuse Act (CFAA)**.  
> The author assumes no responsibility for misuse.

---

## 🚀 Quick Start

### Prerequisites

- Python 3.10+
- `nmap` binary installed (optional — only needed for `--scan-type nmap`)

### Installation

```bash
# Clone the repository
git clone https://github.com/Jatin-pardeshi/network-scanner.git
cd network-scanner

# Install Python dependencies
pip install -r requirements.txt

# (Optional) Install nmap binary
# Ubuntu/Debian:
sudo apt install nmap
# macOS:
brew install nmap
```

---

## 💻 Usage

```bash
python scanner.py <target> [options]
```

### Examples

```bash
# Basic scan — top 100 ports using socket engine
python scanner.py 192.168.1.1

# Scan specific ports
python scanner.py 192.168.1.1 -p 22,80,443,3306,3389

# Scan a port range
python scanner.py 192.168.1.1 -p 1-1024

# Use nmap for richer service/version detection
python scanner.py 192.168.1.1 -p top100 --scan-type nmap

# Run both socket and nmap, save results to JSON
python scanner.py 192.168.1.1 -p top100 --scan-type both -o results.json

# Scan 1000 ports with high speed (adjust timeout for LAN vs internet)
python scanner.py 192.168.1.1 -p top1000 -t 0.5 --threads 200

# Safe public test target (Nmap's official test server)
python scanner.py scanme.nmap.org -p top100
```

### All Options

```
positional arguments:
  target                IP address or hostname to scan

optional arguments:
  -p, --ports           Ports to scan. Options:
                          Single   : 80
                          List     : 22,80,443
                          Range    : 1-1024
                          Preset   : top100 (default), top1000
  --scan-type           socket (default) | nmap | both
  -t, --timeout         Socket timeout in seconds (default: 1.0)
  --threads             Max concurrent threads (default: 100)
  -o, --output          Output file path (e.g. results.json)
  --format              Output format: json (default) | csv
  --no-banner           Suppress ASCII banner
```

---

## 📊 Sample Output

```
  PORT     STATE    SERVICE          RISK    BANNER / VERSION
  ────────────────────────────────────────────────────────────
  22/tcp   open     SSH              LOW     SSH-2.0-OpenSSH_8.9p1
  80/tcp   open     HTTP             LOW     HTTP/1.1 200 OK
  443/tcp  open     HTTPS            LOW
  445/tcp  open     SMB              HIGH
  3389/tcp open     RDP              HIGH

  Summary: 5 open port(s) found  |  2 high-risk port(s) detected

  [!] High-risk ports detected. Recommended actions:
     → Port 445 (SMB): SMB open — check for EternalBlue (MS17-010) patch.
     → Port 3389 (RDP): RDP exposed. Enable NLA, restrict to VPN, change port.
```

---

## 🧠 Security Concepts Demonstrated

This project was built to reinforce the following concepts from my cybersecurity coursework:

- **TCP Three-Way Handshake** — how connect() reveals open ports
- **Service Enumeration** — identifying what software is running and its version
- **Banner Grabbing** — passive information gathering from service responses
- **Vulnerability Correlation** — mapping open ports to known CVEs (e.g. SMB → EternalBlue)
- **Concurrent Programming** — using `ThreadPoolExecutor` for efficient scanning
- **Security Reporting** — structured JSON/CSV output for documentation

---

## 📁 Project Structure

```
network-scanner/
├── scanner.py          # Main scanner — socket + nmap engine
├── requirements.txt    # Python dependencies
└── README.md           # This file
```

---

## 🔧 How It Works

```
User Input (target + ports)
        │
        ▼
  Resolve Hostname ──→ IP Address
        │
        ▼
  ┌─────────────┐     ┌──────────────┐
  │ Socket Scan │  or │  Nmap Scan   │
  │ (raw TCP)   │     │ (sV detect)  │
  └──────┬──────┘     └──────┬───────┘
         │                   │
         └─────────┬─────────┘
                   │
                   ▼
          Banner Grabbing
                   │
                   ▼
          Risk Classification
       (HIGH_RISK_PORTS lookup)
                   │
                   ▼
     Terminal Output + JSON/CSV Export
```

---

## 🌱 What I'm Working On Next

- [ ] UDP port scanning
- [ ] OS fingerprinting via TTL analysis  
- [ ] CVE lookup integration (using NVD API)
- [ ] HTML report generation
- [ ] Subnet sweep (`192.168.1.0/24` range scanning)

---

## 📚 Related Learning

This project complements my work on:
- **TryHackMe** — Top 25% global ranking | [Profile](https://tryhackme.com/p/Coderjatin)
- **CEH v13** — EC-Council Certified Ethical Hacker (in progress)
- **Rooms completed**: Nmap, Network Services, Pre-Security Path, Defensive Security Intro

---

## 👤 Author

**Jatin Pardeshi**  
Cybersecurity Student | SOC Analyst & Threat Hunting Enthusiast | CEH v13 Candidate  
📍 Pune, India  

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Jatin%20Pardeshi-blue?style=flat-square&logo=linkedin)](https://www.linkedin.com/in/jatin-pardeshi-3a6994347/)
[![TryHackMe](https://img.shields.io/badge/TryHackMe-Coderjatin-red?style=flat-square)](https://tryhackme.com/p/Coderjatin)
[![GitHub](https://img.shields.io/badge/GitHub-Jatin--pardeshi-black?style=flat-square&logo=github)](https://github.com/Jatin-pardeshi)

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.  
Free to use for learning and authorised testing.
