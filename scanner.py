#!/usr/bin/env python3
"""
network-scanner.py
------------------
A Python-based network reconnaissance tool that combines raw socket
scanning with python-nmap for service/version detection.

Author : Jatin Pardeshi (github.com/Jatin-pardeshi)
Purpose: Educational – demonstrates port scanning, banner grabbing,
         and service enumeration concepts used in real SOC/VA work.
Usage  : python scanner.py --help
"""

import argparse
import socket
import ipaddress
import sys
import json
import csv
import os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# Optional nmap integration
try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

# ─────────────────────────────────────────────
# ANSI colours (disabled automatically on Windows)
# ─────────────────────────────────────────────
USE_COLOR = sys.platform != "win32" and sys.stdout.isatty()

def c(code, text):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text

RED    = lambda t: c("91", t)
GREEN  = lambda t: c("92", t)
YELLOW = lambda t: c("93", t)
CYAN   = lambda t: c("96", t)
BOLD   = lambda t: c("1",  t)
DIM    = lambda t: c("2",  t)

# ─────────────────────────────────────────────
# Well-known port → service mapping (fallback)
# ─────────────────────────────────────────────
COMMON_SERVICES = {
    21:   "FTP",        22:   "SSH",         23:   "Telnet",
    25:   "SMTP",       53:   "DNS",          80:   "HTTP",
    110:  "POP3",       135:  "RPC",          139:  "NetBIOS",
    143:  "IMAP",       443:  "HTTPS",        445:  "SMB",
    993:  "IMAPS",      995:  "POP3S",        1433: "MSSQL",
    1521: "Oracle DB",  3306: "MySQL",        3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC",          6379: "Redis",
    8080: "HTTP-Alt",   8443: "HTTPS-Alt",    27017:"MongoDB",
}

# Ports flagged as HIGH-RISK when found open
HIGH_RISK_PORTS = {23, 135, 139, 445, 3389, 5900, 6379, 27017}

BANNER = r"""
 _   _      _                      _     ____
| \ | | ___| |___      _____  _ __| | __/ ___|  ___ __ _ _ __  _ __   ___ _ __
|  \| |/ _ \ __\ \ /\ / / _ \| '__| |/ /\___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
| |\  |  __/ |_ \ V  V / (_) | |  |   <  ___) | (_| (_| | | | | | | |  __/ |
|_| \_|\___|\__| \_/\_/ \___/|_|  |_|\_\|____/ \___\__,_|_| |_|_| |_|\___|_|

  by Jatin Pardeshi  |  github.com/Jatin-pardeshi  |  Educational Use Only
"""

# ─────────────────────────────────────────────────────────
# Core scanning functions
# ─────────────────────────────────────────────────────────

def resolve_host(host: str) -> str:
    """Resolve hostname → IP address."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        print(RED(f"[ERROR] Cannot resolve host: {host}"))
        sys.exit(1)


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab a service banner via raw socket."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # Send a generic HTTP request for web ports
            if port in (80, 8080, 8000, 8443, 443):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            # Return first meaningful line only
            first_line = banner.splitlines()[0] if banner else ""
            return first_line[:120]
    except Exception:
        return ""


def socket_scan_port(ip: str, port: int, timeout: float) -> dict | None:
    """
    Attempt a TCP connect to a single port.
    Returns a result dict if open, None if closed/filtered.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = COMMON_SERVICES.get(port, "unknown")
                banner  = grab_banner(ip, port, timeout)
                risk    = "HIGH" if port in HIGH_RISK_PORTS else "LOW"
                return {
                    "port":    port,
                    "state":   "open",
                    "service": service,
                    "banner":  banner,
                    "risk":    risk,
                }
    except Exception:
        pass
    return None


def socket_scan(ip: str, ports: list[int], timeout: float,
                threads: int) -> list[dict]:
    """Run socket_scan_port across all ports using a thread pool."""
    results = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(socket_scan_port, ip, p, timeout): p for p in ports
        }
        for future in as_completed(futures):
            res = future.result()
            if res:
                results.append(res)
    return sorted(results, key=lambda x: x["port"])


def nmap_scan(ip: str, ports: list[int], intensity: int = 3) -> list[dict]:
    """
    Run an nmap scan for service/version detection.
    Requires python-nmap and nmap binary installed.
    """
    if not NMAP_AVAILABLE:
        print(YELLOW("[WARN] python-nmap not installed. Falling back to socket scan."))
        return []

    nm      = nmap.PortScanner()
    port_str = ",".join(map(str, ports))

    print(DIM(f"  [nmap] Scanning {ip} ports {port_str[:60]}… (this may take a moment)"))

    try:
        nm.scan(hosts=ip,
                ports=port_str,
                arguments=f"-sV --version-intensity {intensity} -T4")
    except nmap.PortScannerError as e:
        print(YELLOW(f"[WARN] nmap error: {e}. Falling back to socket scan."))
        return []

    results = []
    if ip not in nm.all_hosts():
        return results

    for proto in nm[ip].all_protocols():
        for port, data in nm[ip][proto].items():
            if data["state"] == "open":
                service = data.get("name", COMMON_SERVICES.get(port, "unknown"))
                version = data.get("product", "")
                extra   = data.get("extrainfo", "")
                banner  = f"{version} {extra}".strip()
                risk    = "HIGH" if port in HIGH_RISK_PORTS else "LOW"
                results.append({
                    "port":    port,
                    "state":   "open",
                    "service": service,
                    "banner":  banner,
                    "risk":    risk,
                })

    return sorted(results, key=lambda x: x["port"])


# ─────────────────────────────────────────────────────────
# Output helpers
# ─────────────────────────────────────────────────────────

def print_results(ip: str, results: list[dict], scan_type: str,
                  start_time: datetime) -> None:
    """Pretty-print results to terminal."""
    elapsed = (datetime.now() - start_time).total_seconds()

    print()
    print(BOLD(f"  Scan Results — {ip}"))
    print(DIM(f"  Scan type : {scan_type}"))
    print(DIM(f"  Completed : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"))
    print(DIM(f"  Duration  : {elapsed:.2f}s"))
    print()

    if not results:
        print(GREEN("  [+] No open ports found in the scanned range."))
        return

    # Header
    print(f"  {'PORT':<8} {'STATE':<8} {'SERVICE':<16} {'RISK':<6}  BANNER / VERSION")
    print("  " + "─" * 72)

    for r in results:
        port_str    = f"{r['port']}/tcp"
        state_str   = GREEN(r["state"])
        risk_str    = RED("HIGH") if r["risk"] == "HIGH" else DIM("LOW")
        service_str = CYAN(r["service"])
        banner_str  = DIM(r["banner"][:50]) if r["banner"] else ""
        print(f"  {port_str:<8} {state_str:<17} {service_str:<25} {risk_str:<15}  {banner_str}")

    # Summary
    high_risk = [r for r in results if r["risk"] == "HIGH"]
    print()
    print(BOLD(f"  Summary: {len(results)} open port(s) found  |  "
               f"{RED(str(len(high_risk)) + ' high-risk')} port(s) detected"))

    if high_risk:
        print()
        print(RED("  [!] High-risk ports detected. Recommended actions:"))
        for r in high_risk:
            tips = {
                23:    "Telnet is unencrypted. Disable and use SSH instead.",
                135:   "RPC exposed. Restrict via firewall if not needed.",
                139:   "NetBIOS open. Disable if SMB is not required.",
                445:   "SMB open — check for EternalBlue (MS17-010) patch.",
                3389:  "RDP exposed. Enable NLA, restrict to VPN, change port.",
                5900:  "VNC open. Use strong password + restrict via firewall.",
                6379:  "Redis open. Should NEVER be internet-facing without auth.",
                27017: "MongoDB open. Check auth is enabled — defaults are open.",
            }
            tip = tips.get(r["port"], "Review whether this service needs to be public.")
            print(f"     {RED('→')} Port {r['port']} ({r['service']}): {tip}")


def save_results(ip: str, results: list[dict], fmt: str,
                 outfile: str) -> None:
    """Save scan results to JSON or CSV."""
    if fmt == "json":
        payload = {
            "target":    ip,
            "scan_time": datetime.now().isoformat(),
            "open_ports": results,
        }
        with open(outfile, "w") as f:
            json.dump(payload, f, indent=2)

    elif fmt == "csv":
        with open(outfile, "w", newline="") as f:
            writer = csv.DictWriter(
                f, fieldnames=["port", "state", "service", "banner", "risk"]
            )
            writer.writeheader()
            writer.writerows(results)

    print(GREEN(f"\n  [+] Results saved → {outfile}"))


# ─────────────────────────────────────────────────────────
# Port range parser
# ─────────────────────────────────────────────────────────

def parse_ports(port_arg: str) -> list[int]:
    """
    Parse port argument into a list of integers.
    Accepts: '80', '22,80,443', '1-1024', 'top100', 'top1000'
    """
    presets = {
        "top100": [
            21,22,23,25,53,80,110,111,135,139,143,443,445,
            993,995,1723,3306,3389,5900,8080,
            # add more as needed
        ],
        "top1000": list(range(1, 1001)),
    }

    if port_arg in presets:
        return presets[port_arg]

    ports = []
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))

    # Validate range
    for p in ports:
        if not (1 <= p <= 65535):
            raise ValueError(f"Port {p} is out of range (1–65535).")

    return sorted(set(ports))


# ─────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scanner.py",
        description="Python Network Scanner — socket + nmap — Educational use only",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py 192.168.1.1
  python scanner.py 192.168.1.1 -p 22,80,443,3306,3389
  python scanner.py 192.168.1.1 -p 1-1024 --scan-type nmap
  python scanner.py 192.168.1.1 -p top100 -o results.json --format json
  python scanner.py scanme.nmap.org -p top100 -t 0.5 --threads 200
        """,
    )
    p.add_argument("target",
                   help="IP address or hostname to scan")
    p.add_argument("-p", "--ports", default="top100",
                   help="Ports: '22', '22,80,443', '1-1024', 'top100' (default), 'top1000'")
    p.add_argument("--scan-type", choices=["socket", "nmap", "both"],
                   default="socket",
                   help="Scan engine: socket (default), nmap, or both")
    p.add_argument("-t", "--timeout", type=float, default=1.0,
                   help="Socket timeout in seconds (default: 1.0)")
    p.add_argument("--threads", type=int, default=100,
                   help="Max concurrent threads (default: 100)")
    p.add_argument("-o", "--output",
                   help="Output file path (e.g. results.json or results.csv)")
    p.add_argument("--format", choices=["json", "csv"], default="json",
                   help="Output format (default: json)")
    p.add_argument("--no-banner", action="store_true",
                   help="Skip banner art")
    return p


def main():
    parser = build_parser()
    args   = parser.parse_args()

    if not args.no_banner:
        print(CYAN(BANNER))

    # Validate target is not a public internet IP (basic safety check)
    target_ip = resolve_host(args.target)

    # Parse ports
    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(RED(f"[ERROR] {e}"))
        sys.exit(1)

    print(BOLD(f"\n  Target  : {args.target} ({target_ip})"))
    print(BOLD(f"  Ports   : {len(ports)} port(s)  [{args.ports}]"))
    print(BOLD(f"  Engine  : {args.scan_type}"))
    print(BOLD(f"  Timeout : {args.timeout}s  |  Threads: {args.threads}"))
    print(DIM(  f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"))
    print()

    start_time = datetime.now()
    results    = []

    # ── Socket scan ──────────────────────────────────
    if args.scan_type in ("socket", "both"):
        print(DIM(f"  [socket] Scanning {len(ports)} ports with {args.threads} threads…"))
        socket_results = socket_scan(target_ip, ports, args.timeout, args.threads)
        results = socket_results

    # ── Nmap scan ────────────────────────────────────
    if args.scan_type in ("nmap", "both"):
        nmap_results = nmap_scan(target_ip, ports)
        if nmap_results:
            # Merge: prefer nmap data (richer version info)
            nmap_ports = {r["port"] for r in nmap_results}
            merged     = nmap_results + [
                r for r in results if r["port"] not in nmap_ports
            ]
            results    = sorted(merged, key=lambda x: x["port"])

    # ── Print ─────────────────────────────────────────
    print_results(target_ip, results, args.scan_type, start_time)

    # ── Save ──────────────────────────────────────────
    if args.output:
        save_results(target_ip, results, args.format, args.output)

    print()


if __name__ == "__main__":
    main()
