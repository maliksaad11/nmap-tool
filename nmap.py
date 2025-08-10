#!/usr/bin/env python3
"""
mini_nmap.py - simple Nmap-like port scanner + banner grab
Usage:
    python3 mini_nmap.py -t target.example.com -p 1-1024 -T 200 --timeout 1.5

This is for educational purposes (lab / assignment). Only scan hosts you are authorized to test.
"""
import socket
import argparse
import concurrent.futures
import json
import time

# common ports mapping (extend as needed)
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s",
    1723: "pptp", 3306: "mysql", 3389: "rdp", 5900: "vnc", 8080: "http-proxy",
}

def parse_ports(ports_str):
    """Parse port range like 1-1000 or comma separated 22,80,443"""
    ports = set()
    parts = ports_str.split(',')
    for p in parts:
        p = p.strip()
        if '-' in p:
            a, b = p.split('-', 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(p))
    return sorted(ports)

def grab_banner(ip, port, timeout=1.0):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        try:
            # send a short message for some protocols (HTTP)
            if port in (80, 8080, 8000, 8888):
                s.send(b"GET / HTTP/1.0\r\n\r\n")
            data = s.recv(1024)
            return data.decode(errors='ignore').strip()
        except Exception:
            return ""
        finally:
            s.close()
    except Exception:
        return None  # connection failed / closed

def scan_port(ip, port, timeout=1.0, do_banner=True):
    result = {"port": port, "open": False, "service": COMMON_PORTS.get(port, "") , "banner": ""}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        conn = sock.connect_ex((ip, port))
        if conn == 0:
            result["open"] = True
            if not result["service"]:
                result["service"] = ""
            if do_banner:
                banner = grab_banner(ip, port, timeout=timeout)
                if banner is None:
                    result["banner"] = ""
                else:
                    result["banner"] = banner
        sock.close()
    except Exception as e:
        result["error"] = str(e)
    return result

def main():
    parser = argparse.ArgumentParser(description="Mini Nmap-like TCP scanner (educational).")
    parser.add_argument("-t", "--target", required=True, help="Target hostname or IP")
    parser.add_argument("-p", "--ports", default="1-1024", help="Ports (e.g. 22,80,443 or 1-1024)")
    parser.add_argument("-T", "--threads", type=int, default=100, help="Number of threads")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds")
    parser.add_argument("--no-banner", action="store_true", help="Disable banner grabbing")
    parser.add_argument("-o", "--output", default="scan_results.json", help="Output JSON filename")
    args = parser.parse_args()

    target = args.target
    try:
        ip = socket.gethostbyname(target)
    except Exception as e:
        print(f"Error resolving {target}: {e}")
        return

    ports = parse_ports(args.ports)
    print(f"Target: {target} -> {ip}")
    print(f"Scanning {len(ports)} ports with {args.threads} threads (timeout={args.timeout}s)...")

    start = time.time()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as exe:
        futures = []
        for port in ports:
            futures.append(exe.submit(scan_port, ip, port, args.timeout, not args.no_banner))
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res["open"]:
                print(f"[OPEN] {res['port']}\t{res.get('service','')}\t{(res['banner'][:120] + '...') if res['banner'] else ''}")
            results.append(res)
    elapsed = time.time() - start
    print(f"Scan completed in {elapsed:.2f}s. Writing results to {args.output}")

    out = {
        "target": target,
        "ip": ip,
        "ports_scanned": len(ports),
        "elapsed_seconds": elapsed,
        "results": results
    }
    with open(args.output, "w") as f:
        json.dump(out, f, indent=2)

if __name__ == "__main__":
    main()
