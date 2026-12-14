"""collect.py - log processes and network connections on YOUR OWN laptop.

Every N seconds (default 10) it appends to three CSV files in data/raw/:
  processes.csv    time, session, pid, process name
  connections.csv  time, session, pid, process, remote ip, remote port, status, reverse-DNS host
  dns_cache.csv    (Windows only) host names your computer looked up, and their IPs

Usage (from the repo folder, with your virtual environment active):
  python collect.py --session S1 --minutes 45
  Stop early with Ctrl+C. Everything written so far is kept.

On macOS, run it with sudo so it can see every connection:
  sudo .venv/bin/python collect.py --session S1 --minutes 45

Privacy: these raw files show which sites and apps you used. data/raw/ is in
.gitignore so it is never pushed. Only aggregated results go to GitHub.
"""

import argparse
import collections
import concurrent.futures
import csv
import datetime as dt
import os
import platform
import socket
import subprocess
import sys
import time

import psutil

RAW_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "raw")
IS_WINDOWS = platform.system() == "Windows"

Conn = collections.namedtuple("Conn", "pid raddr status")
_dns_cache = {}
_dns_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)


def now():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def reverse_dns(ip, timeout=1.0):
    """Reverse-resolve an IP to a host name (cached). Often returns a CDN name or nothing."""
    if ip in _dns_cache:
        return _dns_cache[ip]
    future = _dns_pool.submit(socket.gethostbyaddr, ip)
    try:
        host = future.result(timeout=timeout)[0]
    except Exception:
        host = ""
    _dns_cache[ip] = host
    return host


def open_writer(name, header):
    path = os.path.join(RAW_DIR, name)
    new = not os.path.exists(path)
    f = open(path, "a", newline="", encoding="utf-8")
    w = csv.writer(f)
    if new:
        w.writerow(header)
    return f, w


def process_names():
    names = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            names[p.info["pid"]] = p.info["name"] or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return names


def list_connections():
    """All inet connections. Falls back to per-process lookups if the OS refuses (macOS without sudo)."""
    try:
        return psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        conns = []
        for p in psutil.process_iter(["pid"]):
            try:
                getter = getattr(p, "net_connections", None) or p.connections
                for c in getter(kind="inet"):
                    conns.append(Conn(p.pid, c.raddr, c.status))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return conns


def windows_dns_cache():
    """Read the Windows DNS client cache: which host names were looked up and their IPs."""
    cmd = [
        "powershell", "-NoProfile", "-Command",
        "Get-DnsClientCache | Where-Object { $_.Type -eq 1 -or $_.Type -eq 28 } | "
        "Select-Object Entry,Data | ConvertTo-Csv -NoTypeInformation",
    ]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return []
    rows = list(csv.DictReader(out.splitlines()))
    return [(r.get("Entry", ""), r.get("Data", "")) for r in rows if r.get("Entry")]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--session", required=True, help="session label, e.g. S1")
    ap.add_argument("--minutes", type=float, default=45, help="how long to run (default 45)")
    ap.add_argument("--interval", type=float, default=10, help="seconds between snapshots (default 10)")
    args = ap.parse_args()

    os.makedirs(RAW_DIR, exist_ok=True)
    pf, pw = open_writer("processes.csv", ["time", "session", "pid", "process"])
    cf, cw = open_writer("connections.csv",
                         ["time", "session", "pid", "process", "remote_ip", "remote_port", "status", "reverse_dns"])
    df_, dw = open_writer("dns_cache.csv", ["time", "session", "host", "ip"]) if IS_WINDOWS else (None, None)
    seen_dns = set()

    end = time.time() + args.minutes * 60
    ticks = 0
    print(f"[{now()}] Collecting session {args.session} for {args.minutes} min every {args.interval} s. Ctrl+C to stop.")
    try:
        while time.time() < end:
            t0 = time.time()
            stamp = now()
            names = process_names()
            for pid, name in names.items():
                pw.writerow([stamp, args.session, pid, name])

            n_conn = 0
            for c in list_connections():
                if not c.raddr:
                    continue
                ip, port = c.raddr.ip, c.raddr.port
                cw.writerow([stamp, args.session, c.pid or "", names.get(c.pid, ""), ip, port, c.status,
                             reverse_dns(ip)])
                n_conn += 1

            if IS_WINDOWS and ticks % 3 == 0:  # DNS cache every ~30 s
                for host, ip in windows_dns_cache():
                    if (host, ip) not in seen_dns:
                        seen_dns.add((host, ip))
                        dw.writerow([stamp, args.session, host, ip])
                df_.flush()

            pf.flush()
            cf.flush()
            ticks += 1
            print(f"[{stamp}] snapshot {ticks}: {len(names)} processes, {n_conn} connections", flush=True)
            time.sleep(max(0, args.interval - (time.time() - t0)))
    except KeyboardInterrupt:
        print("\nStopped by you.")
    finally:
        for f in (pf, cf, df_):
            if f:
                f.close()
    print(f"Done. Files are in {RAW_DIR}")


if __name__ == "__main__":
    sys.exit(main())
