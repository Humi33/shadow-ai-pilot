"""browser_history.py - export the DOMAINS (not full URLs) you visited during the sessions.

Why: reverse DNS of an IP address often returns a CDN name (e.g. Cloudflare) instead of
chatgpt.com, so network logs alone miss web AI tools. Browser history is a second,
cleaner source of domain names for detector 1.

Run it AFTER your sessions (close the browser first, or it may be locked):
  python browser_history.py --since "2026-12-14 09:00"

Reads Chrome, Edge, Brave, Firefox (and Safari on Mac if Terminal has Full Disk Access).
Writes data/raw/browser_history.csv: time, browser, domain. Raw file stays local (.gitignore).
"""

import argparse
import csv
import datetime as dt
import glob
import os
import platform
import shutil
import sqlite3
import tempfile
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "data", "raw", "browser_history.csv")
HOME = os.path.expanduser("~")
SYSTEM = platform.system()


def candidate_files():
    """(browser, kind, path) for every history database we can find."""
    found = []
    if SYSTEM == "Windows":
        local = os.environ.get("LOCALAPPDATA", "")
        roaming = os.environ.get("APPDATA", "")
        chromium = {
            "chrome": os.path.join(local, "Google", "Chrome", "User Data"),
            "edge": os.path.join(local, "Microsoft", "Edge", "User Data"),
            "brave": os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data"),
        }
        firefox = os.path.join(roaming, "Mozilla", "Firefox", "Profiles")
    elif SYSTEM == "Darwin":
        sup = os.path.join(HOME, "Library", "Application Support")
        chromium = {
            "chrome": os.path.join(sup, "Google", "Chrome"),
            "edge": os.path.join(sup, "Microsoft Edge"),
            "brave": os.path.join(sup, "BraveSoftware", "Brave-Browser"),
        }
        firefox = os.path.join(sup, "Firefox", "Profiles")
        safari = os.path.join(HOME, "Library", "Safari", "History.db")
        if os.path.exists(safari):
            found.append(("safari", "safari", safari))
    else:  # Linux
        chromium = {
            "chrome": os.path.join(HOME, ".config", "google-chrome"),
            "chromium": os.path.join(HOME, ".config", "chromium"),
            "edge": os.path.join(HOME, ".config", "microsoft-edge"),
            "brave": os.path.join(HOME, ".config", "BraveSoftware", "Brave-Browser"),
        }
        firefox = os.path.join(HOME, ".mozilla", "firefox")
    for name, root in chromium.items():
        for path in glob.glob(os.path.join(root, "*", "History")):
            found.append((name, "chromium", path))
    for path in glob.glob(os.path.join(firefox, "*", "places.sqlite")):
        found.append(("firefox", "firefox", path))
    return found


QUERIES = {
    # Chromium: microseconds since 1601-01-01 UTC
    "chromium": ("SELECT v.visit_time, u.url FROM visits v JOIN urls u ON u.id = v.url",
                 lambda t: dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=t)),
    # Firefox: microseconds since 1970-01-01 UTC
    "firefox": ("SELECT v.visit_date, p.url FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id",
                lambda t: dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=t)),
    # Safari: seconds since 2001-01-01 UTC
    "safari": ("SELECT v.visit_time, i.url FROM history_visits v JOIN history_items i ON i.id = v.history_item",
               lambda t: dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=t)),
}


def read_db(kind, path):
    sql, to_time = QUERIES[kind]
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "h.sqlite")
        shutil.copy2(path, copy)  # copy so a running browser's lock does not matter
        con = sqlite3.connect(copy)
        try:
            for t, url in con.execute(sql):
                if not t or not url:
                    continue
                host = urlparse(url).hostname
                if not host:
                    continue
                local = to_time(t).astimezone().replace(tzinfo=None)  # your laptop's local time
                yield local, host.lower()
        finally:
            con.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--since", required=True, help='local time, e.g. "2026-12-14 09:00"')
    ap.add_argument("--until", default=None, help="optional local end time")
    args = ap.parse_args()
    since = dt.datetime.fromisoformat(args.since)
    until = dt.datetime.fromisoformat(args.until) if args.until else dt.datetime.max

    rows = []
    for browser, kind, path in candidate_files():
        try:
            n = 0
            for t, host in read_db(kind, path):
                if since <= t <= until:
                    rows.append((t.strftime("%Y-%m-%d %H:%M:%S"), browser, host))
                    n += 1
            print(f"{browser:8s} {n:5d} visits  ({path})")
        except Exception as e:  # locked, no permission (Safari), unknown schema
            print(f"{browser:8s} skipped: {e}  ({path})")

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["time", "browser", "domain"])
        w.writerows(sorted(rows))
    print(f"Wrote {len(rows)} visits to {OUT}")


if __name__ == "__main__":
    main()
