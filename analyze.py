"""analyze.py - run the three rule-based detectors and score them against ground_truth.csv.

Detector 1 (network): flags known AI domains (from DNS cache, browser history and reverse DNS)
                      and known local AI ports (e.g. Ollama on 11434).
Detector 2 (process): flags known AI process names (ChatGPT, Claude, Ollama desktop apps ...).
Detector 3 (combined): flags a window if detector 1 OR detector 2 flags it.
Detector 4 (rules + LLM, optional): detector 3 plus indicators the LLM labelled as AI
                      (results/llm_labels.csv, made by llm_classify.py).

Scoring, for each row of ground_truth.csv:
  AI row      -> FOUND if the detector flagged that row's `tool` inside [start, end], else MISSED.
  normal row  -> FALSE ALARM if the detector flagged any AI tool inside [start, end], else ok.

Run from the terminal:  python analyze.py      (or open notebooks/analysis.ipynb)
Writes (safe to commit, no IPs or raw logs):
  results/results_table.csv, results/results_table.md, results/summary.md,
  results/unknown_indicators.csv   (input for llm_classify.py; review before committing)
"""

import os

import pandas as pd

import rules

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "data", "raw")
RESULTS = os.path.join(HERE, "results")
GT_PATH = os.path.join(HERE, "ground_truth.csv")
DETECTORS = ["D1_network", "D2_process", "D3_combined"]

# Process names that are just the OS or the browser: never interesting to the LLM
BORING_PROCESSES = {
    "", "system", "idle", "svchost.exe", "services.exe", "lsass.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "smss.exe", "explorer.exe", "dwm.exe", "conhost.exe", "runtimebroker.exe",
    "searchhost.exe", "taskhostw.exe", "kernel_task", "launchd", "windowserver", "registry",
    "fontdrvhost.exe", "sihost.exe", "ctfmon.exe", "dllhost.exe", "backgroundtaskhost.exe",
}


def _read(name):
    path = os.path.join(RAW, name)
    if not os.path.exists(path):
        return pd.DataFrame()
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def load_events():
    """One table of everything observed: time, source, kind (domain/process/port), value."""
    parts = []
    conns = _read("connections.csv")
    dns = _read("dns_cache.csv")
    ip_to_host = {}
    if not dns.empty:
        ip_to_host = dns.drop_duplicates("ip", keep="last").set_index("ip")["host"].to_dict()
        parts.append(pd.DataFrame({"time": dns["time"], "source": "dns_cache", "kind": "domain",
                                   "value": dns["host"].str.lower()}))
    if not conns.empty:
        host = conns["remote_ip"].map(ip_to_host).fillna("")
        host = host.where(host != "", conns["reverse_dns"])
        parts.append(pd.DataFrame({"time": conns["time"], "source": "connection", "kind": "domain",
                                   "value": host.str.lower()}))
        parts.append(pd.DataFrame({"time": conns["time"], "source": "connection", "kind": "port",
                                   "value": conns["remote_port"]}))
    procs = _read("processes.csv")
    if not procs.empty:
        parts.append(pd.DataFrame({"time": procs["time"], "source": "process", "kind": "process",
                                   "value": procs["process"]}))
    hist = _read("browser_history.csv")
    if not hist.empty:
        parts.append(pd.DataFrame({"time": hist["time"], "source": "browser_history", "kind": "domain",
                                   "value": hist["domain"].str.lower()}))
    if not parts:
        raise FileNotFoundError(f"No raw data in {RAW}. Run collect.py first.")
    ev = pd.concat(parts, ignore_index=True)
    ev = ev[ev["value"] != ""].copy()
    ev["time"] = pd.to_datetime(ev["time"])
    return ev


def label_events(ev, extra_domains=None, extra_processes=None):
    """Add one column per detector: the AI tool label it assigns to each event, or None."""
    extra_domains = extra_domains or {}
    extra_processes = extra_processes or {}
    ev = ev.copy()
    is_dom, is_proc, is_port = ev["kind"] == "domain", ev["kind"] == "process", ev["kind"] == "port"
    ev["D1_network"] = None
    ev.loc[is_dom, "D1_network"] = ev.loc[is_dom, "value"].map(rules.match_domain)
    ev.loc[is_port, "D1_network"] = ev.loc[is_port, "value"].map(
        lambda p: rules.AI_LOCAL_PORTS.get(int(p)) if str(p).isdigit() else None)
    ev["D2_process"] = None
    ev.loc[is_proc, "D2_process"] = ev.loc[is_proc, "value"].map(rules.match_process)
    ev["D3_combined"] = ev["D1_network"].where(ev["D1_network"].notna(), ev["D2_process"])
    if extra_domains or extra_processes:
        llm = pd.Series([None] * len(ev), index=ev.index, dtype=object)
        llm[is_dom] = ev.loc[is_dom, "value"].map(extra_domains)
        llm[is_proc] = ev.loc[is_proc, "value"].str.lower().map(extra_processes)
        ev["D4_rules_plus_llm"] = ev["D3_combined"].where(ev["D3_combined"].notna(), llm)
    return ev


def load_ground_truth(path=GT_PATH):
    gt = pd.read_csv(path, dtype=str, keep_default_na=False)
    gt = gt[gt["start"].str.strip() != ""].copy()
    gt["start"] = pd.to_datetime(gt["start"])
    gt["end"] = pd.to_datetime(gt["end"])
    gt["is_ai"] = gt["is_ai"].str.strip().str.lower().isin(["yes", "y", "1", "true"])
    gt["tool"] = gt["tool"].str.strip().str.lower()
    return gt.reset_index(drop=True)


def evaluate(ev, gt, detectors=None):
    """Per ground-truth row and detector: FOUND / MISSED (AI rows) or ok / FALSE ALARM (normal rows)."""
    detectors = detectors or [d for d in ev.columns if d.startswith("D")]
    rows = []
    for _, g in gt.iterrows():
        win = ev[(ev["time"] >= g["start"]) & (ev["time"] <= g["end"])]
        row = {"session": g["session"], "app": g["app"], "tool": g["tool"],
               "is_ai": "yes" if g["is_ai"] else "no"}
        for d in detectors:
            flagged = set(win[d].dropna())
            if g["is_ai"]:
                row[d] = "FOUND" if g["tool"] in flagged else "MISSED"
            else:
                row[d] = ("FALSE ALARM: " + ", ".join(sorted(flagged))) if flagged else "ok"
        rows.append(row)
    return pd.DataFrame(rows)


def summarise(table):
    detectors = [c for c in table.columns if c.startswith("D")]
    ai, normal = table[table["is_ai"] == "yes"], table[table["is_ai"] == "no"]
    out = []
    for d in detectors:
        found = (ai[d] == "FOUND").sum()
        fa = normal[d].str.startswith("FALSE ALARM").sum()
        out.append({"detector": d,
                    "AI tools found": f"{found}/{len(ai)}",
                    "recall": round(found / len(ai), 2) if len(ai) else None,
                    "normal apps wrongly flagged": f"{fa}/{len(normal)}",
                    "false alarm rate": round(fa / len(normal), 2) if len(normal) else None})
    return pd.DataFrame(out)


def unknown_indicators(ev, gt, top=150):
    """Domains and process names seen during the sessions that no rule recognised."""
    in_window = pd.Series(False, index=ev.index)
    for _, g in gt.iterrows():
        in_window |= (ev["time"] >= g["start"]) & (ev["time"] <= g["end"])
    u = ev[in_window & ev["D3_combined"].isna() & ev["kind"].isin(["domain", "process"])].copy()
    u = u[~u["value"].str.lower().isin(BORING_PROCESSES)]
    u = u[~u["value"].str.match(r"^[0-9.:a-f]+$")]  # bare IPs carry no name for the LLM to judge
    counts = (u.groupby(["kind", "value"]).size().reset_index(name="count")
              .sort_values("count", ascending=False).head(top))
    return counts.reset_index(drop=True)


def to_markdown(df):
    """Small markdown table writer (avoids an extra dependency)."""
    cols = list(df.columns)
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
    return "\n".join(lines) + "\n"


def load_llm_labels():
    path = os.path.join(RESULTS, "llm_labels.csv")
    if not os.path.exists(path):
        return {}, {}
    lab = pd.read_csv(path, dtype=str, keep_default_na=False)
    lab = lab[lab["is_ai_tool"].str.lower() == "true"]
    dom = lab[lab["kind"] == "domain"]
    proc = lab[lab["kind"] == "process"]
    return (dict(zip(dom["value"].str.lower(), dom["tool_label"].str.lower())),
            dict(zip(proc["value"].str.lower(), proc["tool_label"].str.lower())))


def run(save=True):
    ev = load_events()
    gt = load_ground_truth()
    extra_d, extra_p = load_llm_labels()
    ev = label_events(ev, extra_d, extra_p)
    table = evaluate(ev, gt)
    summary = summarise(table)
    unknown = unknown_indicators(ev, gt)
    if save:
        os.makedirs(RESULTS, exist_ok=True)
        table.to_csv(os.path.join(RESULTS, "results_table.csv"), index=False)
        with open(os.path.join(RESULTS, "results_table.md"), "w", encoding="utf-8") as f:
            f.write(to_markdown(table))
        with open(os.path.join(RESULTS, "summary.md"), "w", encoding="utf-8") as f:
            f.write(to_markdown(summary))
        unknown.to_csv(os.path.join(RESULTS, "unknown_indicators.csv"), index=False)
    return ev, gt, table, summary, unknown


if __name__ == "__main__":
    pd.set_option("display.width", 200)
    pd.set_option("display.max_columns", 20)
    _, _, table, summary, unknown = run()
    print(table.to_string(index=False))
    print()
    print(summary.to_string(index=False))
    print(f"\n{len(unknown)} unrecognised indicators saved to results/unknown_indicators.csv")
