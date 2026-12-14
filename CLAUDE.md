# Notes for Claude Code

Pilot for shadow-AI discovery on one personal Windows laptop (Python 3, pandas, psutil).

- `collect.py` logs processes, connections and the Windows DNS cache to `data/raw/` every 10 s.
- `browser_history.py` exports visited domains to `data/raw/browser_history.csv`.
- `rules.py` holds the known AI domains, process names and ports.
- `analyze.py` builds detectors D1 (network), D2 (process), D3 (combined), D4 (rules + LLM labels) and scores them against `ground_truth.csv`. The notebook in `notebooks/` calls it.
- `llm_classify.py` sends unrecognised domain and process names to the Claude API; key in `.env`.

Rules: never commit `.env`, `data/raw/` or anything with IP addresses. Keep the code simple enough for a beginner to read. Explain changes in plain language.
