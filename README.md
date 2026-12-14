# Shadow AI discovery: a one-laptop pilot

**Question.** How well can simple endpoint signals (network destinations and process names) find generative-AI tools that staff use without approval, and does an LLM classifier catch what fixed rules miss? In regulated finance, unapproved AI use can mean customer or supervisory data leaving the organisation without a record, so the first control is knowing that the use happened.

**Status.** Small pilot run on my personal laptop over [N] sessions ([total minutes] minutes) in December 2026, ahead of the AIM Intelligence fellowship (Defensive Security track, Shadow AI Discovery).

## Setup

- One personal Windows 11 laptop. No work or employer device, and no employer data, was used.
- `collect.py` saved every 10 seconds: running process names, open network connections (remote IP, port, reverse DNS) and the Windows DNS client cache (host names the laptop looked up). `browser_history.py` added the domains visited during the sessions.
- I used each app for about 6 minutes, one at a time, and wrote the start and end times in `ground_truth.csv`.
  - AI tools: [ChatGPT web, Claude, Perplexity, Gemini, Copilot, a Python script calling the Claude API, Ollama running a local model]
  - Normal apps: [Excel, Outlook, Teams or Zoom, a news site, Spotify, Tableau]
- Detectors (`rules.py`, `analyze.py`):
  - **D1 network**: known AI domains and the local Ollama port
  - **D2 process**: known AI process names
  - **D3 combined**: D1 or D2
  - **D4 rules + LLM**: D3 plus domains and process names that Claude labelled as AI tools when the rules did not recognise them (`llm_classify.py`)

## Results

[Paste results/summary.md here]

[Paste results/results_table.md here]

**What I found.** [2 to 4 sentences. For example: which tools only the network detector caught, why process names miss browser-based AI, which normal app caused a false alarm and why, and whether the LLM step helped or added noise.]

## Limits

- One laptop, one user, [N] short sessions. The numbers describe this pilot only and say nothing yet about a real organisation.
- Reverse DNS of shared CDN addresses is unreliable, so the network detector depends on the DNS cache and browser history. Encrypted DNS (DoH) in the browser can hide lookups from the DNS cache.
- Fixed domain and process lists go out of date quickly, and some AI features live inside normal apps (for example Copilot in Office or Teams), which this method cannot separate from normal use.
- I labelled the ground truth myself, and apps were used one at a time, which is cleaner than real work.

## Next steps in the fellowship

- Scale from one laptop to a realistic environment: proxy, DNS and endpoint (EDR) logs across many users, with a labelled sample.
- Add signals that survive encryption and renaming: TLS SNI, traffic volume and timing, browser extension inventories, and API keys or SDKs found in code.
- Test the LLM classifier properly: accuracy on a larger labelled set, cost per thousand indicators, and robustness to adversarial names.
- Map detections to what a bank supervisor would need: an inventory of AI use, data-leak risk per tool, and evidence for model-risk and third-party-risk reviews.

## Related work

[One sentence and citation from COMPASS, When Context Flips, or sudo rm -rf agentic_security.]

## How to run

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt
python collect.py --session S1 --minutes 45
python browser_history.py --since "2026-12-14 09:00"
python analyze.py               # or open notebooks/analysis.ipynb
python llm_classify.py          # needs ANTHROPIC_API_KEY in .env
python analyze.py               # now includes D4
```

Raw logs stay in `data/raw/`, which is git-ignored. Only aggregated results in `results/` are published.
