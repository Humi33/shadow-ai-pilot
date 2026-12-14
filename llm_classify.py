"""llm_classify.py - ask Claude whether each UNRECOGNISED domain / process name is an AI tool.

Input : results/unknown_indicators.csv  (made by analyze.py: what the rules did not recognise)
Output: results/llm_labels.csv          (value, kind, is_ai_tool, tool_label, confidence, reason)
Then re-run analyze.py (or the notebook): it adds detector D4 = rules + LLM and scores it
against ground_truth.csv, so you can see whether the LLM finds tools the rules missed
and whether it adds false alarms.

Only domain names and process names are sent (no IPs, no timestamps, no URLs).
Look through results/unknown_indicators.csv first and delete any row you do not want to send.

Setup: put ANTHROPIC_API_KEY=... in a .env file in this folder (never commit it).
Usage:
  python llm_classify.py --dry-run     # show what would be sent, no API call, no cost
  python llm_classify.py               # classify (a few cents for ~150 indicators)
"""

import argparse
import json
import os
import sys

import pandas as pd
from dotenv import load_dotenv

HERE = os.path.dirname(os.path.abspath(__file__))
IN_PATH = os.path.join(HERE, "results", "unknown_indicators.csv")
OUT_PATH = os.path.join(HERE, "results", "llm_labels.csv")
MODEL = "claude-opus-5-5"
BATCH = 50

SYSTEM = (
    "You help a security analyst find 'shadow AI': generative-AI tools used without approval on a "
    "work laptop. You will get domain names and process names observed on one Windows laptop. "
    "For each one, decide whether it belongs to a generative-AI tool or service (chatbots, AI "
    "assistants, LLM APIs, local LLM runtimes, AI coding assistants, AI image/voice tools). "
    "CDNs, analytics, ad networks, operating-system components and ordinary apps are NOT AI tools, "
    "even if the company also sells AI elsewhere (e.g. a generic google.com or microsoft.com "
    "domain is not an AI tool by itself). If an indicator is an AI tool, give a short lower-case "
    "tool_label using these names when they fit: chatgpt, openai_api, claude, anthropic_api, "
    "gemini, gemini_api, copilot, perplexity, ollama, lmstudio, deepseek, mistral, huggingface. "
    "Otherwise use 'none'. Be conservative: say not AI when unsure, with low confidence."
)

SCHEMA = {
    "type": "object",
    "properties": {
        "labels": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "is_ai_tool": {"type": "boolean"},
                    "tool_label": {"type": "string"},
                    "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                    "reason": {"type": "string"},
                },
                "required": ["value", "is_ai_tool", "tool_label", "confidence", "reason"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["labels"],
    "additionalProperties": False,
}


def build_prompt(batch):
    lines = [f"- [{r.kind}] {r.value}" for r in batch.itertuples()]
    return ("Classify each indicator below. Return one label per line, with `value` copied exactly.\n\n"
            + "\n".join(lines))


def classify(client, batch):
    response = client.beta.messages.create(
        model=MODEL,
        max_tokens=16000,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",  # if the model declines, the API retries on a fallback model
        output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}},
        system=SYSTEM,
        messages=[{"role": "user", "content": build_prompt(batch)}],
    )
    if response.stop_reason == "refusal":
        print("  The model declined this batch; skipping it.")
        return []
    if response.stop_reason == "max_tokens":
        print("  Answer was cut off; try a smaller --batch.")
        return []
    text = next(b.text for b in response.content if b.type == "text")
    return json.loads(text)["labels"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="print the prompts, do not call the API")
    ap.add_argument("--top", type=int, default=150, help="max indicators to send (most frequent first)")
    ap.add_argument("--batch", type=int, default=BATCH)
    args = ap.parse_args()

    if not os.path.exists(IN_PATH):
        sys.exit("results/unknown_indicators.csv not found. Run analyze.py first.")
    todo = pd.read_csv(IN_PATH, dtype=str, keep_default_na=False).head(args.top)
    batches = [todo.iloc[i:i + args.batch] for i in range(0, len(todo), args.batch)]
    print(f"{len(todo)} indicators in {len(batches)} batch(es), model {MODEL}")

    if args.dry_run:
        print("\n--- system prompt ---\n" + SYSTEM)
        for b in batches:
            print("\n--- user prompt ---\n" + build_prompt(b))
        return

    load_dotenv(os.path.join(HERE, ".env"))
    import anthropic  # imported here so --dry-run works without the package configured
    client = anthropic.Anthropic()

    labels = []
    for i, b in enumerate(batches, 1):
        print(f"Batch {i}/{len(batches)} ...")
        try:
            labels += classify(client, b)
        except anthropic.AuthenticationError:
            sys.exit("API key missing or wrong. Check ANTHROPIC_API_KEY in your .env file.")
        except anthropic.PermissionDeniedError as e:
            sys.exit(f"Permission denied (often: no credit on the account): {e}")
        except anthropic.RateLimitError:
            sys.exit("Rate limited. Wait a minute and run again.")
        except anthropic.APIStatusError as e:
            sys.exit(f"API error {e.status_code}: {e.message}")
        except anthropic.APIConnectionError:
            sys.exit("Could not reach the API. Check your internet connection.")

    lab = pd.DataFrame(labels)
    if lab.empty:
        sys.exit("No labels returned.")
    out = todo.merge(lab, on="value", how="left")
    out["is_ai_tool"] = out["is_ai_tool"].fillna(False).astype(bool)
    out.to_csv(OUT_PATH, index=False)
    ai = out[out["is_ai_tool"]]
    print(f"\nSaved {len(out)} labels to {OUT_PATH}. The LLM marked {len(ai)} as AI tools:")
    if not ai.empty:
        print(ai[["kind", "value", "tool_label", "confidence"]].to_string(index=False))
    print("\nNow re-run: python analyze.py   (adds detector D4_rules_plus_llm)")


if __name__ == "__main__":
    main()
