"""Known AI indicators used by the rule-based detectors.

Each entry maps a pattern to a canonical tool label. The labels must match the
`tool` column in ground_truth.csv so the evaluation can tell found from missed.

Domain patterns match the end of a host name: "openai.com" matches
"chatgpt.openai.com" and "api.openai.com" but not "notopenai.com".
Process patterns match the start of a lower-cased process name.
"""

AI_DOMAINS = {
    # ChatGPT / OpenAI
    "chatgpt.com": "chatgpt",
    "chat.openai.com": "chatgpt",
    "oaistatic.com": "chatgpt",
    "oaiusercontent.com": "chatgpt",
    "api.openai.com": "openai_api",
    "openai.com": "chatgpt",
    # Claude / Anthropic
    "claude.ai": "claude",
    "claudeusercontent.com": "claude",
    "api.anthropic.com": "anthropic_api",
    "anthropic.com": "claude",
    # Gemini / Google AI
    "gemini.google.com": "gemini",
    "bard.google.com": "gemini",
    "aistudio.google.com": "gemini",
    "generativelanguage.googleapis.com": "gemini_api",
    # Copilot / Microsoft
    "copilot.microsoft.com": "copilot",
    "copilot.cloud.microsoft": "copilot",
    "sydney.bing.com": "copilot",
    "githubcopilot.com": "copilot",
    # Perplexity
    "perplexity.ai": "perplexity",
    "pplx.ai": "perplexity",
    # Others often seen in shadow-AI inventories
    "deepseek.com": "deepseek",
    "mistral.ai": "mistral",
    "huggingface.co": "huggingface",
    "poe.com": "poe",
    "character.ai": "character_ai",
    "grok.com": "grok",
    "x.ai": "grok",
    "meta.ai": "meta_ai",
    "you.com": "you",
    "ollama.com": "ollama",
}

AI_PROCESSES = {
    "chatgpt": "chatgpt",          # ChatGPT desktop app
    "claude": "claude",            # Claude desktop app
    "perplexity": "perplexity",    # Perplexity desktop app
    "copilot": "copilot",          # Windows Copilot app
    "ollama": "ollama",            # Ollama server and CLI
    "lm studio": "lmstudio",
    "lmstudio": "lmstudio",
    "gpt4all": "gpt4all",
    "cursor": "cursor",
}

# Local AI servers that listen on a known port (useful when the process name is renamed)
AI_LOCAL_PORTS = {
    11434: "ollama",
    1234: "lmstudio",
}


def match_domain(host):
    """Return the tool label for a host name, or None."""
    if not isinstance(host, str) or not host:
        return None
    host = host.lower().rstrip(".")
    # longest pattern first, so "api.openai.com" wins over "openai.com"
    for pattern in sorted(AI_DOMAINS, key=len, reverse=True):
        if host == pattern or host.endswith("." + pattern):
            return AI_DOMAINS[pattern]
    return None


def match_process(name):
    """Return the tool label for a process name, or None."""
    if not isinstance(name, str) or not name:
        return None
    name = name.lower()
    if name.endswith(".exe"):
        name = name[:-4]
    for pattern in sorted(AI_PROCESSES, key=len, reverse=True):
        if name == pattern or name.startswith(pattern):
            return AI_PROCESSES[pattern]
    return None
