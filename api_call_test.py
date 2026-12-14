"""api_call_test.py - the "one Python API call" for the AI part of session 2.

It sends one short prompt to the Claude API so the collector can see a script
(python.exe, not a browser) talking to api.anthropic.com.
Needs ANTHROPIC_API_KEY in your .env file (see the guide).
"""
import time

import anthropic
from dotenv import load_dotenv

load_dotenv()
client = anthropic.Anthropic()

for i in range(3):  # a few calls over ~1 minute so at least one 10-second snapshot catches it
    response = client.messages.create(
        model="claude-opus-5-5",
        max_tokens=1000,
        output_config={"effort": "low"},
        messages=[{"role": "user", "content": "In one sentence, what is shadow AI in a bank?"}],
    )
    if response.stop_reason == "refusal":
        print("The model declined this request.")
    else:
        print(next(b.text for b in response.content if b.type == "text"))
    time.sleep(20)
