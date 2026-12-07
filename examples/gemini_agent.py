"""Example: Google Gemini model + Doorkeeper. Stdlib only, no google-genai package.

How it fits together — the same guard step as the Ollama / OpenAI / Anthropic
examples, using Gemini's generateContent wire format:
    Gemini (model, generativelanguage.googleapis.com)
        -> returns a functionCall part instead of text
        -> THIS LOOP intercepts it, it does NOT go straight to a tool
        -> Doorkeeper decides ALLOW / BLOCK / NEEDS_APPROVAL
        -> if ALLOW, Guard's output (already scanned/redacted) is sent
           back as a functionResponse part with {"result": ...}
        -> if BLOCK / NEEDS_APPROVAL, the functionResponse carries
           {"error": ...} and the tool was NOT run (NEEDS_APPROVAL can
           be approved in /admin, then re-run — see the README)

Setup:
    export GEMINI_API_KEY="AIza..."   # never put a key in code, and
                                      # never print it — this script
                                      # only sends it in a header
    python3 examples/gemini_agent.py --prompt "Read data/report.txt"

Notes / honest limits:
- Not tested against a live Gemini account in this VM (no API key here).
  The request/response shapes are the standard Gemini v1beta
  generateContent shapes: tools.functionDeclarations, model parts with
  functionCall (name, args), and follow-up user parts with
  functionResponse (name, response).
- If GEMINI_API_KEY is unset, this script exits with instructions
  instead of making an unauthenticated request.
- Guard runs in-process here, with mock tools by default. Pass --real-tools
  (or REAL_TOOLS=1) to use doorkeeper.real_tools.execute instead. Do NOT
  execute a tool a second time after an ALLOW — Guard's output is already
  the tool's (scanned) output.
- The loop caps at MAX_TURNS so a stubborn model cannot loop forever on
  a blocked call.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from doorkeeper.guard import Guard
from doorkeeper.integrations.gemini import (
    extract_function_calls,
    handle_function_calls,
    make_gemini_tools,
)

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
MAX_TURNS = 5
TOOLS = make_gemini_tools(("read_file", "query_db"))


def call_gemini(api_key, model, contents):
    model_quoted = urllib.parse.quote(model, safe="")
    url = f"{GEMINI_API_BASE}/{model_quoted}:generateContent"
    req = urllib.request.Request(
        url,
        data=json.dumps({"contents": contents, "tools": TOOLS}).encode(),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        print(f"Gemini request failed: HTTP {e.code} — {e.read().decode(errors='replace')[:500]}")
        raise SystemExit(1)
    except urllib.error.URLError as e:
        print(f"Gemini not reachable: {e}")
        raise SystemExit(1)


def _extract_text(response_data):
    candidates = response_data.get("candidates") or []
    if not candidates:
        return ""
    parts = (candidates[0].get("content") or {}).get("parts") or []
    return "".join(p.get("text", "") for p in parts if isinstance(p, dict) and "text" in p)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--model", default="gemini-2.5-flash")
    p.add_argument("--prompt", required=True)
    p.add_argument("--agent-key", default="key-research-123")
    p.add_argument("--real-tools", action="store_true",
                   default=os.environ.get("REAL_TOOLS", "") == "1")
    p.add_argument("--scanner", default=os.environ.get("SCANNER", "regex"),
                   choices=("regex", "classifier"))
    args = p.parse_args()

    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        print("GEMINI_API_KEY is not set.")
        print("Set it, then re-run, e.g.:")
        print('  export GEMINI_API_KEY="AIza..."')
        print('  python3 examples/gemini_agent.py --prompt "Read data/report.txt"')
        raise SystemExit(1)

    executor = None
    if args.real_tools:
        from doorkeeper.real_tools import execute as real_execute
        executor = real_execute

    guard = Guard(executor=executor, scanner=args.scanner)
    contents = [{"role": "user", "parts": [{"text": args.prompt}]}]

    for _ in range(MAX_TURNS):
        data = call_gemini(api_key, args.model, contents)
        candidates = data.get("candidates") or []
        if not candidates:
            print("(no candidates returned by Gemini)")
            return
        model_content = candidates[0].get("content") or {"role": "model", "parts": []}
        contents.append(model_content)

        calls = extract_function_calls(data)
        if not calls:
            print(_extract_text(data))
            return

        turn = handle_function_calls(guard, args.agent_key, calls)
        for fc, part in zip(calls, turn["parts"]):
            resp = part["functionResponse"]["response"]
            status = "ALLOW" if "result" in resp else "BLOCK/APPROVAL"
            print(f"[guard] {fc.get('name')} {fc.get('args', {})} -> {status}")
        contents.append(turn)

    print("(stopped after max turns)")


if __name__ == "__main__":
    main()
