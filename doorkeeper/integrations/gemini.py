"""Doorkeeper + Google Gemini — GenerateContent REST API and google-genai SDK.

Two entry points, matching ``doorkeeper.integrations.openai``:

1. Gemini GenerateContent REST API (stdlib only — no ``google-genai`` needed).
   Use ``make_gemini_tools()`` to declare tools in a ``generateContent``
   request, ``extract_function_calls()`` to pull ``functionCall`` parts
   from the response, and ``handle_function_calls()`` to guard every
   call and shape the ``functionResponse`` turn::

       from doorkeeper.integrations.gemini import (
           make_gemini_tools, extract_function_calls, handle_function_calls,
       )

       calls = extract_function_calls(response_json)
       if calls:
           contents.append(handle_function_calls(guard, agent_key, calls))

2. Google GenAI SDK (``google-genai`` package, lazy import).
   ``make_genai_tool`` and ``guarded_genai_tools`` return typed Python
   callables with explicit signatures for ``google-genai`` automatic
   function calling (``GenerateContentConfig(tools=...)``)::

       from doorkeeper.integrations.gemini import guarded_genai_tools

       tools = guarded_genai_tools(guard, "key-research-123")
       # Pass tools to client.models.generate_content(..., config=...)

   If ``google-genai`` is not installed, those functions raise a clear
   ``ImportError`` with the install command. The REST helpers above work
   with stdlib only.
"""

from __future__ import annotations

import json

from ._common import guarded_call

_KNOWN_TOOLS = ("read_file", "query_db", "call_api", "run_command")

_DESCRIPTIONS = {
    "read_file": "Read a file inside the data/ sandbox.",
    "query_db": "Run a read-only query. Destructive queries need human approval.",
    "call_api": "Call an allowed internal API host.",
    "run_command": "Run an allowed sandboxed command.",
}

_GEMINI_DECLARATIONS = {
    "read_file": {
        "name": "read_file",
        "description": _DESCRIPTIONS["read_file"],
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "path": {
                    "type": "STRING",
                    "description": "Relative path inside the data/ sandbox.",
                },
            },
            "required": ["path"],
        },
    },
    "query_db": {
        "name": "query_db",
        "description": _DESCRIPTIONS["query_db"],
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "query": {
                    "type": "STRING",
                    "description": "SQL query to run against allowed tables.",
                },
            },
            "required": ["query"],
        },
    },
    "call_api": {
        "name": "call_api",
        "description": _DESCRIPTIONS["call_api"],
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "host": {
                    "type": "STRING",
                    "description": "Allowed internal API hostname.",
                },
                "endpoint": {
                    "type": "STRING",
                    "description": "Single-segment API endpoint path.",
                },
            },
            "required": ["host"],
        },
    },
    "run_command": {
        "name": "run_command",
        "description": _DESCRIPTIONS["run_command"],
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "command": {
                    "type": "STRING",
                    "description": "Allowed sandboxed command (ls or echo).",
                },
            },
            "required": ["command"],
        },
    },
}


def make_gemini_tools(tool_names=("read_file", "query_db", "call_api")):
    """Build Gemini ``tools`` payload (stdlib only).

    Returns ``[{"functionDeclarations": [...]}]`` ready to pass as
    ``"tools"`` in a Gemini ``generateContent`` request body.
    """
    declarations = []
    for name in tool_names:
        if name not in _GEMINI_DECLARATIONS:
            raise ValueError(
                f"unknown Doorkeeper tool: {name!r} "
                f"(known tools: {', '.join(_KNOWN_TOOLS)})"
            )
        declarations.append(dict(_GEMINI_DECLARATIONS[name]))
    return [{"functionDeclarations": declarations}]


def extract_function_calls(response_data):
    """Extract ``functionCall`` objects from a Gemini ``generateContent`` JSON dict."""
    if not isinstance(response_data, dict):
        return []
    candidates = response_data.get("candidates") or []
    if not candidates or not isinstance(candidates[0], dict):
        return []
    content = candidates[0].get("content") or {}
    parts = content.get("parts") or []
    calls = []
    for part in parts:
        if isinstance(part, dict) and isinstance(part.get("functionCall"), dict):
            calls.append(part["functionCall"])
    return calls


def _parse_function_call(function_call):
    """Normalise one Gemini ``functionCall`` dict into ``(name, args_dict)``."""
    if not isinstance(function_call, dict):
        raise ValueError(
            f"function_call must be a dict, got {type(function_call).__name__}"
        )
    name = function_call.get("name")
    if not name:
        raise ValueError(f"function_call has no name: {function_call!r}")
    raw_args = function_call.get("args", {})
    if isinstance(raw_args, dict):
        args = raw_args
    elif isinstance(raw_args, str):
        try:
            args = json.loads(raw_args) if raw_args.strip() else {}
        except json.JSONDecodeError:
            args = {}
    else:
        args = {}
    if not isinstance(args, dict):
        args = {}
    return str(name), args


def handle_function_call(guard, agent_key, function_call):
    """Guard one Gemini ``functionCall``; return a ``functionResponse`` part.

    On ALLOW, ``response`` contains ``{"result": <scanned output>}``.
    On BLOCK or NEEDS_APPROVAL, ``response`` contains ``{"error": <explanation>}``
    and the underlying tool never ran.
    """
    name, args = _parse_function_call(function_call)
    decision, text = guarded_call(guard, agent_key, name, args)
    payload = {"result": text} if decision == "ALLOW" else {"error": text}
    return {
        "functionResponse": {
            "name": name,
            "response": payload,
        }
    }


def handle_function_calls(guard, agent_key, function_calls):
    """Guard every ``functionCall`` and return a Gemini ``user`` content turn.

    Returns ``{"role": "user", "parts": [...]}`` ready to append to
    ``contents`` before the next ``generateContent`` call.
    """
    parts = [
        handle_function_call(guard, agent_key, fc)
        for fc in (function_calls or [])
    ]
    return {"role": "user", "parts": parts}


def _require_google_genai():
    try:
        from google import genai  # noqa: F401
    except ImportError as exc:  # pragma: no cover - exercised in tests via stub
        raise ImportError(
            "google-genai is not installed. Install it to use the "
            "Google GenAI SDK integration: pip install google-genai "
            "(the REST helpers in this module need no Google package at all)."
        ) from exc
    return genai


def _make_func(guard, agent_key, tool_name, description=None):
    """Create a typed Python callable for ``google-genai`` tool declarations."""
    doc = description or _DESCRIPTIONS[tool_name]
    if tool_name == "read_file":
        def read_file(path: str) -> str:
            _, text = guarded_call(guard, agent_key, "read_file", {"path": path})
            return text
        read_file.__doc__ = doc
        return read_file
    if tool_name == "query_db":
        def query_db(query: str) -> str:
            _, text = guarded_call(guard, agent_key, "query_db", {"query": query})
            return text
        query_db.__doc__ = doc
        return query_db
    if tool_name == "call_api":
        def call_api(host: str, endpoint: str = "status") -> str:
            _, text = guarded_call(
                guard, agent_key, "call_api",
                {"host": host, "endpoint": endpoint},
            )
            return text
        call_api.__doc__ = doc
        return call_api
    if tool_name == "run_command":
        def run_command(command: str) -> str:
            _, text = guarded_call(
                guard, agent_key, "run_command", {"command": command}
            )
            return text
        run_command.__doc__ = doc
        return run_command
    raise ValueError(f"unknown Doorkeeper tool: {tool_name!r}")


def make_genai_tool(guard, agent_key, tool_name, description=None):
    """Wrap one Doorkeeper tool as a ``google-genai`` callable.

    Args:
        guard: a ``doorkeeper.guard.Guard``.
        agent_key: the agent's key, e.g. ``"key-research-123"``.
        tool_name: one of ``read_file``, ``query_db``, ``call_api``,
            ``run_command``.
        description: tool docstring shown to Gemini. Defaults to a
            short built-in description per tool.

    Raises:
        ImportError: if ``google-genai`` is not installed.
        ValueError: if ``tool_name`` is not a known Doorkeeper tool.
    """
    if tool_name not in _KNOWN_TOOLS:
        raise ValueError(
            f"unknown Doorkeeper tool: {tool_name!r} "
            f"(known tools: {', '.join(_KNOWN_TOOLS)})"
        )
    _require_google_genai()
    return _make_func(guard, agent_key, tool_name, description=description)


def guarded_genai_tools(guard, agent_key, tool_names=("read_file", "query_db", "call_api")):
    """Guarded ``google-genai`` callables for the given agent, in one call.

    Defaults to the research agent's tools (no ``run_command``).
    """
    return [make_genai_tool(guard, agent_key, name) for name in tool_names]
