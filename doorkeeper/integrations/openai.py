"""Doorkeeper + OpenAI — Chat Completions tool calls and Agents SDK.

Two entry points, in order of how much of OpenAI's stack you use:

1. Chat Completions (stdlib only — no ``openai`` package needed).
   You already call the API yourself (see ``examples/openai_agent.py``);
   this module is the guard step for the tool calls the model returns::

       from doorkeeper.integrations.openai import handle_tool_calls

       tool_calls = msg["tool_calls"]          # from the model
       tool_messages = handle_tool_calls(guard, agent_key, tool_calls)
       messages.extend(tool_messages)         # role="tool", one per call

   Each returned message is a ``{"role": "tool", "tool_call_id": ...,
   "content": ...}`` dict. On ALLOW the content is the scanned tool
   output; on BLOCK / NEEDS_APPROVAL it is the explanation, and the
   tool never ran.

2. OpenAI Agents SDK (``openai-agents`` package, lazy import).
   ``make_agents_function_tool`` wraps an existing Agents SDK
   ``FunctionTool`` so its ``on_invoke_tool`` runs the guard first
   and only invokes the underlying tool on ALLOW::

       from doorkeeper.integrations.openai import make_agents_function_tool

       guarded = make_agents_function_tool(guard, "key-research-123", my_tool)

   If ``openai-agents`` is not installed, that function raises a
   clear ``ImportError`` with the install command. The Chat
   Completions helpers above work without any OpenAI package.
"""

from __future__ import annotations

import asyncio
import json

from ..policy import KNOWN_TOOLS
from ._common import format_decision, guarded_call


def _parse_tool_call(tool_call):
    """Normalise one Chat Completions tool_call dict.

    Accepts the standard shape (``{"id", "function": {"name",
    "arguments": "<json string>"}}``) and the looser
    ``{"name", "arguments": {...}}`` shape. Returns
    ``(call_id, name, args_dict)``.
    """
    if not isinstance(tool_call, dict):
        raise ValueError(f"tool_call must be a dict, got {type(tool_call).__name__}")
    fn = tool_call.get("function") or {}
    name = fn.get("name") or tool_call.get("name")
    raw_args = fn.get("arguments", tool_call.get("arguments", "{}"))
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
    if not name:
        raise ValueError(f"tool_call has no function name: {tool_call!r}")
    return tool_call.get("id"), str(name), args


def handle_tool_call(guard, agent_key, tool_call):
    """Guard one model-requested tool call; return a ``role="tool"`` message.

    The message content is the scanned tool output on ALLOW, or the
    block / approval explanation otherwise. The tool never runs on
    BLOCK or NEEDS_APPROVAL.
    """
    call_id, name, args = _parse_tool_call(tool_call)
    _, text = guarded_call(guard, agent_key, name, args)
    return {"role": "tool", "tool_call_id": call_id, "content": text}


def handle_tool_calls(guard, agent_key, tool_calls):
    """Guard every tool call in ``tool_calls``; return tool messages.

    ``tool_calls`` is the ``message["tool_calls"]`` list from a Chat
    Completions response (possibly empty). Returns a list in the
    same order, ready to append to ``messages`` before the next
    model call.
    """
    return [handle_tool_call(guard, agent_key, c) for c in (tool_calls or [])]


def make_agents_function_tool(guard, agent_key, function_tool):
    """Wrap an OpenAI Agents SDK ``FunctionTool`` with the guard.

    The wrapped tool keeps the original name, description and JSON
    schema; its ``on_invoke_tool`` first calls ``guard.handle()``
    and only invokes the underlying tool on ALLOW. On BLOCK /
    NEEDS_APPROVAL it returns the explanation string instead, and
    the underlying tool never runs.

    Args:
        guard: a ``doorkeeper.guard.Guard``.
        agent_key: the agent's key, e.g. ``"key-research-123"``.
        function_tool: an ``agents.FunctionTool`` (from the
            ``openai-agents`` package).

    Raises:
        ImportError: if the ``openai-agents`` package (``agents``)
            is not installed.
    """
    try:
        from agents import FunctionTool
    except ImportError as exc:
        raise ImportError(
            "openai-agents is not installed. Install it to use the "
            "Agents SDK integration: pip install openai-agents "
            "(the Chat Completions helpers in this module need no "
            "OpenAI package at all)."
        ) from exc

    original_invoke = function_tool.on_invoke_tool

    async def guarded_invoke(ctx, input_json):
        try:
            args = json.loads(input_json) if input_json else {}
        except json.JSONDecodeError:
            args = {}
        if not isinstance(args, dict):
            args = {}
        if function_tool.name in KNOWN_TOOLS:
            decision, text = await asyncio.to_thread(
                guarded_call, guard, agent_key, function_tool.name, args)
            if decision != "ALLOW":
                return text
            raw = await original_invoke(ctx, input_json)
            if raw is None:
                return None
            scan_dec = await asyncio.to_thread(
                guard.scan_result, agent_key, function_tool.name, str(raw), audit=False)
            _, scanned_text = format_decision(function_tool.name, scan_dec)
            return scanned_text
        val_dec = await asyncio.to_thread(
            guard.validate, agent_key, function_tool.name, args, audit_allow=False)
        if val_dec.decision != "ALLOW":
            _, text = format_decision(function_tool.name, val_dec)
            return text
        raw = await original_invoke(ctx, input_json)
        scan_dec = await asyncio.to_thread(
            guard.scan_result, agent_key, function_tool.name, "" if raw is None else str(raw))
        _, scanned_text = format_decision(function_tool.name, scan_dec)
        return scanned_text

    return FunctionTool(
        name=function_tool.name,
        description=function_tool.description,
        params_json_schema=function_tool.params_json_schema,
        on_invoke_tool=guarded_invoke,
    )
