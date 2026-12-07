"""Shared, stdlib-only helper for the Doorkeeper framework integrations.

Every integration funnels through ``guarded_call``: one guard decision,
one piece of text back to the framework. The text is the *only* thing a
framework ever sees from a tool call:

- ALLOW          -> the tool's output, already scanned and redacted.
- BLOCK          -> a short explanation. The tool never ran, and the
                    framework must not treat this as tool output.
- NEEDS_APPROVAL -> a short explanation plus the approval id. The tool
                    never ran. A human approves via ``guard.approve(id)``
                    and the framework re-issues the call.

No framework package is imported here, so this module (and the tests
for the decision logic) work with stdlib only.
"""

from __future__ import annotations


def format_decision(tool_name, decision):
    """Convert a ``Decision`` into ``(decision_str, text)``."""
    if decision.decision == "ALLOW":
        return "ALLOW", decision.output
    if decision.decision == "NEEDS_APPROVAL":
        return "NEEDS_APPROVAL", (
            f"Tool call {tool_name} needs human approval "
            f"(approval {decision.approval_id}) and was NOT executed."
        )
    return "BLOCK", (
        f"Tool call {tool_name} was blocked: {decision.reason}."
    )


def guarded_call(guard, agent_key, tool_name, args):
    """Run one tool call through the guard.

    Returns ``(decision, text)`` where decision is one of
    ``"ALLOW"``, ``"BLOCK"``, ``"NEEDS_APPROVAL"``. Never raises on a
    guard decision; a malformed call is a BLOCK, not an exception.
    """
    decision = guard.handle(agent_key, tool_name, dict(args))
    return format_decision(tool_name, decision)
