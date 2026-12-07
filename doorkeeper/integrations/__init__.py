"""Drop-in Doorkeeper integrations for popular agent frameworks.

Stdlib only at import time: importing this package never imports a
framework. Each integration imports its framework lazily, inside the
factory function, and raises a clear ``ImportError`` (with the install
command) if the framework is not installed — instead of failing at
``import doorkeeper`` time.

Available (each in its own module, so you import only what you use)::

    from doorkeeper.integrations.langchain import make_langchain_tool, guarded_tools
    from doorkeeper.integrations.openai import handle_tool_calls, make_agents_function_tool
    from doorkeeper.integrations.gemini import (
        make_gemini_tools, handle_function_calls, guarded_genai_tools,
    )
    from doorkeeper.integrations.antigravity import evaluate_pre_tool_use

Copy this ``integrations/`` directory into the repo's ``doorkeeper/``
package. Note: ``pyproject.toml`` currently lists only
``packages = ["doorkeeper"]`` — add ``"doorkeeper.integrations"`` to
that list before publishing, or the integrations will not ship in
the PyPI wheel (see RELEASE_CHECKLIST.md).
"""

from ._common import guarded_call

__all__ = ["guarded_call"]
