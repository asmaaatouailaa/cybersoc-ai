"""Langfuse tracing for the LangGraph agent (W3, issue #12).

One Langfuse callback handler, passed in the LangGraph config, traces every
node (triage, retrieve, response, validate_action, human_approval) and every
SLM call. Tracing is optional: without Langfuse keys (e.g. in CI) or with
CYBERSOC_TRACING=0, the config is returned unchanged and the graph runs
exactly as before.
"""
from __future__ import annotations

import atexit
import logging
import os

log = logging.getLogger(__name__)

try:  # read LANGFUSE_* from .env if python-dotenv is installed
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

# Our .env uses LANGFUSE_BASE_URL; some SDK versions only read LANGFUSE_HOST.
# Copy it so traces always go to our self-hosted Langfuse, never to the cloud.
if os.getenv("LANGFUSE_BASE_URL") and not os.getenv("LANGFUSE_HOST"):
    os.environ["LANGFUSE_HOST"] = os.environ["LANGFUSE_BASE_URL"]

_HANDLER_CLS = None
_SDK = None
try:  # Langfuse SDK v3+
    from langfuse.langchain import CallbackHandler as _HANDLER_CLS

    _SDK = 3
except ImportError:
    try:  # Langfuse SDK v2
        from langfuse.callback import CallbackHandler as _HANDLER_CLS

        _SDK = 2
    except ImportError:
        pass

_handlers: list = []


def tracing_enabled() -> bool:
    """True only if the SDK is installed, keys are set and tracing is not disabled."""
    if os.getenv("CYBERSOC_TRACING", "1") == "0":
        return False
    return (
        _HANDLER_CLS is not None
        and bool(os.getenv("LANGFUSE_PUBLIC_KEY"))
        and bool(os.getenv("LANGFUSE_SECRET_KEY"))
    )


def add_tracing(config: dict, incident_id: str) -> dict:
    """Return a copy of the LangGraph config with the Langfuse handler added.

    The incident_id is used as the Langfuse session, so the first run
    (until the approval pause) and the resume are grouped together.
    """
    if not tracing_enabled():
        return config
    tags = ["cybersoc-ai", "investigation"]
    try:
        if _SDK == 2:
            handler = _HANDLER_CLS(session_id=incident_id, tags=tags)
            meta = {}
        else:
            handler = _HANDLER_CLS()
            meta = {"langfuse_session_id": incident_id, "langfuse_tags": tags}
    except Exception as exc:  # tracing must never break an investigation
        log.warning("Langfuse tracing disabled: %s", exc)
        return config
    _handlers.append(handler)
    new = dict(config)
    new["callbacks"] = list(config.get("callbacks") or []) + [handler]
    new["metadata"] = {**(config.get("metadata") or {}), **meta}
    new["run_name"] = "cybersoc-investigation"
    return new


def flush() -> None:
    """Send buffered traces to Langfuse (called automatically at exit)."""
    try:
        if _SDK == 2:
            for h in _handlers:
                h.flush()
        elif _SDK == 3 and _handlers:
            from langfuse import get_client

            get_client().flush()
    except Exception as exc:
        log.warning("Langfuse flush failed: %s", exc)


atexit.register(flush)