"""Shared MCP server primitives: the MCPServer instance, connection helper,
error sanitisation, and the ``@tool_errors`` decorator.

Tool modules under ``compliance_aiops/mcp_server/tools/`` import ``mcp`` from here and register
their ``@mcp.tool()`` functions onto it. ``compliance_aiops/mcp_server/server.py`` then imports
those modules and runs the server.

Keep ``Optional[X]`` (never PEP 604 ``X | None``) in any reflected tool
signature. mcp>=2.0 accepts the union, but the legacy form is retained for
consistency and to stay safe under any pydantic reflection path (踩坑 #33 —
older mcp/pydantic eval'd the union to ``types.UnionType`` and crashed the
``issubclass`` check).
"""

import functools
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, Optional

import httpx

from compliance_aiops import __version__
from compliance_aiops.config import AppConfig, load_config
from compliance_aiops.connection import AuditReader, ComplianceError, get_reader
from compliance_aiops.governance import mark_unknown, sanitize
from compliance_aiops.governance.outcome import ExecutionErrorList, ExecutionErrorText
from compliance_aiops.mcp_server._protocol import OutcomeMCPServer

logger = logging.getLogger(__name__)

_DOCTOR_HINT = "Run 'compliance-aiops doctor' to check audit sources."


# Failures that leave the request's fate genuinely undetermined: the bytes
# went out and either the response or the rest of the connection was lost. A
# write that hits one of these MAY have taken effect on the server.
#
# Deliberately narrow. Connect errors and pool timeouts mean the request never
# left this process, and an API error carrying a status means the server
# answered — all are ordinary failures where nothing, or a known something,
# happened. Marking them 'unknown' would cry wolf on every unreachable host.
_UNDETERMINED_ERRORS = (
    httpx.ReadTimeout,
    httpx.WriteTimeout,
    httpx.ReadError,
    httpx.WriteError,
    httpx.RemoteProtocolError,
)


# Long enough to carry the remediation sentence. These messages teach the
# caller what to do instead, and that clause comes last — a 300-char cap cut
# it off silently on every refusal long enough to need one.
_ERROR_MAX = 800


def _safe_error(exc: Exception, tool: str) -> str:
    """Return an agent-safe error string; log full detail server-side only."""
    logger.error("Tool %s failed", tool, exc_info=True)
    _passthrough = (
        ValueError,
        FileNotFoundError,
        KeyError,
        PermissionError,
        TimeoutError,
        ConnectionError,
        ComplianceError,
    )
    if isinstance(exc, _passthrough):
        return sanitize(str(exc), _ERROR_MAX)
    return f"{type(exc).__name__}: operation failed."


def tool_errors(shape: str = "dict") -> Callable:
    """Wrap a tool body in the canonical try/except → ``_safe_error`` pattern.

    Place this *between* ``@governed_tool`` and the function so the audit
    decorator and MCPServer still see the original signature.
    """

    def decorator(func: Callable) -> Callable:
        name = func.__name__

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except Exception as e:  # noqa: BLE001 — sanitised below
                msg = _safe_error(e, name)
                payload = {"error": msg, "hint": _DOCTOR_HINT}
                # Flatten the exception into a dict and its type is gone
                # for good — so classify here, while it is still known,
                # whether the operation may nonetheless have taken effect.
                unknown = isinstance(e, _UNDETERMINED_ERRORS)
                if unknown:
                    payload = mark_unknown(payload)
                if shape == "list":
                    return ExecutionErrorList([payload])
                if shape == "str":
                    text = f"Error: {msg} {_DOCTOR_HINT}"
                    if unknown:
                        text += f" {payload['note']}"
                    return ExecutionErrorText(text, unknown=unknown)
                return payload

        return wrapper

    return decorator


mcp = OutcomeMCPServer(
    "compliance-aiops",
    version=__version__,
    instructions=(
        "Compliance evidence operations: reads the local audit trails "
        "the sibling AIops tools already write (~/.<tool>-aiops/audit.db) and turns "
        "them into framework-mapped, hash-chain-sealed evidence. Query audit events "
        "across tools; map coverage / per-control evidence / gaps for HIPAA, "
        "PCI-DSS, SOC 2, and GDPR; produce the approval trail and exceptions "
        "reports; verify hash-chain integrity; and generate/sign/export sealed "
        "evidence bundles. It NEVER touches external infrastructure — it only reads "
        "audit DBs and writes local artifacts (all low risk). Every tool still runs "
        "through the compliance-aiops governance harness (audit / budget / risk-tier)."
    ),
)

_config: Optional[AppConfig] = None
_reader: Optional[AuditReader] = None


def _load() -> AppConfig:
    config_path_str = os.environ.get("COMPLIANCE_AIOPS_CONFIG")
    config_path = Path(config_path_str) if config_path_str else None
    return load_config(config_path)


def _get_config() -> AppConfig:
    """Return the app config, lazily loaded (auto-discovers sibling audit DBs)."""
    global _config  # noqa: PLW0603
    if _config is None:
        _config = _load()
    return _config


def _get_reader() -> AuditReader:
    """Return the audit reader over all configured/discovered sources."""
    global _reader  # noqa: PLW0603
    if _reader is None:
        _reader = get_reader(_get_config())
    return _reader
