"""Read-only reader over sibling AIops audit databases.

This is the compliance-aiops analog of the platform tools' "connection": instead
of an httpx client to a remote API, it opens each configured ``audit.db``
**read-only** (SQLite ``mode=ro``) and unions their ``audit_log`` rows into one
stream, tagging every row with its ``source`` tool. It never writes to a source
DB — evidence is derived, the originals are left untouched.

Resilient: a missing, locked, or corrupt source is skipped with a warning rather
than failing the whole query (an auditor still gets evidence from the readable
sources). Failures travel with the actual query. No readable source is an error.
"""

from __future__ import annotations

import logging
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from compliance_aiops.config import AppConfig, AuditSource, load_config

_log = logging.getLogger("compliance-aiops.reader")

# The vendored governance audit schema (shared across the whole tool line).
AUDIT_COLUMNS = (
    "id", "ts", "skill", "tool", "params", "result", "status", "duration_ms",
    "agent", "workflow_id", "user", "risk_level", "rationale", "approved_by", "risk_tier",
)


class ComplianceError(Exception):
    """A compliance-aiops operation failed; carries a teaching message."""


def _connect_ro(path: str) -> sqlite3.Connection:
    """Open a SQLite DB strictly read-only (never creates or writes)."""
    conn = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


class AuditRows(list[dict]):
    """Failures belong to this scan only, even when a reader is shared."""

    def __init__(self, rows: list[dict], failed: list[str]) -> None:
        super().__init__(rows)
        self.failed_sources = tuple(failed)


class AuditReader:
    """Unions the ``audit_log`` tables of several read-only audit DBs."""

    def __init__(self, sources: list[AuditSource]) -> None:
        self._sources = list(sources)

    @property
    def sources(self) -> list[AuditSource]:
        return self._sources

    def _query_one(self, source: AuditSource, where: str, values: list[Any],
                   limit: int) -> list[dict]:
        # Only hardcoded predicates are interpolated. User values are bound.
        sql = f"SELECT * FROM audit_log {where} ORDER BY id DESC LIMIT ?"  # nosec B608
        with closing(_connect_ro(str(source.path))) as conn:
            rows = conn.execute(sql, [*values, limit]).fetchall()
        out = []
        for r in rows:
            row = dict(r)
            row["source"] = source.name
            row["environment"] = source.environment
            out.append(row)
        return out

    def query(
        self,
        *,
        source: str | None = None,
        skill: str | None = None,
        tool: str | None = None,
        status: str | None = None,
        risk_level: str | None = None,
        approved: bool | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 500,
    ) -> list[dict]:
        """Union audit rows across sources (newest first), applying filters.

        ``approved=True`` keeps only rows with a non-empty ``approved_by``;
        ``approved=False`` keeps only rows without one. ``since``/``until`` are
        ISO timestamps compared against ``ts``.
        """
        clauses: list[str] = []
        values: list[Any] = []
        for col, val in (("skill", skill), ("tool", tool), ("status", status),
                         ("risk_level", risk_level)):
            if val is not None:
                clauses.append(f"{col} = ?")
                values.append(val)
        if since is not None:
            clauses.append("ts >= ?")
            values.append(since)
        if until is not None:
            clauses.append("ts <= ?")
            values.append(until)
        if approved is True:
            clauses.append("approved_by <> ''")
        elif approved is False:
            clauses.append("approved_by = ''")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        selected = [s for s in self._sources if source is None or s.name == source]
        if not selected:
            raise ComplianceError("No matching audit source. Check the configured sources.")
        failed: list[str] = []
        rows: list[dict] = []
        for src in selected:
            try:
                rows.extend(self._query_one(src, where, values, limit))
            except (sqlite3.Error, OSError) as exc:
                _log.warning("Cannot read audit source %s (%s)", src.name, type(exc).__name__)
                failed.append(src.name)
        if len(failed) == len(selected):
            raise ComplianceError("No readable audit source. Check source paths and schema.")
        rows.sort(key=lambda r: r.get("ts", ""), reverse=True)
        return AuditRows(rows[:limit], failed)

    def ordered_ids(self, source: str) -> list[int]:
        """Read id evidence independently. A failed read cannot prove continuity."""
        src = next((s for s in self._sources if s.name == source), None)
        if src is None:
            raise ComplianceError("Unknown audit source.")
        try:
            with closing(_connect_ro(str(src.path))) as conn:
                ids = conn.execute("SELECT id FROM audit_log ORDER BY id")
                return [int(row["id"]) for row in ids]
        except (sqlite3.Error, OSError, TypeError, ValueError) as exc:
            raise ComplianceError("Cannot read audit row ids. Continuity is unknown.") from exc

    def sources_status(self) -> list[dict]:
        """Per-source readability + row count (for doctor / list_sources)."""
        out = []
        for s in self._sources:
            readable, count = False, None
            if s.exists:
                try:
                    with closing(_connect_ro(str(s.path))) as conn:
                        count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
                    readable = True
                except (sqlite3.Error, OSError):
                    readable = False
            out.append({"name": s.name, "path": str(s.path), "exists": s.exists,
                        "readable": readable, "rowCount": count,
                        "environment": s.environment})
        return out


def get_reader(config: AppConfig | None = None) -> AuditReader:
    """Build an AuditReader from config (auto-discovers sources if none configured)."""
    cfg = config or load_config()
    return AuditReader(list(cfg.sources))
