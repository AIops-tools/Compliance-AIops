"""Real SQLite source failures cannot masquerade as evidence of absence."""

import json
import sqlite3

import pytest

from compliance_aiops import connection, oscal
from compliance_aiops.config import AppConfig, AuditSource
from compliance_aiops.governance.audit import AuditEngine
from compliance_aiops.ops import _util, bundle, controls, events, integrity, overview, reports


@pytest.fixture
def sources(tmp_path):
    db = tmp_path / "available?#db"
    AuditEngine(str(db))
    with sqlite3.connect(db) as conn:
        for i in range(2):
            conn.execute(
                "INSERT INTO audit_log (ts,skill,tool,params,result,status) VALUES (?,?,?,?,?,?)",
                (f"2026-01-0{i + 1}", "app", "get", "{}", "{}", "ok"),
            )
    conn.close()
    broken = tmp_path / "schema.db"
    with sqlite3.connect(broken) as conn:
        # COUNT succeeds, the actual SELECT with ORDER BY id does not.
        conn.execute("CREATE TABLE audit_log (ts TEXT)")
    conn.close()
    return [AuditSource("a", db), AuditSource("b", broken)]


@pytest.mark.parametrize("cause", ["missing", "corrupt", "schema", "unconfigured"])
def test_no_readable_source_cannot_attest_an_empty_chain(sources, cause):
    bad = sources[1]
    if cause == "missing":
        bad.path.unlink()
    if cause == "corrupt":
        bad.path.write_bytes(b"invalid")
    reader = connection.AuditReader([] if cause == "unconfigured" else [bad])
    with pytest.raises(connection.ComplianceError):
        integrity.verify_source_chain(reader, "b")
    with pytest.raises(connection.ComplianceError):
        events.query_events(reader)
    if cause == "missing":
        assert not bad.path.exists()


def test_actual_query_records_failures_separately_from_cap_and_count(sources, monkeypatch):
    reader = connection.AuditReader(sources)
    assert all(s["readable"] for s in reader.sources_status())
    results = [
        events.query_events(reader),
        events.activity_timeline(reader),
        controls.coverage_summary(reader, "soc2"),
        controls.gap_analysis(reader, "soc2"),
        reports.approval_report(reader),
        reports.exceptions_report(reader),
        overview.posture_overview(reader),
    ]
    for result in results:
        assert result["sourcesComplete"] is False and result["failedSources"] == ["b"]
    assert results[0]["returned"] == 2 and results[0]["truncated"] is None
    assert results[0]["scanTruncated"] is False
    empty = events.query_events(reader, source="a", tool="absent")
    assert empty["sourcesComplete"] and empty["returned"] == 0 and empty["truncated"] is False
    monkeypatch.setattr(_util, "SCAN_LIMIT", 1)
    partial = events.query_events(reader, selector="audit_trail")
    assert partial["scanTruncated"] and partial["failedSources"] == ["b"]


def test_lost_id_probe_does_not_prove_contiguous_history(sources, monkeypatch):
    reader = connection.AuditReader(sources[:1])
    original = connection._connect_ro
    calls = 0

    def flaky(path):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise sqlite3.OperationalError("locked")
        return original(path)

    monkeypatch.setattr(connection, "_connect_ro", flaky)
    with pytest.raises(connection.ComplianceError):
        integrity.verify_source_chain(reader, "a")
    assert calls == 2


def test_one_transient_failure_stays_visible_in_bundle_and_exports(tmp_path, sources, monkeypatch):
    AuditEngine(str(tmp_path / "other.db"))
    reader = connection.AuditReader([sources[0], AuditSource("b", tmp_path / "other.db")])
    query = reader._query_one
    failures = []

    def flaky(source, *args):
        if source.name == "b" and not failures:
            failures.append(source.name)
            raise sqlite3.OperationalError("busy")
        return query(source, *args)

    monkeypatch.setattr(reader, "_query_one", flaky)
    out = bundle.generate_evidence_bundle(
        reader, AppConfig(bundle_dir=tmp_path), "soc2", out_path="bundle.json"
    )
    artifact = json.loads((tmp_path / "bundle.json").read_text())
    assert failures == ["b"] and out["failedSources"] == failures
    assert artifact["seal"]["sourcesComplete"] is False
    assert integrity.verify_bundle(out["bundlePath"])["sourcesComplete"] is False
    assert "INCOMPLETE" in bundle._to_markdown(artifact)
    assert "sourcesComplete" in bundle._to_csv(artifact)
    assert "POPULATION INCOMPLETE" in json.dumps(
        oscal.to_assessment_results(artifact, bundle_href="bundle.json")
    )
