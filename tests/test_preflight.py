"""Tests for preflight probes (`whw doctor --stress`)."""

from __future__ import annotations

import json
import os
import shutil
import sys

os.environ.setdefault("WHW_EMBEDDING_BACKEND", "noop")

import pytest

from whw import preflight
from whw.config import get_settings
from whw.preflight import (
    FAIL,
    PASS,
    ProbeResult,
    _timed,
    mcp_stdio_handshake,
    probe_cbm_cli_available,
    probe_claude_p_available,
    probe_embedding_backend,
    probe_mcp_server_builds,
    probe_mcp_server_subprocess_launches,
    probe_neo4j_reachable,
    probe_neo4j_schema_present,
    probe_sentinel_writer_round_trip,
    run_all_probes,
)

# ---------- unit-ish probes that don't need Neo4j ----------------------------

def test_probe_embedding_backend_returns_pass_with_noop():
    status, detail = probe_embedding_backend()
    assert status == PASS
    assert "noop" in detail or "nomic" in detail
    assert "dim=768" in detail


def test_probe_mcp_server_builds_registers_full_tool_surface():
    status, detail = probe_mcp_server_builds()
    assert status == PASS, f"got {status}: {detail}"
    assert "16" in detail or "tools" in detail


def test_probe_claude_p_available_matches_path_lookup():
    status, detail = probe_claude_p_available()
    on_path = shutil.which(get_settings().claude_code_bin) is not None
    assert status == (PASS if on_path else FAIL)
    assert detail


def test_probe_cbm_cli_available_matches_path_lookup():
    status, detail = probe_cbm_cli_available()
    on_path = shutil.which("codebase-memory-mcp") is not None
    assert status == (PASS if on_path else FAIL)
    assert detail


def test_mcp_stdio_handshake_round_trip():
    status, detail = probe_mcp_server_subprocess_launches()
    assert status == PASS, f"got {status}: {detail}"
    assert "tools/list" in detail or "initialize" in detail


def test_mcp_stdio_handshake_fails_on_mute_process():
    """A process that stays alive without answering JSON-RPC must FAIL.

    The old sleep(2) liveness check would have passed this deadlock.
    """
    status, detail = mcp_stdio_handshake(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout_s=1.0,
    )
    assert status == FAIL, f"mute process should fail handshake, got {status}: {detail}"


def test_mcp_stdio_handshake_fails_on_immediate_exit():
    status, detail = mcp_stdio_handshake(
        [sys.executable, "-c", "raise SystemExit(2)"],
        timeout_s=2.0,
    )
    assert status == FAIL, f"exiting process should fail handshake, got {status}: {detail}"


def test_timed_converts_probe_exception_to_fail():
    def boom() -> tuple[str, str]:
        raise RuntimeError("injected probe crash")

    status, detail, elapsed = _timed(boom)
    assert status == FAIL
    assert "injected probe crash" in detail
    assert elapsed >= 0.0


def test_neo4j_reachable_detects_driver_failure(monkeypatch):
    def boom(*_a, **_k):
        raise OSError("connection refused (injected)")

    monkeypatch.setattr(preflight.GraphDatabase, "driver", boom)
    status, detail, _elapsed = _timed(probe_neo4j_reachable)
    assert status == FAIL
    assert "connection refused" in detail or "OSError" in detail


def test_run_all_probes_continues_after_one_failure(monkeypatch):
    """Graceful degradation: one FAIL must not skip remaining probes."""
    def fail_probe() -> tuple[str, str]:
        return FAIL, "injected failure"

    monkeypatch.setattr(
        preflight, "PROBES",
        [
            ("embedding_backend", probe_embedding_backend),
            ("injected_fail", fail_probe),
            ("mcp_server_builds", probe_mcp_server_builds),
        ],
    )
    report = run_all_probes()
    by_name = {p.name: p for p in report.probes}
    assert by_name["embedding_backend"].status == PASS
    assert by_name["injected_fail"].status == FAIL
    assert by_name["mcp_server_builds"].status == PASS
    assert report.n_fail == 1
    assert report.n_pass == 2


def test_preflight_report_to_dict_is_json_serializable_without_live_stack(monkeypatch):
    """Serialization must not require Neo4j or a 2s subprocess."""
    monkeypatch.setattr(
        preflight, "PROBES",
        [("embedding_backend", probe_embedding_backend)],
    )
    report = run_all_probes()
    text = json.dumps(report.to_dict())
    assert "probes" in text
    parsed = json.loads(text)
    assert parsed["n_pass"] + parsed["n_fail"] + parsed["n_skip"] == 1


def test_residuality_shim_reexports_preflight():
    from whw import residuality
    assert residuality.run_all_probes is preflight.run_all_probes
    assert residuality.PASS == PASS
    assert residuality.StressReport is preflight.PreflightReport


# ---------- live-Neo4j probes (integration) ---------------------------------

@pytest.mark.integration
def test_probe_neo4j_reachable_against_live_db(neo4j_driver):
    status, detail = probe_neo4j_reachable()
    assert status == PASS, f"got {status}: {detail}"
    assert "bolt://" in detail


@pytest.mark.integration
def test_probe_neo4j_schema_present_against_bootstrapped_db(neo4j_driver):
    status, detail = probe_neo4j_schema_present()
    assert status == PASS, f"got {status}: {detail}"
    assert "constraint" in detail.lower()
    assert "vector" in detail.lower()
    assert "10" in detail


@pytest.mark.integration
def test_probe_sentinel_writer_round_trip_cleans_up(neo4j_driver):
    status, detail = probe_sentinel_writer_round_trip()
    assert status == PASS, f"got {status}: {detail}"
    from whw.config import get_settings
    s = get_settings()
    with neo4j_driver.session(database=s.neo4j_database) as session:
        leaked = session.run(
            "MATCH (run:AuditRun) WHERE run.id STARTS WITH 'probe-' RETURN count(run) AS c"
        ).single()["c"]
    assert leaked == 0, f"sentinel probe leaked {leaked} AuditRun(s)"


@pytest.mark.integration
def test_sentinel_probe_cleans_up_on_mid_probe_failure(neo4j_driver, monkeypatch):
    """Fault injection: if sentinel write raises after the AuditRun is created,
    `finally` cleanup must still delete the probe-* nodes."""
    def boom(*_a, **_k):
        raise RuntimeError("injected sentinel write failure")

    monkeypatch.setattr("whw.orchestrator.write_sentinel_finding", boom)
    status, detail, _elapsed = _timed(probe_sentinel_writer_round_trip)
    assert status == FAIL
    assert "injected sentinel write failure" in detail

    from whw.config import get_settings
    s = get_settings()
    with neo4j_driver.session(database=s.neo4j_database) as session:
        leaked_runs = session.run(
            "MATCH (run:AuditRun) WHERE run.id STARTS WITH 'probe-' RETURN count(run) AS c"
        ).single()["c"]
        leaked_findings = session.run(
            "MATCH (n:Finding) WHERE n.summary = 'preflight probe sentinel' "
            "RETURN count(n) AS c"
        ).single()["c"]
    assert leaked_runs == 0, f"mid-probe failure leaked {leaked_runs} AuditRun(s)"
    assert leaked_findings == 0


@pytest.mark.integration
def test_run_all_probes_returns_structured_report(neo4j_driver):
    report = run_all_probes()
    assert len(report.probes) == len(preflight.PROBES)
    assert all(isinstance(p, ProbeResult) for p in report.probes)
    assert report.n_pass + report.n_fail + report.n_skip == len(report.probes)
    by_name = {p.name: p for p in report.probes}
    assert by_name["embedding_backend"].status == PASS
    assert by_name["mcp_server_builds"].status == PASS
    assert by_name["mcp_server_subprocess_launches"].status == PASS
    assert by_name["neo4j_reachable"].status == PASS
    assert by_name["neo4j_schema_present"].status == PASS
    assert by_name["sentinel_writer_round_trip"].status == PASS
