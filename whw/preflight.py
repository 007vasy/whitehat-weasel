"""Preflight dependency probes — `whw doctor --stress`.

These checks ask whether the local audit stack is healthy enough to run: Neo4j
reachable and schema-complete, audit MCP importable and answering stdio
`initialize` / `tools/list`, embedding backend returning 768-d vectors, and the
`claude` / `codebase-memory-mcp` CLIs on PATH. They are systems-engineering
health checks, not a residuality analysis of the harness under moving context.

Each probe returns PASS / FAIL / SKIP with a short detail message. Failures in
one probe do not skip the rest; the CLI prints a table and exits non-zero on
any FAIL.

Out of scope:
  - sanitizer false-positive grading (only relevant once we actually run `build.sh`)
  - claude -p rate-limit auto-detection (surfaced via TokenBucket, not probed)
"""

from __future__ import annotations

import asyncio
import json
import os
import select
import shutil
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from neo4j import GraphDatabase

from .config import get_settings

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"

# Keep in lockstep with tests/test_audit_mcp.py::EXPECTED_TOOLS and README.
EXPECTED_MCP_TOOLS = frozenset({
    "find_in_scope",
    "get_callgraph_slice",
    "get_snippet",
    "list_findings",
    "register_repo_commit",
    "mark_in_scope",
    "record_audit_run",
    "add_finding",
    "find_similar_findings",
    "get_prior_false_positives",
    "mark_false_positive",
    "link_finding_duplicate",
    "link_finding_to_asset",
    "upsert_production_asset",
    "link_user_doc",
    "find_upstream_entrypoints",
})

# Uniqueness constraints declared in whw/neo4j_schema.cypher (README: 10 constraints).
EXPECTED_CONSTRAINTS = frozenset({
    "repocommit_key",
    "function_key",
    "file_key",
    "class_key",
    "module_key",
    "auditrun_id",
    "finding_id",
    "falsepositive_id",
    "productionasset_id",
    "usercontextdoc_path",
})

EXPECTED_VECTOR_INDEXES = frozenset({
    "function_embedding",
    "finding_embedding",
    "fp_embedding",
    "productionasset_embedding",
})


@dataclass
class ProbeResult:
    name: str
    status: str
    elapsed_s: float
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PreflightReport:
    probes: list[ProbeResult]
    n_pass: int = 0
    n_fail: int = 0
    n_skip: int = 0
    elapsed_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "probes": [p.to_dict() for p in self.probes],
            "n_pass": self.n_pass, "n_fail": self.n_fail, "n_skip": self.n_skip,
            "elapsed_s": self.elapsed_s,
        }


# Back-compat alias for the old residuality module name.
StressReport = PreflightReport


# ---------- probe implementations -------------------------------------------

def _timed(fn: Callable[[], tuple[str, str]]) -> tuple[str, str, float]:
    """Run `fn` and return (status, detail, elapsed_s). Exceptions become FAIL."""
    t0 = time.monotonic()
    try:
        st, detail = fn()
    except Exception as e:
        return FAIL, f"{type(e).__name__}: {e}", round(time.monotonic() - t0, 3)
    return st, detail, round(time.monotonic() - t0, 3)


def probe_neo4j_reachable() -> tuple[str, str]:
    """Verify the Neo4j driver can connect on the configured URI."""
    s = get_settings()
    driver = GraphDatabase.driver(s.neo4j_uri, auth=s.neo4j_auth)
    try:
        driver.verify_connectivity()
        with driver.session(database=s.neo4j_database) as session:
            row = session.run("RETURN 1 AS x").single()
            assert row and row["x"] == 1
        return PASS, f"connected to {s.neo4j_uri}"
    finally:
        driver.close()


def probe_neo4j_schema_present() -> tuple[str, str]:
    """All 10 uniqueness constraints + the 4 vector indexes must be in place."""
    s = get_settings()
    driver = GraphDatabase.driver(s.neo4j_uri, auth=s.neo4j_auth)
    try:
        with driver.session(database=s.neo4j_database) as session:
            cs = {r["name"] for r in session.run("SHOW CONSTRAINTS YIELD name RETURN name")}
            vs = {r["name"] for r in session.run(
                "SHOW INDEXES YIELD name, type WHERE type='VECTOR' RETURN name"
            )}
    finally:
        driver.close()
    missing_c = EXPECTED_CONSTRAINTS - cs
    missing_v = EXPECTED_VECTOR_INDEXES - vs
    if missing_c or missing_v:
        return FAIL, (f"missing constraints: {sorted(missing_c) or '∅'} · "
                      f"missing vector indexes: {sorted(missing_v) or '∅'} "
                      f"— run scripts/bootstrap_neo4j.sh")
    return PASS, (f"{len(EXPECTED_CONSTRAINTS)} expected constraints present "
                  f"({len(cs)} total) · {len(vs)} vector indexes")


def probe_mcp_server_builds() -> tuple[str, str]:
    """Audit MCP must be importable and register the full tool surface."""
    from whw_mcp.server import build_server  # late import to keep this module lean

    mcp = build_server()
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    missing = EXPECTED_MCP_TOOLS - names
    if missing:
        return FAIL, f"missing tools: {sorted(missing)}; got {sorted(names)}"
    return PASS, f"{len(names)} tools registered"


def _mcp_stdio_cmd() -> list[str]:
    """Launch the audit MCP with the current interpreter so the probe does not
    depend on `uv` being on PATH."""
    return [sys.executable, "-m", "whw_mcp"]


def _read_stdio_json(proc: subprocess.Popen, deadline: float) -> dict[str, Any]:
    """Read one newline-delimited JSON-RPC message from the MCP server stdout."""
    if proc.stdout is None:
        raise RuntimeError("MCP subprocess stdout is not piped")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("MCP stdio handshake timed out")
    ready, _, _ = select.select([proc.stdout], [], [], remaining)
    if not ready:
        raise TimeoutError("MCP stdio handshake timed out")
    line = proc.stdout.readline()
    if not line:
        rc = proc.poll()
        err = ""
        if proc.stderr is not None:
            try:
                err = proc.stderr.read(500)
            except Exception:
                err = ""
        raise RuntimeError(f"MCP server closed stdout (rc={rc}); stderr head: {err!r}")
    return json.loads(line)


def mcp_stdio_handshake(
    cmd: list[str] | None = None,
    *,
    timeout_s: float = 8.0,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Spawn an MCP stdio server and complete `initialize` + `tools/list`.

    A process that stays alive without answering JSON-RPC is a FAIL — the old
    `sleep(2)` liveness check would have passed a deadlock.
    """
    repo_root = Path(__file__).resolve().parent.parent
    argv = cmd or _mcp_stdio_cmd()
    proc_env = os.environ.copy()
    if env:
        proc_env.update(env)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd or str(repo_root),
            env=proc_env,
            text=True,
            bufsize=1,
        )
    except FileNotFoundError:
        return SKIP, f"interpreter not found for MCP launch: {argv[0]}"

    deadline = time.monotonic() + timeout_s
    try:
        if proc.stdin is None:
            return FAIL, "MCP subprocess stdin is not piped"

        def _send(payload: dict[str, Any]) -> None:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()

        _send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "whw-preflight", "version": "0.1"},
            },
        })
        init = _read_stdio_json(proc, deadline)
        if init.get("id") != 1 or "result" not in init:
            return FAIL, f"initialize failed: {init!r}"[:400]

        _send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        _send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_stdio_json(proc, deadline)
        if listed.get("id") != 2 or "result" not in listed:
            return FAIL, f"tools/list failed: {listed!r}"[:400]
        tools = listed["result"].get("tools") or []
        names = {t.get("name") for t in tools if isinstance(t, dict)}
        missing = EXPECTED_MCP_TOOLS - names
        if missing:
            return FAIL, f"stdio tools/list missing {sorted(missing)}"
        return PASS, f"stdio initialize+tools/list ok · {len(names)} tools"
    except Exception as e:
        rc = proc.poll()
        return FAIL, f"{type(e).__name__}: {e} (rc={rc})"
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


def probe_mcp_server_subprocess_launches() -> tuple[str, str]:
    """`python -m whw_mcp` must complete an MCP stdio initialize / tools/list round-trip."""
    return mcp_stdio_handshake()


def probe_embedding_backend() -> tuple[str, str]:
    """The configured backend (noop or nomic) must return a 768-dim list."""
    from whw_mcp.embeddings import EMBED_DIM, embed
    v = embed("preflight probe input")
    if not isinstance(v, list) or len(v) != EMBED_DIM:
        return FAIL, f"expected list[{EMBED_DIM}] float, got {type(v).__name__} of len {len(v) if hasattr(v, '__len__') else '?'}"
    backend = get_settings().whw_embedding_backend
    detail = f"backend={backend} · dim={EMBED_DIM}"
    if backend == "noop":
        detail += " · noop returns a zero vector; this does not prove Nomic is healthy"
    return PASS, detail


def probe_claude_p_available() -> tuple[str, str]:
    """`claude -p` binary must be on PATH for any sub-agent work."""
    bin_name = get_settings().claude_code_bin
    path = shutil.which(bin_name)
    if not path:
        return FAIL, f"`{bin_name}` not on PATH (set CLAUDE_CODE_BIN)"
    return PASS, path


def _cleanup_probe_run(driver, run_id: str) -> None:
    s = get_settings()
    with driver.session(database=s.neo4j_database) as session:
        session.run(
            "MATCH (run:AuditRun {id:$rid}) "
            "OPTIONAL MATCH (run)-[:FOUND]->(n:Finding) "
            "DETACH DELETE n, run",
            rid=run_id,
        )


def probe_sentinel_writer_round_trip() -> tuple[str, str]:
    """write_sentinel_finding must round-trip cleanly: create AuditRun, write sentinel,
    verify properties, clean up. Exercises the orchestrator's degradation path.

    Cleanup always runs in `finally` so a mid-probe exception cannot leak `probe-*`
    AuditRun / Finding nodes.
    """
    from .orchestrator import write_sentinel_finding

    s = get_settings()
    run_id = f"probe-{uuid.uuid4().hex[:8]}"
    driver = GraphDatabase.driver(s.neo4j_uri, auth=s.neo4j_auth)
    try:
        with driver.session(database=s.neo4j_database) as session:
            session.run("""
                MERGE (run:AuditRun {id:$rid})
                SET run.repo_id='probe', run.commit='c', run.model='probe',
                    run.status='probe', run.started_at=datetime()
            """, rid=run_id)
        fid = write_sentinel_finding(
            driver, audit_run_id=run_id, function_qn=None,
            vuln_class="AGENT_FAILED",
            summary="preflight probe sentinel",
            rationale="this finding exists for ~milliseconds; cleaned up in finally.",
        )
        with driver.session(database=s.neo4j_database) as session:
            row = session.run(
                "MATCH (n:Finding {id:$id}) RETURN n.vuln_class AS vc, n.source AS src",
                id=fid,
            ).single()
        if not row or row["vc"] != "AGENT_FAILED" or row["src"] != "orchestrator":
            return FAIL, f"sentinel round-trip wrong shape: {dict(row) if row else None}"
        return PASS, f"AGENT_FAILED sentinel round-tripped (id={fid[:8]}…)"
    finally:
        try:
            _cleanup_probe_run(driver, run_id)
        finally:
            driver.close()


def probe_cbm_cli_available() -> tuple[str, str]:
    """codebase-memory-mcp CLI must be on PATH for ingest."""
    path = shutil.which("codebase-memory-mcp")
    if not path:
        return FAIL, "codebase-memory-mcp not on PATH"
    return PASS, path


# Order matters: cheaper probes first so failures surface quickly.
PROBES: list[tuple[str, Callable[[], tuple[str, str]]]] = [
    ("neo4j_reachable",                 probe_neo4j_reachable),
    ("neo4j_schema_present",            probe_neo4j_schema_present),
    ("embedding_backend",               probe_embedding_backend),
    ("cbm_cli_available",               probe_cbm_cli_available),
    ("claude_p_available",              probe_claude_p_available),
    ("mcp_server_builds",               probe_mcp_server_builds),
    ("sentinel_writer_round_trip",      probe_sentinel_writer_round_trip),
    ("mcp_server_subprocess_launches",  probe_mcp_server_subprocess_launches),
]


def run_all_probes() -> PreflightReport:
    """Run every probe; aggregate counts and elapsed time."""
    started = time.monotonic()
    results: list[ProbeResult] = []
    for name, fn in PROBES:
        status, detail, elapsed = _timed(fn)
        results.append(ProbeResult(name=name, status=status, elapsed_s=elapsed, detail=detail))
    report = PreflightReport(probes=results, elapsed_s=round(time.monotonic() - started, 3))
    report.n_pass = sum(1 for p in results if p.status == PASS)
    report.n_fail = sum(1 for p in results if p.status == FAIL)
    report.n_skip = sum(1 for p in results if p.status == SKIP)
    return report
