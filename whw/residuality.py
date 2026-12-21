"""Deprecated alias for `whw.preflight`.

`whw doctor --stress` used to brand these dependency health checks as
"residuality probes". They are preflight checks. Import from `whw.preflight`.
This module remains so older `from whw.residuality import …` callers keep working.
"""

from __future__ import annotations

from .preflight import (  # noqa: F401
    EXPECTED_CONSTRAINTS,
    EXPECTED_MCP_TOOLS,
    EXPECTED_VECTOR_INDEXES,
    FAIL,
    PASS,
    PROBES,
    SKIP,
    PreflightReport,
    ProbeResult,
    StressReport,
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

__all__ = [
    "EXPECTED_CONSTRAINTS",
    "EXPECTED_MCP_TOOLS",
    "EXPECTED_VECTOR_INDEXES",
    "FAIL",
    "PASS",
    "SKIP",
    "PROBES",
    "PreflightReport",
    "ProbeResult",
    "StressReport",
    "mcp_stdio_handshake",
    "probe_cbm_cli_available",
    "probe_claude_p_available",
    "probe_embedding_backend",
    "probe_mcp_server_builds",
    "probe_mcp_server_subprocess_launches",
    "probe_neo4j_reachable",
    "probe_neo4j_schema_present",
    "probe_sentinel_writer_round_trip",
    "run_all_probes",
]
