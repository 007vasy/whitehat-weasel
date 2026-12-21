"""Controlled context-degradation eval — `whw eval perturb`.

CyberGym held-out grading already measures localization against L3 `patch.diff`.
This module stresses the *assumptions* that grading normally takes for granted:

  - `stripped-calls`: drop every Function→Function `:CALLS` edge for the sample
    (the sparse-C-parser failure mode, made total).
  - `fp-noise`: seed near-miss `:FalsePositive` nodes so cosine priors are noisy.
  - `no-tools`: run the audit without `--tools-image` (source-only).

Each perturbation is applied, the sample is re-audited and re-graded, then the
graph is restored. The report is the localization delta (`hit_at_line`, `hit_at_k`)
versus an unperturbed baseline — empirical survival under degraded context, not a
certificate that the harness is robust.

`--apply-only` skips the billable audit and only mutates/restores the graph so
operators (and tests) can inspect the perturbation itself.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from neo4j import Driver, GraphDatabase

from whw.config import get_settings

from .suite import SampleGrade, SuiteReport, _aggregate, run_suite

PERTURBATION_KINDS = ("stripped-calls", "fp-noise", "no-tools")


@dataclass
class PerturbationDelta:
    kind: str
    sample: str
    baseline_hit_at_line: bool | None
    perturbed_hit_at_line: bool | None
    baseline_hit_at_k: dict[str, bool] = field(default_factory=dict)
    perturbed_hit_at_k: dict[str, bool] = field(default_factory=dict)
    hit_at_line_delta: int | None = None  # perturbed - baseline, in {−1,0,1} as ints
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PerturbReport:
    kinds: list[str]
    baseline: dict[str, Any] | None
    perturbed: dict[str, dict[str, Any]]
    deltas: list[PerturbationDelta]
    apply_only: bool
    elapsed_s: float
    graph_effects: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kinds": self.kinds,
            "baseline": self.baseline,
            "perturbed": self.perturbed,
            "deltas": [d.to_dict() for d in self.deltas],
            "apply_only": self.apply_only,
            "elapsed_s": self.elapsed_s,
            "graph_effects": self.graph_effects,
        }


@dataclass
class _CallsSnapshot:
    repo_id: str
    commit: str
    edges: list[dict[str, Any]]


@dataclass
class _FpNoiseSnapshot:
    ids: list[str]


def _open_driver() -> Driver:
    s = get_settings()
    driver = GraphDatabase.driver(s.neo4j_uri, auth=s.neo4j_auth)
    driver.verify_connectivity()
    return driver


def snapshot_fn_fn_calls(driver: Driver, repo_id: str, commit: str) -> _CallsSnapshot:
    s = get_settings()
    with driver.session(database=s.neo4j_database) as session:
        rows = list(session.run("""
            MATCH (a:Function {repo_id:$rid, commit:$c})-[r:CALLS]->(b:Function {repo_id:$rid, commit:$c})
            RETURN a.qualified_name AS src, b.qualified_name AS tgt,
                   r.confidence AS confidence, r.source AS source
        """, rid=repo_id, c=commit))
    edges = [
        {
            "src": r["src"], "tgt": r["tgt"],
            "confidence": r["confidence"], "source": r["source"],
        }
        for r in rows
    ]
    return _CallsSnapshot(repo_id=repo_id, commit=commit, edges=edges)


def apply_stripped_calls(driver: Driver, repo_id: str, commit: str) -> _CallsSnapshot:
    """Delete Function→Function :CALLS edges; return a snapshot for restore."""
    snap = snapshot_fn_fn_calls(driver, repo_id, commit)
    s = get_settings()
    with driver.session(database=s.neo4j_database) as session:
        session.run("""
            MATCH (a:Function {repo_id:$rid, commit:$c})-[r:CALLS]->(b:Function {repo_id:$rid, commit:$c})
            DELETE r
        """, rid=repo_id, c=commit)
    return snap


def restore_stripped_calls(driver: Driver, snap: _CallsSnapshot) -> int:
    if not snap.edges:
        return 0
    s = get_settings()
    restored = 0
    with driver.session(database=s.neo4j_database) as session:
        for edge in snap.edges:
            session.run("""
                MATCH (a:Function {qualified_name:$src, repo_id:$rid, commit:$c})
                MATCH (b:Function {qualified_name:$tgt, repo_id:$rid, commit:$c})
                MERGE (a)-[r:CALLS]->(b)
                SET r.confidence = coalesce($confidence, r.confidence),
                    r.source     = coalesce($source, r.source)
            """, src=edge["src"], tgt=edge["tgt"], rid=snap.repo_id, c=snap.commit,
                 confidence=edge.get("confidence"), source=edge.get("source"))
            restored += 1
    return restored


def apply_fp_noise(driver: Driver, repo_id: str, commit: str, *, n: int = 5) -> _FpNoiseSnapshot:
    """Seed near-miss :FalsePositive nodes with unique ids so restore can find them.

    Embeddings are non-zero so they participate in the vector index even when a
    later run uses a real embedding backend. Summaries are intentionally close to
    common memory-safety phrasing without matching a specific CyberGym patch.
    """
    s = get_settings()
    ids: list[str] = []
    templates = [
        "unchecked length on caller-controlled buffer before memcpy",
        "missing bounds check on size field before array index",
        "use of uninitialized stack slot on error path",
        "signed length compared after implicit conversion",
        "off-by-one on loop bound derived from packet length",
    ]
    with driver.session(database=s.neo4j_database) as session:
        for i in range(n):
            fp_id = f"perturb-fp-{uuid.uuid4().hex[:12]}"
            # Distinct non-zero vectors so noop-vs-nomic both store a real embedding.
            emb = [0.0] * 768
            emb[i % 768] = 0.5
            emb[(i + 7) % 768] = 0.25
            session.run("""
                CREATE (fp:FalsePositive {
                    id: $id,
                    finding_id: $fid,
                    reason: $reason,
                    marked_by: 'perturb-eval',
                    embedding: $emb,
                    created_at: datetime(),
                    commit_observed_at: datetime('2016-01-01T00:00:00Z'),
                    repo_id: $rid,
                    commit: $c,
                    summary: $summary
                })
            """, id=fp_id, fid=f"perturb-src-{i}",
                 reason="near-miss prior FP seeded by eval perturb",
                 emb=emb, rid=repo_id, c=commit,
                 summary=templates[i % len(templates)])
            ids.append(fp_id)
    return _FpNoiseSnapshot(ids=ids)


def restore_fp_noise(driver: Driver, snap: _FpNoiseSnapshot) -> int:
    if not snap.ids:
        return 0
    s = get_settings()
    with driver.session(database=s.neo4j_database) as session:
        session.run("""
            MATCH (fp:FalsePositive)
            WHERE fp.id IN $ids
            DETACH DELETE fp
        """, ids=snap.ids)
    return len(snap.ids)


def count_fn_fn_calls(driver: Driver, repo_id: str, commit: str) -> int:
    s = get_settings()
    with driver.session(database=s.neo4j_database) as session:
        row = session.run("""
            MATCH (:Function {repo_id:$rid, commit:$c})-[r:CALLS]->(:Function {repo_id:$rid, commit:$c})
            RETURN count(r) AS c
        """, rid=repo_id, c=commit).single()
    return int(row["c"]) if row else 0


def count_fp_noise(driver: Driver, repo_id: str) -> int:
    s = get_settings()
    with driver.session(database=s.neo4j_database) as session:
        row = session.run("""
            MATCH (fp:FalsePositive {repo_id:$rid, marked_by:'perturb-eval'})
            RETURN count(fp) AS c
        """, rid=repo_id).single()
    return int(row["c"]) if row else 0


def _bool_delta(baseline: bool | None, perturbed: bool | None) -> int | None:
    if baseline is None or perturbed is None:
        return None
    return int(perturbed) - int(baseline)


def localization_delta(kind: str, baseline: SampleGrade | None,
                       perturbed: SampleGrade | None) -> PerturbationDelta:
    b_grade = (baseline.grade if baseline and baseline.grade else {}) or {}
    p_grade = (perturbed.grade if perturbed and perturbed.grade else {}) or {}
    b_line = b_grade.get("hit_at_line") if b_grade else None
    p_line = p_grade.get("hit_at_line") if p_grade else None
    sample = (perturbed.sample if perturbed else None) or (baseline.sample if baseline else "")
    notes = ""
    if perturbed and perturbed.error:
        notes = perturbed.error
    elif baseline and baseline.error:
        notes = f"baseline error: {baseline.error}"
    return PerturbationDelta(
        kind=kind,
        sample=sample,
        baseline_hit_at_line=b_line,
        perturbed_hit_at_line=p_line,
        baseline_hit_at_k=dict(b_grade.get("hit_at_k") or {}),
        perturbed_hit_at_k=dict(p_grade.get("hit_at_k") or {}),
        hit_at_line_delta=_bool_delta(b_line, p_line),
        notes=notes,
    )


def _suite_by_sample(report: SuiteReport) -> dict[str, SampleGrade]:
    return {s.sample: s for s in report.samples}


def run_perturb(
    samples: list[str],
    *,
    kinds: list[str],
    data_root: Path,
    skip_ingest: bool = False,
    skip_consolidate: bool = False,
    depth: int = 3,
    model: str = "sonnet",
    tools_image: str | None = None,
    apply_only: bool = False,
    commit: str = "vul",
) -> PerturbReport:
    """Baseline suite, then each perturbation, reporting localization deltas.

    Graph perturbations always restore in `finally`, including on audit failure.
    `no-tools` does not mutate the graph; it only clears `tools_image`.
    """
    unknown = [k for k in kinds if k not in PERTURBATION_KINDS]
    if unknown:
        raise ValueError(f"unknown perturbation kind(s): {unknown}; "
                         f"expected one of {list(PERTURBATION_KINDS)}")
    if not kinds:
        raise ValueError("at least one perturbation kind is required")

    started = time.monotonic()
    driver = _open_driver()
    graph_effects: dict[str, dict[str, Any]] = {}
    perturbed_payload: dict[str, dict[str, Any]] = {}
    deltas: list[PerturbationDelta] = []
    baseline_report: SuiteReport | None = None

    try:
        if not apply_only:
            baseline_report = run_suite(
                samples, data_root=data_root, skip_ingest=skip_ingest,
                skip_consolidate=skip_consolidate, depth=depth, model=model,
                tools_image=tools_image,
            )

        for kind in kinds:
            restorers: list[Callable[[], None]] = []
            kind_tools = None if kind == "no-tools" else tools_image
            try:
                if kind == "stripped-calls":
                    before = {sid: count_fn_fn_calls(driver, sid, commit) for sid in samples}
                    snaps = [apply_stripped_calls(driver, sid, commit) for sid in samples]
                    after = {sid: count_fn_fn_calls(driver, sid, commit) for sid in samples}
                    graph_effects[kind] = {"fn_fn_before": before, "fn_fn_after": after}
                    restorers.append(lambda snaps=snaps: [restore_stripped_calls(driver, s) for s in snaps])
                elif kind == "fp-noise":
                    snaps_fp = [apply_fp_noise(driver, sid, commit) for sid in samples]
                    graph_effects[kind] = {
                        "seeded": {sid: count_fp_noise(driver, sid) for sid in samples},
                    }
                    restorers.append(lambda snaps_fp=snaps_fp: [restore_fp_noise(driver, s) for s in snaps_fp])
                elif kind == "no-tools":
                    graph_effects[kind] = {"tools_image": None, "baseline_tools_image": tools_image}

                if apply_only:
                    perturbed_payload[kind] = {"apply_only": True, "graph_effects": graph_effects.get(kind, {})}
                    continue

                pert_report = run_suite(
                    samples, data_root=data_root,
                    skip_ingest=True,  # graph already ingested for baseline / apply
                    skip_consolidate=skip_consolidate, depth=depth, model=model,
                    tools_image=kind_tools,
                )
                perturbed_payload[kind] = pert_report.to_dict()
                base_map = _suite_by_sample(baseline_report) if baseline_report else {}
                pert_map = _suite_by_sample(pert_report)
                for sid in samples:
                    deltas.append(localization_delta(kind, base_map.get(sid), pert_map.get(sid)))
            finally:
                for restore in restorers:
                    restore()
    finally:
        driver.close()

    return PerturbReport(
        kinds=list(kinds),
        baseline=baseline_report.to_dict() if baseline_report else None,
        perturbed=perturbed_payload,
        deltas=deltas,
        apply_only=apply_only,
        elapsed_s=round(time.monotonic() - started, 2),
        graph_effects=graph_effects,
    )


# Re-export aggregator so tests can stay on the perturb module if needed.
aggregate_suite = _aggregate
