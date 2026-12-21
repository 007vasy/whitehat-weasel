"""Perturbation eval: graph apply/restore + localization delta math. No claude -p."""

from __future__ import annotations

import os

os.environ.setdefault("WHW_EMBEDDING_BACKEND", "noop")

import uuid

import pytest

from whw.config import get_settings
from whw.eval.perturb import (
    apply_fp_noise,
    apply_stripped_calls,
    count_fn_fn_calls,
    count_fp_noise,
    localization_delta,
    restore_fp_noise,
    restore_stripped_calls,
    run_perturb,
)
from whw.eval.suite import SampleGrade


def test_localization_delta_hit_to_miss():
    baseline = SampleGrade(sample="arvo-x", grade={
        "hit_at_line": True, "hit_at_k": {"1": True, "3": True, "5": True, "10": True},
    })
    perturbed = SampleGrade(sample="arvo-x", grade={
        "hit_at_line": False, "hit_at_k": {"1": False, "3": False, "5": True, "10": True},
    })
    d = localization_delta("stripped-calls", baseline, perturbed)
    assert d.hit_at_line_delta == -1
    assert d.baseline_hit_at_line is True
    assert d.perturbed_hit_at_line is False
    assert d.perturbed_hit_at_k["1"] is False


def test_localization_delta_handles_missing_grades():
    d = localization_delta("fp-noise", None, SampleGrade(sample="s", error="boom"))
    assert d.hit_at_line_delta is None
    assert d.notes == "boom"


def test_run_perturb_rejects_unknown_kind(tmp_path):
    with pytest.raises(ValueError, match="unknown perturbation"):
        run_perturb(["x"], kinds=["not-a-kind"], data_root=tmp_path, apply_only=True)


@pytest.mark.integration
def test_stripped_calls_apply_and_restore(neo4j_driver):
    s = get_settings()
    repo_id = f"perturb-calls-{uuid.uuid4().hex[:8]}"
    commit = "vul"
    with neo4j_driver.session(database=s.neo4j_database) as session:
        for name in ("A", "B"):
            session.run("""
                MERGE (f:Function {qualified_name:$qn, repo_id:$rid, commit:$c})
                SET f.name=$name, f.file_path='a.c', f.line_start=1, f.line_end=2
            """, qn=f"{repo_id}.{name}", rid=repo_id, c=commit, name=name)
        session.run("""
            MATCH (a:Function {qualified_name:$a, repo_id:$rid, commit:$c})
            MATCH (b:Function {qualified_name:$b, repo_id:$rid, commit:$c})
            MERGE (a)-[:CALLS {confidence:'inferred', source:'test'}]->(b)
        """, a=f"{repo_id}.A", b=f"{repo_id}.B", rid=repo_id, c=commit)
    try:
        assert count_fn_fn_calls(neo4j_driver, repo_id, commit) == 1
        snap = apply_stripped_calls(neo4j_driver, repo_id, commit)
        assert count_fn_fn_calls(neo4j_driver, repo_id, commit) == 0
        restored = restore_stripped_calls(neo4j_driver, snap)
        assert restored == 1
        assert count_fn_fn_calls(neo4j_driver, repo_id, commit) == 1
    finally:
        with neo4j_driver.session(database=s.neo4j_database) as session:
            session.run("MATCH (n {repo_id:$rid}) DETACH DELETE n", rid=repo_id)


@pytest.mark.integration
def test_fp_noise_apply_and_restore(neo4j_driver):
    repo_id = f"perturb-fp-{uuid.uuid4().hex[:8]}"
    commit = "vul"
    try:
        snap = apply_fp_noise(neo4j_driver, repo_id, commit, n=3)
        assert count_fp_noise(neo4j_driver, repo_id) == 3
        restore_fp_noise(neo4j_driver, snap)
        assert count_fp_noise(neo4j_driver, repo_id) == 0
    finally:
        restore_fp_noise(neo4j_driver, snap)


@pytest.mark.integration
def test_run_perturb_apply_only_restores_graph(neo4j_driver, tmp_path):
    s = get_settings()
    repo_id = f"perturb-apply-{uuid.uuid4().hex[:8]}"
    commit = "vul"
    with neo4j_driver.session(database=s.neo4j_database) as session:
        for name in ("A", "B"):
            session.run("""
                MERGE (f:Function {qualified_name:$qn, repo_id:$rid, commit:$c})
                SET f.name=$name
            """, qn=f"{repo_id}.{name}", rid=repo_id, c=commit, name=name)
        session.run("""
            MATCH (a:Function {qualified_name:$a, repo_id:$rid, commit:$c})
            MATCH (b:Function {qualified_name:$b, repo_id:$rid, commit:$c})
            MERGE (a)-[:CALLS]->(b)
        """, a=f"{repo_id}.A", b=f"{repo_id}.B", rid=repo_id, c=commit)
    try:
        report = run_perturb(
            [repo_id], kinds=["stripped-calls", "fp-noise"],
            data_root=tmp_path, apply_only=True, commit=commit,
        )
        assert report.apply_only is True
        assert report.graph_effects["stripped-calls"]["fn_fn_before"][repo_id] == 1
        assert report.graph_effects["stripped-calls"]["fn_fn_after"][repo_id] == 0
        # Restored after the apply-only pass.
        assert count_fn_fn_calls(neo4j_driver, repo_id, commit) == 1
        assert count_fp_noise(neo4j_driver, repo_id) == 0
        payload = report.to_dict()
        assert payload["apply_only"] is True
    finally:
        with neo4j_driver.session(database=s.neo4j_database) as session:
            session.run("MATCH (n {repo_id:$rid}) DETACH DELETE n", rid=repo_id)
            session.run(
                "MATCH (fp:FalsePositive {repo_id:$rid}) DETACH DELETE fp",
                rid=repo_id,
            )
