"""GRAPH COVERAGE rendering + sparse-graph TRUST PATH wording."""

from __future__ import annotations

import os

os.environ.setdefault("WHW_EMBEDDING_BACKEND", "noop")

import uuid
from pathlib import Path

import pytest

from whw.config import get_settings
from whw.orchestrator import fetch_callgraph_text, measure_calls_coverage


def test_subagent_prompt_does_not_treat_empty_trust_path_as_negative_signal():
    text = (Path(__file__).resolve().parent.parent / "whw" / "prompts" / "subagent_system.md").read_text()
    assert "meaningful **negative** signal" not in text
    assert "absence of evidence" in text
    assert "Function→Function" in text or "Function->Function" in text
    assert "GRAPH COVERAGE" in text
    assert "context" in text.lower()
    assert "**drop** the hypothesis" not in text
    assert "0.88" in text


@pytest.mark.integration
def test_measure_calls_coverage_sparse_when_only_module_edges(neo4j_driver):
    s = get_settings()
    repo_id = f"cov-sparse-{uuid.uuid4().hex[:8]}"
    commit = "c1"
    with neo4j_driver.session(database=s.neo4j_database) as session:
        session.run("""
            MERGE (m:Module {qualified_name:$mq, repo_id:$rid, commit:$c})
            SET m.name='mod'
            MERGE (f:Function {qualified_name:$fq, repo_id:$rid, commit:$c})
            SET f.name='target', f.file_path='a.c', f.line_start=1, f.line_end=2
            MERGE (m)-[:CALLS]->(f)
        """, mq=f"{repo_id}.mod", fq=f"{repo_id}.target", rid=repo_id, c=commit)
    try:
        cov = measure_calls_coverage(neo4j_driver, repo_id, commit)
        assert cov.n_fn_fn == 0
        assert cov.n_module_fn == 1
        assert cov.sparse is True
        text = fetch_callgraph_text(neo4j_driver, repo_id, commit, f"{repo_id}.target", depth=3)
        assert "=== GRAPH COVERAGE" in text
        assert "SPARSE" in text
        assert "NOT a negative security" in text
    finally:
        with neo4j_driver.session(database=s.neo4j_database) as session:
            session.run("MATCH (n {repo_id:$rid}) DETACH DELETE n", rid=repo_id)


@pytest.mark.integration
def test_measure_calls_coverage_dense_fn_fn_chain(neo4j_driver):
    s = get_settings()
    repo_id = f"cov-dense-{uuid.uuid4().hex[:8]}"
    commit = "c1"
    qns = [f"{repo_id}.{n}" for n in ("A", "B", "C", "D")]
    with neo4j_driver.session(database=s.neo4j_database) as session:
        for qn, name in zip(qns, ("A", "B", "C", "D"), strict=True):
            session.run("""
                MERGE (f:Function {qualified_name:$qn, repo_id:$rid, commit:$c})
                SET f.name=$name, f.file_path='a.c', f.line_start=1, f.line_end=2
            """, qn=qn, rid=repo_id, c=commit, name=name)
        for src, dst in zip(qns, qns[1:], strict=False):
            session.run("""
                MATCH (a:Function {qualified_name:$a, repo_id:$rid, commit:$c})
                MATCH (b:Function {qualified_name:$b, repo_id:$rid, commit:$c})
                MERGE (a)-[:CALLS]->(b)
            """, a=src, b=dst, rid=repo_id, c=commit)
    try:
        cov = measure_calls_coverage(neo4j_driver, repo_id, commit)
        assert cov.n_fn_fn == 3
        assert cov.n_calls_total == 3
        assert cov.sparse is False
        text = fetch_callgraph_text(neo4j_driver, repo_id, commit, qns[-1], depth=3)
        assert "DENSE" in text
        # D has no untrusted entry upstream in this fixture.
        assert "absence of evidence" in text
    finally:
        with neo4j_driver.session(database=s.neo4j_database) as session:
            session.run("MATCH (n {repo_id:$rid}) DETACH DELETE n", rid=repo_id)
