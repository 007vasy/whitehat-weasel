"""Compatibility: the old residuality test module still imports via the shim."""

from __future__ import annotations

import os

os.environ.setdefault("WHW_EMBEDDING_BACKEND", "noop")

from whw.preflight import run_all_probes as preflight_run
from whw.residuality import PASS, run_all_probes


def test_residuality_module_aliases_preflight_runner():
    assert run_all_probes is preflight_run
    assert PASS == "PASS"
