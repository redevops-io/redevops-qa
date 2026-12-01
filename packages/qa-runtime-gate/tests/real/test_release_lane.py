# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The real-release lane: installs the released candidate by tag and commit into a fresh environment, runs the gate against the FIXTURE endpoint
(no model is needed, and the evidence class says so), and requires every negative control to be detected. Needs network access to the candidate's
public repository and the package index; a failure to install fails the lane, it never skips.

Not collected by the offline suite (``norecursedirs`` holds ``real``); CI runs it by path and then requires the exact test count."""
import json
from pathlib import Path

import pytest

from qa_runtime_gate import controls, declaration
from qa_runtime_gate.controller import LOCKS

CAND = LOCKS / "context-runtime-0.5.2.json"
STALE = LOCKS / "context-runtime-0.5.1.json"


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    work = tmp_path_factory.mktemp("lane")
    return controls.run_all(lock_path=CAND, work=work, out=work / "controls.json", profile="minimal", endpoint_url=None, alias=None, declared_root=None, fixture=True,
                            call_timeout=60, expect_declaration_sha256=declaration.digest(), stale_lock=STALE), work


def test_the_unbroken_gate_passes_on_the_fixture_with_the_declared_coverage(run):
    summary, work = run
    rec = json.loads((work / "evidence-clean.json").read_text())
    assert rec["status"] == "pass" and rec["evidence_class"] == ["installed-test", "fixture"]
    assert rec["coverage"]["cases"]["expected"] == 5 and rec["coverage"]["cases"]["passed"] == 5 and rec["coverage"]["assertions"]["evaluated"] == 28
    assert rec["artifact_identity"]["status"] == "established" and rec["artifact_identity"]["loaded_modules_checked"] > 20
    assert rec["suite"]["declaration_sha256"] == declaration.digest()
    assert summary["baseline_ok"] is True


def test_a_fixture_run_can_never_be_labelled_real_model(run):
    _, work = run
    rec = json.loads((work / "evidence-clean.json").read_text())
    assert "real-model" not in rec["evidence_class"] and rec["endpoint"]["kind"] == "fixture"


def test_every_negative_control_is_detected_for_the_reason_it_names(run):
    summary, _ = run
    undetected = [x["id"] for x in summary["results"] if not x.get("is_baseline") and not x["detected"]]
    assert undetected == []
    assert summary["expected"] == len(controls.CONTROLS) + 1 and summary["detected"] == summary["expected"]


def test_the_endpoint_down_control_is_not_run_and_never_a_pass(run):
    summary, _ = run
    down = next(x for x in summary["results"] if x["id"] == "endpoint_down_at_start")
    assert down["gate_status"] == "not_run"


def test_the_stale_dependency_and_the_edited_file_are_refused_by_identity_not_by_behaviour(run):
    summary, _ = run
    for cid in ("stale_candidate_dependency", "installed_file_edited"):
        x = next(r for r in summary["results"] if r["id"] == cid)
        assert x["detected"] and "ARTIFACT_IDENTITY_NOT_ESTABLISHED" in x["reasons"]
