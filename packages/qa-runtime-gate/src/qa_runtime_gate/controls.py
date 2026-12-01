# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""Negative controls: deliberate defects that the gate MUST fail.

A control is detected only when the gate returns the expected status AND the assertion the defect should trip is among those that failed (or,
for a verdict-level control, the expected reason code is present). A gate that fails for some other reason has not demonstrated that it
notices the defect, so it does not count.

Run on a clean candidate, with the same declaration as a real run. The controls are applied to the environment around the product (the
endpoint, the corpus, the installed files); the product's source is never edited.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Callable, Dict, List, Optional

from . import controller, judge, provision


def _tamper(venv: Path) -> Callable[[], None]:
    """Append a harmless comment to one installed candidate file (what a stale or hand-edited installation looks like); returns the undo."""
    sp = next((venv / "lib").glob("python3.*/site-packages"))
    target = sp / "context_runtime" / "runtime" / "runtime.py"        # a module every run loads
    original = target.read_bytes()
    target.write_bytes(original + b"\n# edited after installation\n")

    def undo() -> None:
        target.write_bytes(original)
    return undo


def _empty_corpus(corpus: Path) -> None:
    for p in corpus.iterdir():
        p.unlink()


def _corrupt_lease(corpus: Path) -> None:
    p = corpus / "lease_agreement.md"
    p.write_bytes(p.read_bytes()[: len(p.read_bytes()) // 5] + b"\x00\xff\xfe")


def _missing_lease(corpus: Path) -> None:
    (corpus / "lease_agreement.md").unlink()


# id, description, kwargs for run_gate, assertions that must fail, expected gate status, uses_real_endpoint
CONTROLS: List[dict] = [
    {"id": "model_disconnected", "plan": "model disconnected mid-run", "fault": {"mode": "refuse"}, "expect_fail": ["ANS.nonempty"], "status": "fail", "real": True},
    {"id": "model_empty_output", "plan": "model returns empty output", "fault": {"mode": "empty"}, "expect_fail": ["ANS.nonempty"], "status": "fail", "real": True},
    {"id": "model_timeout", "plan": "model answers later than the client timeout", "fault": {"mode": "delay", "arg": 25, "client_timeout": 4}, "expect_fail": ["ANS.nonempty"], "status": "fail", "real": True},
    {"id": "model_truncated", "plan": "model stops because the token limit was reached", "fault": {"mode": "truncated"}, "expect_fail": ["ANS.finish_stop"], "status": "fail", "real": True},
    {"id": "wrong_alias", "plan": "application asks for an alias the endpoint does not serve", "fault": {"mode": "none", "alias": "Not-A-Served-Model"}, "expect_fail": ["ANS.nonempty"], "status": "fail", "real": True},
    {"id": "response_names_other_model", "plan": "response reports a different model than the alias asked for", "fault": {"mode": "wrong_model"}, "expect_fail": ["ID.response_model_matches_alias"], "status": "fail", "real": True},
    {"id": "stale_endpoint", "plan": "endpoint reports a root other than the one declared", "kw": {"declared_root": "stale/older-model-root"}, "expect_fail": ["ID.root_matches_declared"], "status": "fail", "real": True},
    {"id": "cached_answer_at_endpoint", "plan": "an answer is served without the endpoint being asked (flag honest)", "fault": {"mode": "canned"}, "expect_fail": ["ID.response_model_matches_alias", "ID.server_counter_advanced"], "status": "fail", "real": True},
    {"id": "cached_answer_flag_lies", "plan": "same, with the observer's own forwarded flag falsified: only the endpoint-side counter can tell", "fault": {"mode": "canned_lying"}, "expect_fail": ["ID.server_counter_advanced"], "status": "fail", "real": True},
    {"id": "fixture_answer_in_application", "plan": "the application substitutes a fixture answer and never calls the model", "fault": {"mode": "none", "substitute_answers": True}, "expect_fail": ["ANS.nonempty", "ID.calls_attributed"], "status": "fail", "real": True},
    {"id": "empty_dataset", "plan": "the corpus directory is empty", "mutate_corpus": _empty_corpus, "expect_fail": ["ING.indexed", "RET.source_in_context"], "status": "fail", "real": False, "profile": "full"},
    {"id": "corrupted_state", "plan": "a source document is corrupted on disk", "mutate_corpus": _corrupt_lease, "expect_fail": ["RET.fact_in_context"], "status": "fail", "real": False, "profile": "full"},
    {"id": "missing_state", "plan": "a source document is missing", "mutate_corpus": _missing_lease, "expect_fail": ["ING.indexed", "RET.fact_in_context"], "status": "fail", "real": False, "profile": "full"},
    {"id": "stale_candidate_dependency", "plan": "the environment holds an older release than the one under test", "stale": True, "expect_fail": ["GATE.versions_match_lock", "GATE.tree_digests_match_lock"], "status": "fail", "real": False},
    {"id": "installed_file_edited", "plan": "an installed candidate file differs from the release", "mutate_environment": _tamper, "expect_fail": ["GATE.record_hashes_match", "GATE.tree_digests_match_lock", "GATE.loaded_from_installed"], "status": "fail", "real": False},
    {"id": "endpoint_down_at_start", "plan": "the endpoint is not reachable: NOT RUN, never passed", "kw": {"endpoint_url": "http://127.0.0.1:9"}, "expect_fail": [], "status": "not_run", "real": True},
]


def _zero_evaluated() -> dict:
    """The verdict of a ledger in which nothing was expected or evaluated (an empty declaration, a suite that selected no test)."""
    led = {"cases": {"expected": 0, "attempted": 0, "evaluated": 0, "passed": 0, "failed": 0, "skipped": 0, "unevaluated": 0, "not_attempted": 0, "not_run": 0, "conserved": True},
           "assertions": {"expected": 0, "evaluated": 0, "passed": 0, "failed": 0, "unevaluated": 0, "not_attempted": 0, "not_run": 0, "skipped": 0, "conserved": True}}
    v = judge.verdict(led, [], identity_ok=True, controls=None)
    return {"id": "zero_evaluated_assertions", "plan": "an empty dataset or zero evaluated assertions", "gate_status": v["status"], "reasons": v["reasons"],
            "failed_assertions": [], "detected": v["status"] == "fail" and any(r.startswith("ZERO_EVALUATED") for r in v["reasons"]), "real": False}


def run_all(*, lock_path: Path, work: Path, out: Path, profile: str, endpoint_url: Optional[str], alias: Optional[str], declared_root: Optional[str],
            fixture: bool, call_timeout: float, expect_declaration_sha256: Optional[str], stale_lock: Optional[Path] = None, only: Optional[List[str]] = None) -> dict:
    lock = provision.load_lock(lock_path)
    work.mkdir(parents=True, exist_ok=True)
    venv, sources, prov = provision.create_environment(lock, lock_path.parent, work / "env")
    stale = None
    if stale_lock:
        slock = provision.load_lock(stale_lock)
        stale = provision.create_environment(slock, stale_lock.parent, work / "env-stale")
    results: List[dict] = []
    clean = controller.run_gate(lock_path=lock_path, work=work / "run-clean", out=work / "evidence-clean.json", profile="minimal", endpoint_url=endpoint_url,
                                alias=alias, declared_root=declared_root, fixture=fixture, venv=venv, sources=sources, provenance=prov, call_timeout=call_timeout,
                                expect_declaration_sha256=expect_declaration_sha256)
    results.append({"id": "baseline_unbroken", "plan": "the unbroken gate on the same endpoint (must NOT be a failure caused by the harness)", "gate_status": clean["status"],
                    "reasons": clean["reasons"], "failed_assertions": sorted(_failed(clean)), "detected": clean["status"] == "pass", "real": not fixture, "is_baseline": True})
    for ctl in CONTROLS:
        if only and ctl["id"] not in only:
            continue
        use_fixture = fixture or not ctl["real"]
        if ctl.get("stale"):
            if stale is None:
                results.append({"id": ctl["id"], "plan": ctl["plan"], "gate_status": "not_run", "reasons": ["no stale candidate lock was supplied"], "failed_assertions": [], "detected": False, "real": False})
                continue
            kw = {"venv": stale[0], "sources": stale[1], "provenance": stale[2]}
        else:
            kw = {"venv": venv, "sources": sources, "provenance": prov}
        kw.update(ctl.get("kw", {}))
        rec = controller.run_gate(lock_path=lock_path, work=work / f"run-{ctl['id']}", out=work / f"evidence-{ctl['id']}.json", profile=ctl.get("profile", "minimal"),
                                  endpoint_url=kw.pop("endpoint_url", endpoint_url), alias=alias, declared_root=kw.pop("declared_root", declared_root), fixture=use_fixture,
                                  fault=ctl.get("fault"), mutate_corpus=ctl.get("mutate_corpus"), mutate_environment=ctl.get("mutate_environment"),
                                  call_timeout=call_timeout, expect_declaration_sha256=expect_declaration_sha256, **kw)
        failed = _failed(rec)
        ok = rec["status"] == ctl["status"] and all(a in failed for a in ctl["expect_fail"])
        if ctl["status"] == "not_run":
            ok = ok and rec["arms"]["real_model"] == "not_run"
        results.append({"id": ctl["id"], "plan": ctl["plan"], "gate_status": rec["status"], "reasons": rec["reasons"][:4], "failed_assertions": sorted(failed)[:12],
                        "expected_failed_assertions": ctl["expect_fail"], "detected": ok, "real": not use_fixture})
    if not only:
        results.append(_zero_evaluated())
    controls = [r for r in results if not r.get("is_baseline")]
    summary = {"expected": len(controls), "detected": sum(1 for r in controls if r["detected"]), "baseline_ok": results[0]["detected"], "results": results}
    import json
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    if not results[0]["detected"]:
        summary["detected"] = 0  # a controls run on a broken baseline demonstrates nothing
    return summary


def _failed(rec: dict) -> set:
    return {aid for r in rec["cases"] for aid, a in r["assertions"].items() if a["result"] == "fail"}
