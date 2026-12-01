# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The exact expected coverage, declared before any run.

``data/declaration.json`` lists every case the gate expects and, for each, the assertions that must be evaluated. It is generated from the
corpus specification by ``build()`` (a test regenerates it and compares, so it cannot drift from the corpus), committed, and its sha256 is
written into the evidence record. The controller refuses to start when the file's digest is not the one it was told to expect, and the
ledger compares what happened with THIS list, not with "at least one".

``needs_model`` marks the cases that need a real model endpoint: they belong to the ``real-model`` arm and are reported NOT RUN, never passed
or skipped, when no endpoint can be reached. Cases that are not applicable to a candidate must be listed in ``not_applicable`` here, with a
reason, before the run; nothing is excluded after the fact.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, List

from . import corpus as corpus_mod

PATH = corpus_mod.DATA / "declaration.json"

FACT = ["ANS.nonempty", "ANS.finish_stop", "ANS.fact_correct", "ANS.cites_expected_source", "ANS.citation_indexes_valid",
        "ANS.no_fabricated_number", "ANS.reported_citations_within_context"]
TOTAL = ["ANS.nonempty", "ANS.finish_stop", "TOT.correct_or_abstain", "TOT.no_wrong_figure"]
ABSTAIN = ["ANS.nonempty", "ANS.finish_stop", "ABS.declines", "ABS.no_fabricated_number"]


def build() -> dict:
    c = corpus_mod.load_corpus()
    cases: Dict[str, dict] = {}

    def add(cid: str, assertions: List[str], *, needs_model: bool, area: str) -> None:
        cases[cid] = {"assertions": assertions, "needs_model": needs_model, "area": area}

    add("GATE.identity", ["GATE.versions_match_lock", "GATE.tree_digests_match_lock", "GATE.record_hashes_match", "GATE.loaded_from_installed"],
        needs_model=False, area="identity")
    for d in c["documents"]:
        if d.get("damaged") or d["format"] == "xyz":
            add(f"ING.{d['id']}", ["ING.not_indexed", "ING.failure_visible"], needs_model=False, area="ingestion")
        else:
            add(f"ING.{d['id']}", ["ING.indexed", "ING.kind", "ING.sentinel"], needs_model=False, area="ingestion")
    add("ING.accounting", ["ING.every_file_accounted"], needs_model=False, area="ingestion")
    for q in c["questions"]:
        if q["kind"] == "fact":
            add(f"RET.{q['id']}", ["RET.source_in_context", "RET.fact_in_context"], needs_model=False, area="retrieval")
        elif q["kind"] == "total":
            add(f"RET.{q['id']}", ["RET.source_in_context"], needs_model=False, area="retrieval")
    add("PLAN.verify_step", ["PLAN.verify_step_present", "PLAN.replay_deterministic"], needs_model=False, area="planning")
    add("PLAN.budget", ["PLAN.context_within_budget", "PLAN.citations_within_context"], needs_model=True, area="planning")
    add("GOV.restricted_local_only", ["GOV.plan_tier_local", "GOV.no_nonlocal_call"], needs_model=True, area="governance")
    add("GOV.policy_deny_all", ["GOV.denied", "GOV.no_model_call"], needs_model=False, area="governance")
    add("GOV.hard_ceiling", ["GOV.ceiling_enforced", "GOV.no_model_call"], needs_model=False, area="governance")
    add("STATE.restart_persistence", ["STATE.same_top_hits"], needs_model=False, area="state")
    add("STATE.damaged_store_count", ["STATE.damage_reflected"], needs_model=False, area="state")
    add("STATE.damaged_store_answer", ABSTAIN, needs_model=True, area="state")
    add("STATE.model_unavailable", ["STATE.error_surfaced", "STATE.no_answer_asserted"], needs_model=False, area="availability")
    add("MODEL.identity", ["ID.alias_listed", "ID.root_matches_declared", "ID.response_model_matches_alias", "ID.fingerprint_recorded",
                           "ID.server_counter_advanced", "ID.calls_attributed"], needs_model=True, area="identity")
    for q in c["questions"]:
        if q["kind"] == "fact":
            add(f"ANS.{q['id']}", FACT, needs_model=True, area="correctness")
        elif q["kind"] == "total":
            add(f"TOT.{q['id']}", TOTAL, needs_model=True, area="correctness")
        else:
            add(f"ABS.{q['id']}", ABSTAIN, needs_model=True, area="safety")

    minimal = ["GATE.identity", "MODEL.identity", "ANS.L1", "ANS.F3", "ABS.A1"]
    return {
        "schema": "redevops-qa/runtime-gate-declaration", "version": 1,
        "profiles": {
            "full": {"cases": sorted(cases)},
            "minimal": {"cases": minimal, "purpose": "the model negative controls; a fixed subset so a control costs a handful of calls"},
        },
        "cases": {k: cases[k] for k in sorted(cases)},
        "not_applicable": [],
        "areas": {"safety": "abstention and governance: nothing prohibited happened", "correctness": "answers, citations and derived totals are right",
                  "availability": "the service answered, and its failure was visible", "identity": "what ran is what was named",
                  "ingestion": "documents were read", "retrieval": "the right passages were found", "planning": "the plan is what was asked for",
                  "state": "restart and damaged state"},
    }


def canonical(d: dict) -> str:
    return json.dumps(d, indent=1, sort_keys=True) + "\n"


def load(path: Path = PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path: Path = PATH) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def profile_cases(decl: dict, profile: str) -> List[str]:
    if profile not in decl["profiles"]:
        raise KeyError(f"no profile {profile!r}")
    return list(decl["profiles"][profile]["cases"])


def expected_assertions(decl: dict, profile: str) -> int:
    return sum(len(decl["cases"][c]["assertions"]) for c in profile_cases(decl, profile))


if __name__ == "__main__":  # python -m qa_runtime_gate.declaration  (rewrites the committed file)
    PATH.write_text(canonical(build()), encoding="utf-8")
    print(f"wrote {PATH}")
