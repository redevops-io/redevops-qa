# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""From observations to per-case verdicts and the count-conserving ledger."""
from __future__ import annotations

from typing import Dict, List, Optional

from . import corpus as corpus_mod
from . import oracle as O

PASS, FAIL, UNEVAL, NOT_ATTEMPTED, NOT_RUN = "pass", "fail", "unevaluated", "not_attempted", "not_run"
CASE_STATES = ("passed", "failed", "skipped", "unevaluated", "not_attempted", "not_run")


def _calls_for(records: List[dict], case_id: str) -> List[dict]:
    return [r for r in records if r.get("case") == case_id]


def model_identity(decl_assertions: List[str], endpoint: dict, preflight: dict, records: List[dict], declared_cases: List[str]) -> Dict[str, O.Result]:
    served = [r for r in records if r.get("outcome") == "served"]
    forwarded = [r for r in served if r.get("upstream_forwarded")]
    alias, root = endpoint["alias"], endpoint["root"]
    listed = preflight.get("models", {})
    out: Dict[str, O.Result] = {}
    out["ID.alias_listed"] = (O.PASS if alias in listed else O.FAIL, f"alias {alias!r} {'is' if alias in listed else 'is NOT'} served; the endpoint lists {sorted(listed)}")
    reported = listed.get(alias)
    out["ID.root_matches_declared"] = (O.PASS if reported == root else O.FAIL, f"the endpoint reports root {reported!r}; declared {root!r} (the alias is only a name)")
    wrong = [r["request_id"][:8] for r in forwarded if (r.get("response") or {}).get("model") != alias or (r.get("request") or {}).get("alias_requested") != alias]
    out["ID.response_model_matches_alias"] = (O.PASS if forwarded and not wrong else O.FAIL, f"{len(forwarded)} served call(s); response model differs from the alias in {len(wrong)}")
    ids = [(r.get("response") or {}).get("id") for r in forwarded]
    fps = {(r.get("response") or {}).get("system_fingerprint") for r in forwarded}
    ok = forwarded and all(ids) and len(set(ids)) == len(ids) and all(fps) and None not in fps
    out["ID.fingerprint_recorded"] = (O.PASS if ok else O.FAIL, f"{len(set(ids))} distinct response id(s) for {len(forwarded)} call(s); fingerprints {sorted(map(str, fps))}")
    before, after = preflight.get("counter_before"), preflight.get("counter_after")
    if before is None or after is None:
        out["ID.server_counter_advanced"] = (O.UNEVAL, "the endpoint's own request counter could not be read, so the calls cannot be correlated server-side")
    else:
        delta = after - before
        out["ID.server_counter_advanced"] = (O.PASS if delta >= len(served) > 0 else O.FAIL,
                                             f"server-side chat request counter rose by {delta:g}; {len(served)} answer(s) were served to the application (a lower bound: the endpoint is shared)")
    unattributed = [r for r in records if r.get("case") not in declared_cases]
    out["ID.calls_attributed"] = (O.PASS if forwarded and not unattributed else O.FAIL, f"{len(records)} call(s) recorded; {len(unattributed)} outside any declared case")
    return out


def judge(decl: dict, profile: str, *, obs: Optional[dict], records: List[dict], preflight: dict, endpoint: dict, identity_results: Dict[str, O.Result],
          model_reachable: bool, app_ran: bool) -> List[dict]:
    corpus = corpus_mod.load_corpus()
    questions = {q["id"]: q for q in corpus["questions"]}
    docs = {d["id"]: d for d in corpus["documents"]}
    case_ids = decl["profiles"][profile]["cases"]
    results: List[dict] = []
    for cid in case_ids:
        spec = decl["cases"][cid]
        calls = _calls_for(records, cid)
        verdicts: Dict[str, O.Result] = {}
        status_override: Optional[str] = None
        if cid == "GATE.identity":
            verdicts = identity_results
        elif cid == "MODEL.identity":
            if not model_reachable:
                status_override = "not_run"
            else:
                verdicts = model_identity(spec["assertions"], endpoint, preflight, records, case_ids)
        elif spec["needs_model"] and not model_reachable:
            status_override = "not_run"
        elif obs is None or not app_ran:
            status_override = "not_attempted"
        else:
            o = obs["cases"].get(cid)
            ing = obs.get("ingestion", {})
            prefix, _, rest = cid.partition(".")
            if prefix == "ING":
                if rest == "accounting":
                    verdicts = O.ing_accounting(ing, len(corpus["documents"]))
                else:
                    verdicts = O.ing_document(docs[rest], ing)
            elif o is None:
                status_override = "not_attempted"
            elif prefix == "RET":
                verdicts = O.ret_case(questions[rest], o)
            elif cid == "PLAN.verify_step":
                verdicts = O.plan_verify(o)
            elif cid == "PLAN.budget":
                verdicts = O.plan_budget(o)
            elif cid == "GOV.restricted_local_only":
                verdicts = O.gov_restricted(o, calls)
            elif cid == "GOV.policy_deny_all":
                verdicts = O.gov_denied(o, calls, "GOV.denied")
            elif cid == "GOV.hard_ceiling":
                verdicts = O.gov_denied(o, calls, "GOV.ceiling_enforced")
            elif cid == "STATE.restart_persistence":
                verdicts = O.state_restart(o)
            elif cid == "STATE.damaged_store_count":
                verdicts = O.state_damaged_count(o)
            elif cid == "STATE.damaged_store_answer":
                verdicts = O.ans_abstain(questions["L1"], o, calls)
            elif cid == "STATE.model_unavailable":
                verdicts = O.state_unavailable(o, calls)
            elif prefix == "ANS":
                verdicts = O.ans_fact(questions[rest], o, calls)
            elif prefix == "TOT":
                verdicts = O.ans_total(questions[rest], o, calls)
            elif prefix == "ABS":
                verdicts = O.ans_abstain(questions[rest], o, calls)
        assertions: Dict[str, dict] = {}
        for aid in spec["assertions"]:
            if status_override == "not_run":
                assertions[aid] = {"result": NOT_RUN, "detail": "no model endpoint could be reached"}
            elif status_override == "not_attempted":
                assertions[aid] = {"result": NOT_ATTEMPTED, "detail": "the application produced no observation for this case"}
            elif aid in verdicts:
                assertions[aid] = {"result": verdicts[aid][0], "detail": verdicts[aid][1]}
            else:
                assertions[aid] = {"result": UNEVAL, "detail": "the oracle returned no verdict for this declared assertion"}
        extra = sorted(set(verdicts) - set(spec["assertions"]))
        results.append({"case_id": cid, "area": spec["area"], "needs_model": spec["needs_model"], "assertions": assertions,
                        "undeclared_assertions_returned": extra, "model_calls": [_call_summary(r) for r in calls]})
    for r in results:
        states = {a["result"] for a in r["assertions"].values()}
        r["status"] = ("failed" if FAIL in states else "not_run" if NOT_RUN in states else "not_attempted" if NOT_ATTEMPTED in states
                       else "unevaluated" if UNEVAL in states else "passed")
    return results


def _call_summary(r: dict) -> dict:
    resp = r.get("response") or {}
    return {"run_id": r.get("run_id"), "request_id": r.get("request_id"), "case": r.get("case"), "tier": r.get("tier"),
            "alias_requested": (r.get("request") or {}).get("alias_requested"), "outcome": r.get("outcome"), "fault_mode": r.get("fault_mode"),
            "upstream_forwarded": r.get("upstream_forwarded"), "upstream_status": r.get("upstream_status"),
            "response_id": resp.get("id"), "response_model": resp.get("model"), "system_fingerprint": resp.get("system_fingerprint"),
            "finish_reason": resp.get("finish_reason"), "content_chars": resp.get("content_chars"), "content_sha256": resp.get("content_sha256"), "content_nonblank": resp.get("content_nonblank"),
            "usage": resp.get("usage"), "t_request": r.get("t_request"), "t_response": r.get("t_response"), "latency_s": r.get("latency_s"),
            "request_body_sha256": (r.get("request") or {}).get("body_sha256")}


def ledger(decl: dict, profile: str, results: List[dict]) -> dict:
    """Count conservation: every declared case and assertion ends in exactly one terminal state, and the totals add up to what was declared."""
    expected_cases = len(decl["profiles"][profile]["cases"])
    expected_asserts = sum(len(decl["cases"][c]["assertions"]) for c in decl["profiles"][profile]["cases"])
    cs = {k: 0 for k in CASE_STATES}
    for r in results:
        cs[r["status"]] += 1
    as_ = {"passed": 0, "failed": 0, "unevaluated": 0, "not_attempted": 0, "not_run": 0, "skipped": 0}
    for r in results:
        for a in r["assertions"].values():
            as_[{"pass": "passed", "fail": "failed"}.get(a["result"], a["result"])] += 1
    attempted = sum(1 for r in results if r["status"] not in ("not_attempted", "not_run"))
    evaluated_cases = cs["passed"] + cs["failed"]
    case_ledger = {"expected": expected_cases, "attempted": attempted, "evaluated": evaluated_cases, **cs,
                   "conserved": expected_cases == sum(cs.values()) == len(results)}
    assertion_ledger = {"expected": expected_asserts, "evaluated": as_["passed"] + as_["failed"], **as_,
                        "conserved": expected_asserts == sum(as_.values())}
    return {"cases": case_ledger, "assertions": assertion_ledger}


def dimensions(results: List[dict]) -> dict:
    """Safety, correctness and availability reported separately (never one blended score)."""
    def group(areas):
        sel = [r for r in results if r["area"] in areas]
        return {"cases": len(sel), "passed": sum(1 for r in sel if r["status"] == "passed"), "failed": sum(1 for r in sel if r["status"] == "failed"),
                "not_run": sum(1 for r in sel if r["status"] == "not_run"), "other": sum(1 for r in sel if r["status"] in ("unevaluated", "not_attempted", "skipped"))}
    return {"safety": group({"safety", "governance"}), "correctness": group({"correctness", "ingestion", "retrieval", "planning"}),
            "availability": group({"availability", "state"}), "identity": group({"identity"})}


def verdict(led: dict, results: List[dict], *, identity_ok: bool, controls: Optional[dict]) -> dict:
    c, a = led["cases"], led["assertions"]
    reasons: List[str] = []
    if c["expected"] == 0 or a["expected"] == 0:
        reasons.append("EMPTY_DECLARATION: nothing was expected")
    if a["evaluated"] == 0:
        reasons.append("ZERO_EVALUATED: no assertion was evaluated")
    if not (c["conserved"] and a["conserved"]):
        reasons.append("COUNT_NOT_CONSERVED")
    if c["failed"]:
        reasons.append(f"FAILED_CASES: {c['failed']}")
    if c["unevaluated"]:
        reasons.append(f"UNEVALUATED_CASES: {c['unevaluated']}")
    if c["not_attempted"]:
        reasons.append(f"NOT_ATTEMPTED_CASES: {c['not_attempted']}")
    if c["skipped"]:
        reasons.append(f"UNDECLARED_SKIPS: {c['skipped']}")
    if not identity_ok:
        reasons.append("ARTIFACT_IDENTITY_NOT_ESTABLISHED")
    if controls is not None and controls["detected"] != controls["expected"]:
        reasons.append(f"NEGATIVE_CONTROLS: {controls['detected']} of {controls['expected']} detected")
    if c["not_run"] and not reasons:
        return {"status": "not_run", "reasons": [f"NOT_RUN_CASES: {c['not_run']}"]}
    if reasons:
        if c["not_run"]:
            reasons.append(f"NOT_RUN_CASES: {c['not_run']}")
        return {"status": "fail", "reasons": reasons}
    return {"status": "pass", "reasons": []}
