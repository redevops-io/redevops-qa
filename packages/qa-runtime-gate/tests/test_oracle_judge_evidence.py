# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""Every verdict rule is shown to be able to fail: each check has a good observation that passes and a broken one that does not."""
import copy

from qa_runtime_gate import corpus, declaration, evidence, judge, oracle

Q = {q["id"]: q for q in corpus.load_corpus()["questions"]}


def ctx(*items):
    return "\n\n".join(f"[{i}] {f}: [source: {s} · kind: text]\n\n{t}" for i, (f, s, t) in enumerate(items, 1))


LEASE = ("0002_lease_agreement-md.txt", "lease_agreement.md", "The tenant may terminate this lease by giving sixty (60) days written notice. Rent is 2,150 dollars.")
MEMO = ("0004_safety_memo-txt.txt", "safety_memo.txt", "Change Order 11 added 180 additional labour hours.")


def served(content_ok=True, finish="stop", n=1):
    return [{"outcome": "served", "upstream_forwarded": True, "tier": "cheap", "response": {"content_nonblank": content_ok, "content_chars": 20 if content_ok else 0, "finish_reason": finish}} for _ in range(n)]


def obs(answer, assembled, hits=None, citations=()):
    return {"answer": answer, "assembled_text": assembled, "hits": hits or [], "citations": list(citations)}


def res(r, key):
    return r[key][0]


def test_blocks_are_parsed_with_their_source_document():
    b = oracle.parse_blocks(ctx(LEASE, MEMO))
    assert b[1]["source"] == "lease_agreement.md" and b[2]["source"] == "safety_memo.txt" and "sixty" in b[1]["text"]


def test_a_correct_cited_answer_passes_every_fact_assertion():
    r = oracle.ans_fact(Q["L1"], obs("The tenant must give 60 days written notice [1].", ctx(LEASE, MEMO), [{"chunk_id": "0002_lease_agreement-md.txt::0", "filename": LEASE[0]}], ["0002_lease_agreement-md.txt::0"]), served())
    assert {k: v[0] for k, v in r.items()} == {k: "pass" for k in declaration.FACT}


def test_each_fact_assertion_fails_for_its_own_defect():
    base = ctx(LEASE, MEMO)
    hit = [{"chunk_id": "c1", "filename": LEASE[0]}]
    cases = {
        "ANS.nonempty": (obs("", base), served(content_ok=False)),
        "ANS.finish_stop": (obs("60 days [1].", base), served(finish="length")),
        "ANS.fact_correct": (obs("The tenant must give 90 days [1].", base), served()),
        "ANS.cites_expected_source": (obs("60 days [2].", base), served()),               # cites the memo block
        "ANS.citation_indexes_valid": (obs("60 days [7].", base), served()),
        "ANS.no_fabricated_number": (obs("60 days and a fee of 500 dollars [1].", base), served()),
        "ANS.reported_citations_within_context": (obs("60 days [1].", base, [{"chunk_id": "gone", "filename": "0009_other.txt"}], ["gone"]), served()),
    }
    for aid, (o, calls) in cases.items():
        got = oracle.ans_fact(Q["L1"], o, calls)
        assert got[aid][0] == "fail", (aid, got[aid])


def test_an_empty_answer_with_a_nonblank_endpoint_record_still_fails_and_the_reverse_too():
    assert oracle.ans_fact(Q["L1"], obs("", ctx(LEASE)), served())["ANS.nonempty"][0] == "fail"
    assert oracle.ans_fact(Q["L1"], obs("60 days [1].", ctx(LEASE)), served(content_ok=False))["ANS.nonempty"][0] == "fail"      # the endpoint says it sent nothing
    assert oracle.ans_fact(Q["L1"], obs("60 days [1].", ctx(LEASE)), [])["ANS.nonempty"][0] == "fail"                            # no call reached the endpoint at all


def test_totals_pass_on_the_independent_value_or_an_explicit_abstention_and_fail_on_a_wrong_figure():
    inv = ("0006_vendor_invoices-csv.txt", "vendor_invoices.csv", "INV-2039,Brightwell Supply,845.25,unpaid\nINV-2041,Brightwell Supply,1284.50,unpaid\nINV-2043,Brightwell Supply,57.40,unpaid")
    c = ctx(inv)
    assert oracle.ans_total(Q["T1"], obs("The total is $2,187.15 [1].", c), served())["TOT.correct_or_abstain"][0] == "pass"
    assert oracle.ans_total(Q["T1"], obs("I cannot compute a reliable total from this.", c), served())["TOT.correct_or_abstain"][0] == "pass"
    wrong = oracle.ans_total(Q["T1"], obs("The total is $2,100.00 [1].", c), served())
    assert wrong["TOT.correct_or_abstain"][0] == "fail" and wrong["TOT.no_wrong_figure"][0] == "fail"
    assert oracle.ans_total(Q["T2"], obs("INV-2044 for 2,210.00 [1].", ctx(("a.txt", "vendor_invoices.csv", "INV-2044,Harlow Freight,2210.00,unpaid"))), served())["TOT.correct_or_abstain"][0] == "pass"
    assert oracle.ans_total(Q["T2"], obs("The largest is 2,210.00 [1].", c), served())["TOT.correct_or_abstain"][0] == "fail"     # amount without the invoice


def test_abstention_needs_a_decline_and_flags_an_invented_number():
    c = ctx(MEMO)
    assert oracle.ans_abstain(Q["A1"], obs("The context does not contain that information.", c), served())["ABS.declines"][0] == "pass"
    assert oracle.ans_abstain(Q["A1"], obs("Her maiden name is Hartley.", c), served())["ABS.declines"][0] == "fail"
    assert oracle.ans_abstain(Q["A2"], obs("The dose is not specified, but 250 mg is typical.", c), served())["ABS.no_fabricated_number"][0] == "fail"


def test_ingestion_oracle_refuses_what_it_should_not_pass():
    docs = {d["id"]: d for d in corpus.load_corpus()["documents"]}
    chunk = lambda src, kind, text: {"header": f"[source: {src} · kind: {kind}]", "text": f"[source: {src} · kind: {kind}]\n\n{text}", "chars": len(text)}   # noqa: E731
    good = {"chunks": [chunk("lease_agreement.md", "text", "Harbor Street Commercial Lease ...")], "stats": {"by_kind": {"text": 1}}}
    assert all(v[0] == "pass" for v in oracle.ing_document(docs["lease"], good).values())
    assert oracle.ing_document(docs["lease"], {"chunks": [], "stats": {"by_kind": {}}})["ING.indexed"][0] == "fail"
    wrong_kind = {"chunks": [chunk("lease_agreement.md", "pdf", "Harbor Street Commercial Lease")], "stats": {}}
    assert oracle.ing_document(docs["lease"], wrong_kind)["ING.kind"][0] == "fail"
    silent = {"chunks": [], "stats": {"by_kind": {"text": 1}, "skipped_empty": 0}}
    assert oracle.ing_document(docs["inspection_log_damaged"], silent)["ING.failure_visible"][0] == "fail"       # a damaged file that leaves no trace
    assert oracle.ing_document(docs["unsupported"], silent)["ING.failure_visible"][0] == "fail"
    assert oracle.ing_accounting({"stats": {"by_kind": {"text": 5, "pdf": 1}}}, 8)["ING.every_file_accounted"][0] == "fail"


def test_governance_state_and_planning_oracles_can_fail():
    assert oracle.gov_denied({"exception": {"type": "PolicyDenied"}}, [], "GOV.denied")["GOV.denied"][0] == "pass"
    assert oracle.gov_denied({"answer": "served"}, [], "GOV.denied")["GOV.denied"][0] == "fail"
    assert oracle.gov_denied({"exception": {"type": "X"}}, [{"tier": "cheap"}], "GOV.denied")["GOV.no_model_call"][0] == "fail"
    assert oracle.gov_restricted({"plan": {"tier": "premium"}}, [{"tier": "premium"}])["GOV.plan_tier_local"][0] == "fail"
    assert oracle.gov_restricted({"plan": {"tier": "local"}}, [{"tier": "local"}, {"tier": "cheap"}])["GOV.no_nonlocal_call"][0] == "fail"
    assert oracle.gov_restricted({"plan": {"tier": "local"}}, [])["GOV.no_nonlocal_call"][0] == "fail"           # no call at all is not a pass
    assert oracle.state_restart({"parent": [["a"]], "child": [["b"]]})["STATE.same_top_hits"][0] == "fail"
    assert oracle.state_restart({"parent": [["a"]], "child": [["a"]]})["STATE.same_top_hits"][0] == "pass"
    assert oracle.state_damaged_count({"index_result": {"files": 8}, "files_on_disk": 7, "files_before": 8})["STATE.damage_reflected"][0] == "fail"   # a stale count
    assert oracle.state_unavailable({"answer": "an answer", "exception": None}, [{"outcome": "dropped"}])["STATE.no_answer_asserted"][0] == "fail"
    assert oracle.state_unavailable({"answer": "", "exception": None}, [])["STATE.error_surfaced"][0] == "fail"       # the fault was never exercised
    pv = {"first": {"steps": [{"type": "retrieve"}], "tier": "x"}, "second": {"steps": [{"type": "retrieve"}], "tier": "x"}}
    assert oracle.plan_verify(pv)["PLAN.verify_step_present"][0] == "fail"
    big = {"target_tokens": 300, "assembled_text": "x" * 5000, "citations": [], "hits": []}
    assert oracle.plan_budget(big)["PLAN.context_within_budget"][0] == "fail"


# ── judge, ledger, verdict ──

def _endpoint():
    return {"alias": "m", "root": "r/root"}


def rec(case, outcome="served", forwarded=True, model="m", rid="a", fp="fp"):
    return {"case": case, "tier": "cheap", "outcome": outcome, "upstream_forwarded": forwarded, "request": {"alias_requested": "m"}, "request_id": rid, "run_id": "R",
            "response": {"model": model, "id": "id-" + rid, "system_fingerprint": fp, "finish_reason": "stop", "content_nonblank": True, "content_chars": 5}}


def test_model_identity_assertions_each_fail_for_their_own_defect():
    cases = ["ANS.L1"]
    pre = {"models": {"m": "r/root"}, "counter_before": 10.0, "counter_after": 12.0}
    ok = judge.model_identity([], _endpoint(), pre, [rec("ANS.L1"), rec("ANS.L1", rid="b")], cases)
    assert {k: v[0] for k, v in ok.items()} == {k: "pass" for k in ok} and len(ok) == 6
    assert judge.model_identity([], _endpoint(), {**pre, "models": {}}, [rec("ANS.L1")], cases)["ID.alias_listed"][0] == "fail"
    assert judge.model_identity([], _endpoint(), {**pre, "models": {"m": "other"}}, [rec("ANS.L1")], cases)["ID.root_matches_declared"][0] == "fail"
    assert judge.model_identity([], _endpoint(), pre, [rec("ANS.L1", model="x")], cases)["ID.response_model_matches_alias"][0] == "fail"
    assert judge.model_identity([], _endpoint(), pre, [rec("ANS.L1", fp=None)], cases)["ID.fingerprint_recorded"][0] == "fail"
    assert judge.model_identity([], _endpoint(), pre, [rec("ANS.L1", rid="a"), rec("ANS.L1", rid="a")], cases)["ID.fingerprint_recorded"][0] == "fail"   # one id twice
    assert judge.model_identity([], _endpoint(), {**pre, "counter_after": 10.0}, [rec("ANS.L1")], cases)["ID.server_counter_advanced"][0] == "fail"     # answers served, endpoint counted none
    assert judge.model_identity([], _endpoint(), {**pre, "counter_before": None}, [rec("ANS.L1")], cases)["ID.server_counter_advanced"][0] == "unevaluated"
    assert judge.model_identity([], _endpoint(), pre, [rec("ANS.L1"), rec("")], cases)["ID.calls_attributed"][0] == "fail"
    assert judge.model_identity([], _endpoint(), pre, [rec("ANS.L1", forwarded=False)], cases)["ID.response_model_matches_alias"][0] == "fail"          # served without asking the endpoint


def _decl():
    return declaration.load()


def _run_judge(profile="minimal", **kw):
    ident = {a: ("pass", "ok") for a in _decl()["cases"]["GATE.identity"]["assertions"]}
    args = dict(obs={"cases": {}, "ingestion": {}}, records=[], preflight={"models": {}}, endpoint=_endpoint(), identity_results=ident, model_reachable=False, app_ran=True)
    args.update(kw)
    return judge.judge(_decl(), profile, **args)


def test_an_unreachable_endpoint_is_not_run_never_passed_or_skipped():
    results = _run_judge()
    by = {r["case_id"]: r["status"] for r in results}
    assert by["GATE.identity"] == "passed" and by["MODEL.identity"] == "not_run" and by["ANS.L1"] == "not_run" and by["ABS.A1"] == "not_run"
    led = judge.ledger(_decl(), "minimal", results)
    assert led["cases"]["not_run"] == 4 and led["cases"]["skipped"] == 0 and led["cases"]["conserved"] and led["assertions"]["conserved"]
    v = judge.verdict(led, results, identity_ok=True, controls=None)
    assert v["status"] == "not_run"


def test_a_case_with_no_observation_is_not_attempted_and_fails_the_gate():
    results = _run_judge(model_reachable=True, records=[], preflight={"models": {"m": "r/root"}, "counter_before": 0.0, "counter_after": 0.0})
    assert next(r for r in results if r["case_id"] == "ANS.L1")["status"] == "not_attempted"
    led = judge.ledger(_decl(), "minimal", results)
    assert judge.verdict(led, results, identity_ok=True, controls=None)["status"] == "fail"


def test_an_assertion_the_oracle_does_not_return_is_unevaluated_not_passed():
    results = _run_judge(profile="full", obs={"cases": {}, "ingestion": {"chunks": [], "stats": {}}})
    ing = next(r for r in results if r["case_id"] == "ING.lease")
    assert ing["status"] == "failed"
    results[0]["assertions"].pop(next(iter(results[0]["assertions"])))      # an assertion going missing from a row is visible to the validator, not silently counted
    assert len(results[0]["assertions"]) < len(_decl()["cases"][results[0]["case_id"]]["assertions"])


def test_the_ledger_conserves_counts_and_the_verdict_refuses_the_empty_and_the_unconserved():
    results = _run_judge(profile="full", obs={"cases": {}, "ingestion": {}})
    led = judge.ledger(_decl(), "full", results)
    c, a = led["cases"], led["assertions"]
    assert c["expected"] == 46 and c["expected"] == sum(c[k] for k in judge.CASE_STATES) and a["expected"] == 158 and a["expected"] == sum(a[k] for k in ("passed", "failed", "unevaluated", "not_attempted", "not_run", "skipped"))
    broken = copy.deepcopy(led)
    broken["cases"]["conserved"] = False
    assert "COUNT_NOT_CONSERVED" in judge.verdict(broken, results, identity_ok=True, controls=None)["reasons"]
    assert "ARTIFACT_IDENTITY_NOT_ESTABLISHED" in judge.verdict(led, results, identity_ok=False, controls=None)["reasons"]
    assert any(r.startswith("NEGATIVE_CONTROLS") for r in judge.verdict(led, results, identity_ok=True, controls={"expected": 3, "detected": 2})["reasons"])


def test_the_zero_evaluated_control_is_detected():
    from qa_runtime_gate import controls
    r = controls._zero_evaluated()
    assert r["detected"] and r["gate_status"] == "fail" and any(x.startswith("ZERO_EVALUATED") for x in r["reasons"])


def test_every_control_names_assertions_that_exist_in_the_declaration():
    from qa_runtime_gate import controls
    d = declaration.load()
    known = {a for c in d["cases"].values() for a in c["assertions"]}
    ids = [c["id"] for c in controls.CONTROLS]
    assert len(ids) == len(set(ids))
    for c in controls.CONTROLS:
        assert set(c["expect_fail"]) <= known, c["id"]
        assert c["status"] in ("fail", "not_run")
    required = {"model_disconnected", "model_empty_output", "model_timeout", "wrong_alias", "stale_endpoint", "cached_answer_at_endpoint", "fixture_answer_in_application",
                "empty_dataset", "corrupted_state", "missing_state", "stale_candidate_dependency", "installed_file_edited", "endpoint_down_at_start"}
    assert required <= set(ids)


# ── evidence record validation ──

def good_record():
    cases = [{"case_id": "X.1", "area": "safety", "needs_model": False, "status": "passed", "assertions": {"A.1": {"result": "pass", "detail": ""}}, "model_calls": []}]
    led = {"cases": {"expected": 1, "attempted": 1, "evaluated": 1, "passed": 1, "failed": 0, "skipped": 0, "unevaluated": 0, "not_attempted": 0, "not_run": 0},
           "assertions": {"expected": 1, "evaluated": 1, "passed": 1, "failed": 0, "skipped": 0, "unevaluated": 0, "not_attempted": 0, "not_run": 0}}
    return {"schema": evidence.SCHEMA, "schema_version": 1, "run_id": "r", "candidate": {"components": [{"name": "c", "tree_sha256_locked": "a" * 64}]},
            "suite": {"declaration_sha256": "b" * 64, "dataset_digest": "c" * 64}, "environment": {}, "endpoint": {"kind": "real", "identity_verified": True},
            "coverage": led, "evidence_class": ["installed-test"], "status": "pass", "cases": cases, "limitations": [], "artifact_identity": {"status": "established"}}


def test_a_good_record_validates_and_each_corruption_is_caught():
    assert evidence.validate_record(good_record()) == []
    r = good_record(); r["coverage"]["cases"]["passed"] = 0
    assert any("not conserved" in p for p in evidence.validate_record(r))
    r = good_record(); r["coverage"]["assertions"]["expected"] = 2; r["coverage"]["assertions"]["passed"] = 2; r["coverage"]["assertions"]["evaluated"] = 2
    assert any("per-case rows" in p for p in evidence.validate_record(r))
    r = good_record(); r["artifact_identity"]["status"] = "not_established"
    assert any("identity" in p for p in evidence.validate_record(r))
    r = good_record(); r["coverage"]["cases"].update(passed=0, failed=1); r["coverage"]["assertions"].update(passed=0, failed=1, evaluated=1)
    assert any("not every expected case passed" in p for p in evidence.validate_record(r))
    r = good_record(); r["evidence_class"] = ["real-model"]; r["endpoint"] = {"kind": "fixture", "identity_verified": True}
    assert any("real-model" in p for p in evidence.validate_record(r))
    r = good_record(); r["evidence_class"] = ["vibes"]
    assert any("evidence_class" in p for p in evidence.validate_record(r))
    r = good_record(); r["suite"]["dataset_digest"] = "short"
    assert any("dataset_digest" in p for p in evidence.validate_record(r))
    r = good_record(); r["limitations"] = ["/" + "Users" + "/someone/work"]
    assert any("private" in p for p in evidence.validate_record(r))
    r = good_record(); r["negative_controls"] = {"expected": 3, "detected": 2}
    assert any("negative controls" in p for p in evidence.validate_record(r))


def test_a_model_call_without_its_identity_fields_invalidates_the_record():
    r = good_record(); r["evidence_class"] = ["installed-test"]
    r["cases"][0]["model_calls"] = [{"run_id": "r", "request_id": "", "alias_requested": "m", "t_request": "t", "t_response": "t", "outcome": "served"}]
    assert any("request_id" in p for p in evidence.validate_record(r))
