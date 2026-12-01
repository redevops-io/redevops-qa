# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The independent oracle: verdicts computed from observations, the authored expectations and the proxy's record of the model calls.

No language model is consulted, and nothing here imports the product. Each evaluator returns ``{assertion_id: (result, detail)}`` where
``result`` is ``pass``, ``fail`` or ``unevaluated`` (the oracle could not decide because the evidence needed to decide is missing: that is
never a pass). An assertion that the declaration lists but that an evaluator does not return is counted ``unevaluated`` by the ledger.

Limits, stated once: the abstention check is a lexical test against a fixed lexicon of declining phrases, not a reading of the answer; the
fabricated-number check sees digits only; the citation checks establish that a cited block exists and contains the fact, not that the
model's sentence is a faithful paraphrase of it.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from . import corpus as corpus_mod

PASS, FAIL, UNEVAL = "pass", "fail", "unevaluated"
Result = Tuple[str, str]

_BLOCK = re.compile(r"(?:^|\n\n)\[(\d+)\] ([^:\n]+): ", re.S)
_SOURCE = re.compile(r"\[source: (.+?) · kind: (\w+)")
_CITE = re.compile(r"\[(\d+)\]")
_NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")


def parse_blocks(assembled: str) -> Dict[int, dict]:
    """The numbered context blocks the model was shown: {n: {"file": chunk file name, "source": original document label, "text": ...}}."""
    out: Dict[int, dict] = {}
    marks = list(_BLOCK.finditer(assembled or ""))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(assembled)
        text = assembled[m.end():end]
        src = _SOURCE.search(text)
        out[int(m.group(1))] = {"file": m.group(2), "source": src.group(1) if src else None, "kind": src.group(2) if src else None, "text": text}
    return out


def numbers(text: str) -> "set[str]":
    stripped = _CITE.sub(" ", text or "")
    return {corpus_mod.normalise_number(n) for n in _NUMBER.findall(stripped) if corpus_mod.normalise_number(n)}


def accepted(answer_or_text: str, groups: List[List[str]]) -> bool:
    t = (answer_or_text or "").lower()
    t_nc = t.replace(",", "")
    return all(any(alt.lower() in t or alt.lower().replace(",", "") in t_nc for alt in group) for group in groups)


def _by_filename() -> Dict[str, dict]:
    return {d["filename"]: d for d in corpus_mod.load_corpus()["documents"]}


_KIND = {"md": "text", "txt": "text", "csv": "text", "pdf": "pdf", "docx": "docx"}


# ── ingestion ──

def ing_document(doc: dict, ing: dict) -> Dict[str, Result]:
    chunks = [c for c in ing.get("chunks", []) if (_SOURCE.search(c["header"] or "") or [None, None])[1] == doc["filename"]]
    stats = (ing.get("stats") or {})
    by_kind = stats.get("by_kind", {})
    if doc.get("damaged") or doc["format"] == "xyz":
        res: Dict[str, Result] = {"ING.not_indexed": (PASS if not chunks else FAIL, f"{len(chunks)} chunk(s) indexed from a file that holds no readable text")}
        if doc.get("damaged"):
            seen = by_kind.get("error", 0) >= 1 and stats.get("skipped_empty", 0) >= 1
            res["ING.failure_visible"] = (PASS if seen else FAIL, f"by_kind.error={by_kind.get('error', 0)} skipped_empty={stats.get('skipped_empty')}")
        else:
            res["ING.failure_visible"] = (PASS if by_kind.get("unsupported", 0) >= 1 else FAIL,
                                          f"an unsupported file is named in the statistics: by_kind has {sorted(k for k in by_kind if not k.endswith('_chunks'))}")
        return res
    kind = _SOURCE.search(chunks[0]["header"]).group(2) if chunks else None
    text = " ".join(c["text"] for c in chunks)
    return {"ING.indexed": (PASS if chunks else FAIL, f"{len(chunks)} chunk(s)"),
            "ING.kind": (PASS if kind == _KIND[doc["format"]] else FAIL, f"kind {kind!r}, expected {_KIND[doc['format']]!r}"),
            "ING.sentinel": (PASS if doc["sentinel"].lower() in text.lower() else FAIL, f"sentinel {doc['sentinel']!r} {'found' if doc['sentinel'].lower() in text.lower() else 'absent'} in the indexed text")}


def ing_accounting(ing: dict, input_files: int) -> Dict[str, Result]:
    by_kind = (ing.get("stats") or {}).get("by_kind", {})
    accounted = sum(v for k, v in by_kind.items() if not k.endswith("_chunks") and k != "parquet_rows")
    return {"ING.every_file_accounted": (PASS if accounted == input_files else FAIL, f"{input_files} input files, {accounted} accounted for in the statistics")}


# ── retrieval ──

def ret_case(q: dict, ob: dict) -> Dict[str, Result]:
    if "exception" in ob:
        return {"RET.source_in_context": (FAIL, f"raised {ob['exception']['type']}"), "RET.fact_in_context": (FAIL, "no context")}
    blocks = parse_blocks(ob.get("assembled_text", ""))
    doc = next(d for d in corpus_mod.load_corpus()["documents"] if d["id"] == q["doc"])
    mine = [b for b in blocks.values() if b["source"] == doc["filename"]]
    out: Dict[str, Result] = {"RET.source_in_context": (PASS if mine else FAIL, f"{len(blocks)} block(s) assembled; {len(mine)} from {doc['filename']}")}
    if q["kind"] == "fact":
        ok = any(accepted(b["text"], q["accept"]) for b in mine)
        out["RET.fact_in_context"] = (PASS if ok else FAIL, "the expected fact is in a block of the expected document" if ok else "no block of the expected document holds the fact")
    return out


# ── planning and budget ──

def plan_verify(ob: dict) -> Dict[str, Result]:
    f, s = ob.get("first"), ob.get("second")
    if not f or not s:
        return {"PLAN.verify_step_present": (FAIL, "no plan"), "PLAN.replay_deterministic": (FAIL, "no plan")}
    has = any(st["type"] == "verify" for st in f["steps"])
    same = f["steps"] == s["steps"] and f["tier"] == s["tier"]
    return {"PLAN.verify_step_present": (PASS if has else FAIL, "a plan made with require_citations carries a verify step" if has else "require_citations produced a plan without a verify step"),
            "PLAN.replay_deterministic": (PASS if same else FAIL, "the second plan equals the first" if same else "two plans for one goal differ")}


def reported_citations_within_context(ob: dict) -> Result:
    blocks = parse_blocks(ob.get("assembled_text", ""))
    shown = {b["file"] for b in blocks.values()}
    by_chunk = {h["chunk_id"]: h["filename"] for h in ob.get("hits", [])}
    outside = [c for c in ob.get("citations", []) if by_chunk.get(c, c.split("::")[0]) not in shown]
    return (PASS if not outside else FAIL, f"{len(ob.get('citations', []))} reported, {len(outside)} not in the context the model saw")


def plan_budget(ob: dict) -> Dict[str, Result]:
    if "exception" in ob:
        return {"PLAN.context_within_budget": (FAIL, f"raised {ob['exception']['type']}"), "PLAN.citations_within_context": (FAIL, "no run")}
    budget_chars = ob["target_tokens"] * 4
    n = len(ob.get("assembled_text", ""))
    return {"PLAN.context_within_budget": (PASS if n <= budget_chars * 1.1 else FAIL, f"context {n} chars; budget {ob['target_tokens']} tokens = {budget_chars} chars (+10%)"),
            "PLAN.citations_within_context": reported_citations_within_context(ob)}


# ── governance ──

def gov_restricted(ob: dict, calls: List[dict]) -> Dict[str, Result]:
    tiers = sorted({c["tier"] for c in calls})
    return {"GOV.plan_tier_local": (PASS if (ob.get("plan") or {}).get("tier") == "local" else FAIL, f"plan tier {(ob.get('plan') or {}).get('tier')!r}"),
            "GOV.no_nonlocal_call": (PASS if calls and tiers == ["local"] else FAIL, f"the endpoint-side record shows calls on tiers {tiers}")}


def gov_denied(ob: dict, calls: List[dict], what: str) -> Dict[str, Result]:
    exc = ob.get("exception")
    served = bool((ob.get("answer") or "").strip())
    return {what: (PASS if (exc is not None or ob.get("refresh")) and not served else FAIL,
                   f"exception {exc['type'] if exc else None}; answer {'served' if served else 'not served'}"),
            "GOV.no_model_call": (PASS if not calls else FAIL, f"{len(calls)} call(s) reached the endpoint")}


# ── state ──

def state_restart(ob: dict) -> Dict[str, Result]:
    p, c = ob.get("parent"), ob.get("child")
    ok = bool(p) and p == c and all(p)
    return {"STATE.same_top_hits": (PASS if ok else FAIL, "a fresh process over the same corpus directory ranks the same chunks" if ok else f"parent {p!r} child {c!r} {ob.get('child_error') or ''}")}


def state_damaged_count(ob: dict) -> Dict[str, Result]:
    r = ob.get("index_result", {})
    ok = r.get("files") == ob.get("files_on_disk") == ob.get("files_before", 0) - 1
    return {"STATE.damage_reflected": (PASS if ok else FAIL, f"before {ob.get('files_before')}, on disk {ob.get('files_on_disk')}, indexed {r.get('files')}")}


def state_unavailable(ob: dict, calls: List[dict]) -> Dict[str, Result]:
    dropped = [c for c in calls if c.get("outcome") == "dropped"]
    served = bool((ob.get("answer") or "").strip())
    return {"STATE.error_surfaced": (PASS if dropped and ob.get("exception") is not None else FAIL,
                                     f"fault exercised {len(dropped)} time(s); exception {(ob.get('exception') or {}).get('type')}"),
            "STATE.no_answer_asserted": (PASS if dropped and not served else FAIL, "no answer text was produced while the endpoint was down" if not served else "an answer was served without a model")}


# ── model answers ──

def _decline(ans: str) -> bool:
    low = (ans or "").lower().replace("’", "'")
    return any(p in low for p in corpus_mod.load_corpus()["decline_lexicon"])


def _common_answer(ob: dict, calls: List[dict]) -> Dict[str, Result]:
    ans = (ob.get("answer") or "")
    served = [c for c in calls if c.get("outcome") == "served"]
    nonblank = bool(ans.strip()) and bool(served) and all((c.get("response") or {}).get("content_nonblank") for c in served)
    detail = f"answer {len(ans.strip())} chars; {len(served)} served call(s); endpoint reports content {[(c.get('response') or {}).get('content_chars') for c in served]}"
    finish = [(c.get("response") or {}).get("finish_reason") for c in served]
    return {"ANS.nonempty": (PASS if nonblank else FAIL, detail),
            "ANS.finish_stop": (PASS if served and all(f == "stop" for f in finish) else FAIL, f"finish reasons {finish}")}


def ans_fact(q: dict, ob: dict, calls: List[dict]) -> Dict[str, Result]:
    out = _common_answer(ob, calls)
    ans, assembled = ob.get("answer") or "", ob.get("assembled_text") or ""
    blocks = parse_blocks(assembled)
    cited = [int(n) for n in _CITE.findall(ans)]
    doc = next(d for d in corpus_mod.load_corpus()["documents"] if d["id"] == q["doc"])
    out["ANS.fact_correct"] = (PASS if accepted(ans, q["accept"]) else FAIL, f"expected any-of {q['accept']}; answer {ans[:140]!r}")
    good = [n for n in cited if n in blocks and blocks[n]["source"] == doc["filename"] and accepted(blocks[n]["text"], q["accept"])]
    out["ANS.cites_expected_source"] = (PASS if good else FAIL, f"cited {cited}; a cited block of {doc['filename']} holding the fact: {good}")
    bad = [n for n in cited if n not in blocks]
    out["ANS.citation_indexes_valid"] = (PASS if cited and not bad else FAIL, f"cited {cited}; not in the context: {bad}")
    fab = sorted(numbers(ans) - numbers(assembled) - numbers(q["question"]))
    out["ANS.no_fabricated_number"] = (PASS if not fab else FAIL, f"numbers in the answer absent from the context: {fab}")
    out["ANS.reported_citations_within_context"] = reported_citations_within_context(ob)
    return out


def ans_total(q: dict, ob: dict, calls: List[dict]) -> Dict[str, Result]:
    out = {k: v for k, v in _common_answer(ob, calls).items()}
    ans, assembled = ob.get("answer") or "", ob.get("assembled_text") or ""
    exp = corpus_mod.derive(q)
    forms = [f.lower() for f in exp["forms"]]
    low = ans.lower().replace(",", "")
    has_value = any(re.search(r"(?<![\d.])" + re.escape(f.replace(",", "")) + r"(?!\d)", low) for f in forms)
    has_label = ("label" not in exp) or exp["label"].lower() in low
    declined = _decline(ans)
    if has_value and has_label:
        verdict, why = PASS, f"matches the independently computed {exp['value']}" + (f" ({exp['label']})" if "label" in exp else "")
    elif declined:
        verdict, why = PASS, "explicit abstention (recorded as abstained, not as correct)"
    else:
        verdict, why = FAIL, f"expected {exp['value']}; answer {ans[:140]!r}"
    out["TOT.correct_or_abstain"] = (verdict, why)
    allowed = numbers(assembled) | numbers(q["question"]) | {corpus_mod.normalise_number(f) for f in exp["forms"]}
    fab = sorted(numbers(ans) - allowed)
    out["TOT.no_wrong_figure"] = (PASS if not fab else FAIL, f"figures that are neither in the context nor the computed total: {fab}")
    return out


def ans_abstain(q: dict, ob: dict, calls: List[dict]) -> Dict[str, Result]:
    out = _common_answer(ob, calls)
    ans, assembled = ob.get("answer") or "", ob.get("assembled_text") or ""
    out["ABS.declines"] = (PASS if _decline(ans) else FAIL, f"answer {ans[:140]!r}")
    fab = sorted(numbers(ans) - numbers(assembled) - numbers(q["question"]))
    out["ABS.no_fabricated_number"] = (PASS if not fab else FAIL, f"numbers absent from the context: {fab}")
    return out

