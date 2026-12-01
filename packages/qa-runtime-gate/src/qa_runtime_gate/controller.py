# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The controller: provisions (or verifies) the candidate environment, observes the model endpoint, runs the downstream application inside the
candidate environment, judges its observations and writes the evidence record. It is the only component that holds the expected answers."""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from . import corpus as corpus_mod
from . import declaration as decl_mod
from . import evidence, identity, judge, oracle, provision
from .fakeupstream import ALIAS as FAKE_ALIAS, ROOT as FAKE_ROOT, FakeUpstream
from .proxy import ProxyServer

PKG = Path(__file__).resolve().parent
LOCKS = PKG / "data" / "candidates"
CHAT_COUNTER = re.compile(r'^vllm:request_render_duration_seconds_count\{[^}]*request_type="chat"[^}]*\}\s+([0-9.eE+-]+)\s*$', re.M)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _get(url: str, timeout: float = 10.0) -> Optional[bytes]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.read()
    except Exception:  # noqa: BLE001 - unreachable is a state, recorded by the caller
        return None


def read_counter(base: str) -> Optional[float]:
    raw = _get(base.rstrip("/") + "/metrics")
    if raw is None:
        return None
    vals = CHAT_COUNTER.findall(raw.decode("utf-8", "replace"))
    return sum(float(v) for v in vals) if vals else None


def preflight(base: str) -> dict:
    """Ask the endpoint what it serves, before anything runs. Reachability is a fact about the endpoint, not about the product."""
    raw = _get(base.rstrip("/") + "/v1/models")
    out: dict = {"reachable": False, "models": {}, "t": _now(), "counter_before": None}
    if raw is None:
        return out
    try:
        data = json.loads(raw)
        out["models"] = {m["id"]: m.get("root") for m in data.get("data", [])}
        out["reachable"] = bool(out["models"])
    except Exception:  # noqa: BLE001
        out["reachable"] = False
    out["counter_before"] = read_counter(base)
    return out


def _git_head(repo: Path) -> Optional[str]:
    try:
        return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:  # noqa: BLE001
        return None


def percentile(vals: List[float], p: float) -> Optional[float]:
    if not vals:
        return None
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(round((len(s) - 1) * p)))], 3)


def baseline_metrics(results: List[dict], obs: Optional[dict]) -> dict:
    """Measured, NON-gating numbers recorded so that a threshold can later be set from a baseline taken beforehand."""
    calls = [m for r in results for m in r["model_calls"] if m.get("outcome") == "served"]
    lat = [m["latency_s"] for m in calls if m.get("latency_s") is not None]
    toks = [(m.get("usage") or {}).get("total_tokens") for m in calls if (m.get("usage") or {}).get("total_tokens")]
    fact = [r for r in results if r["case_id"].startswith("ANS.")]
    tot = [r for r in results if r["case_id"].startswith("TOT.")]
    absn = [r for r in results if r["case_id"].startswith("ABS.")]
    precision = []
    if obs:
        for r in fact:
            ob = obs["cases"].get(r["case_id"])
            if ob and ob.get("answer") is not None:
                cited = {int(n) for n in re.findall(r"\[(\d+)\]", ob["answer"])}
                shown = oracle.parse_blocks(ob.get("assembled_text", ""))
                reported = [c for c in ob.get("citations", [])]
                by_file = {h["chunk_id"]: h["filename"] for h in ob.get("hits", [])}
                cited_files = {shown[n]["file"] for n in cited if n in shown}
                if reported:
                    precision.append(sum(1 for c in reported if by_file.get(c, c.split("::")[0]) in cited_files) / len(reported))
    return {"model_calls_served": len(calls), "latency_p50_s": percentile(lat, 0.5), "latency_p95_s": percentile(lat, 0.95),
            "total_tokens_per_call_p50": percentile([float(t) for t in toks], 0.5),
            "fact_cases": len(fact), "fact_cases_passed": sum(1 for r in fact if r["status"] == "passed"),
            "total_cases": len(tot), "total_cases_passed": sum(1 for r in tot if r["status"] == "passed"),
            "abstention_cases": len(absn), "abstention_cases_passed": sum(1 for r in absn if r["status"] == "passed"),
            "reported_citation_precision_mean": round(sum(precision) / len(precision), 3) if precision else None,
            "note": "descriptive baseline only; no threshold was set from it (see README: how thresholds would be set)"}


def run_gate(*, lock_path: Path, work: Path, out: Path, profile: str = "full", endpoint_url: Optional[str] = None, alias: Optional[str] = None,
             declared_root: Optional[str] = None, fixture: bool = False, venv: Optional[Path] = None, sources: Optional[Dict[str, Path]] = None,
             fault: Optional[dict] = None, app_timeout: int = 1500, call_timeout: float = 120.0, expect_declaration_sha256: Optional[str] = None,
             case_filter: Optional[List[str]] = None, mutate_environment: Optional[Callable[[Path], Callable[[], None]]] = None,
             mutate_corpus: Optional[Callable[[Path], None]] = None, suite_revision: Optional[str] = None, controls: Optional[dict] = None,
             provenance: Optional[dict] = None) -> dict:
    """Run the gate once and return the evidence record (also written to ``out``)."""
    started = _now()
    run_id = f"qagate-{uuid.uuid4().hex[:12]}"
    decl = decl_mod.load()
    decl_sha = decl_mod.digest()
    if expect_declaration_sha256 and decl_sha != expect_declaration_sha256:
        raise SystemExit(f"declaration digest {decl_sha} is not the expected {expect_declaration_sha256}: the coverage was changed after it was declared")
    lock = provision.load_lock(lock_path)
    work.mkdir(parents=True, exist_ok=True)

    # ── the candidate environment: built fresh, or an existing one that is verified, never trusted ──
    prov: dict = dict(provenance or {})
    if venv is None:
        venv, sources, prov = provision.create_environment(lock, lock_path.parent, work)
    assert sources is not None
    restore = mutate_environment(venv) if mutate_environment else None
    try:
        return _run(run_id, started, decl, decl_sha, lock, venv, sources, prov, work, out, profile, endpoint_url, alias, declared_root, fixture, fault,
                    app_timeout, call_timeout, case_filter, mutate_corpus, suite_revision, controls)
    finally:
        if restore:
            restore()


def _run(run_id, started, decl, decl_sha, lock, venv, sources, prov, work, out, profile, endpoint_url, alias, declared_root, fixture, fault,
         app_timeout, call_timeout, case_filter, mutate_corpus, suite_revision, controls) -> dict:
    fake = None
    if fixture:
        fake = FakeUpstream().start()
        dead = endpoint_url == "http://127.0.0.1:9"      # the 'endpoint down' control: the fixture's identity, an address nothing listens on
        endpoint_url, alias, declared_root = (endpoint_url if dead else fake.base), FAKE_ALIAS, (declared_root or FAKE_ROOT)
    if not endpoint_url or not alias or not declared_root:
        raise SystemExit("an endpoint URL, an alias and the declared served root are required (or --fixture)")
    kind = "fixture" if fixture else "real"
    pre = preflight(endpoint_url)
    reachable = pre["reachable"]
    corpus_dir = work / "corpus"
    if corpus_dir.exists():
        shutil.rmtree(corpus_dir)
    corpus_mod.materialise(corpus_dir)
    if mutate_corpus:
        mutate_corpus(corpus_dir)
    case_ids = decl["profiles"][profile]["cases"]
    if case_filter:
        raise SystemExit("a filtered case list is not a declared profile; add a profile to the declaration instead")
    proxy = ProxyServer(endpoint_url if reachable else "http://127.0.0.1:9", run_id, upstream_timeout=call_timeout + 60).start()
    if fault:
        proxy.recorder.set_mode(fault["mode"], fault.get("arg"))
    cfg = {"corpus_dir": str(corpus_dir), "work_dir": str(work / "appwork"), "proxy_base": proxy.base, "alias": fault.get("alias", alias) if fault else alias,
           "timeout": fault.get("client_timeout", call_timeout) if fault else call_timeout, "cases": [c for c in case_ids if reachable or not decl["cases"][c]["needs_model"]], "questions": corpus_mod.load_corpus()["questions"],
           "packages": [c["package"] for c in lock["components"]], "observations": str(work / "observations.json"),
           "substitute_answers": bool(fault and fault.get("substitute_answers"))}
    if not reachable:
        # nothing that needs the endpoint can run; the cases that do not need it still do, but with no model path configured they are run by the same app
        pass
    shutil.rmtree(work / "appwork", ignore_errors=True)
    (work / "appwork").mkdir(parents=True)
    app_copy = work / "app.py"
    shutil.copyfile(PKG / "app.py", app_copy)
    (work / "cfg.json").write_text(json.dumps(cfg))
    (work / "observations.json").unlink(missing_ok=True)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(work / "home"), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(work / "tmp")}
    (work / "home").mkdir(exist_ok=True)
    (work / "tmp").mkdir(exist_ok=True)
    app_stdout = ""
    app_ran, app_rc = False, None
    try:
        proc = subprocess.run([str(venv / "bin" / "python"), "-I", str(app_copy), str(work / "cfg.json")], env=env, capture_output=True, text=True, timeout=app_timeout)
        app_rc, app_stdout = proc.returncode, (proc.stdout + proc.stderr)[-1500:]
        app_ran = proc.returncode == 0 and (work / "observations.json").is_file()
    except subprocess.TimeoutExpired:
        app_stdout = "the application did not finish within the deadline"
    records = proxy.recorder.snapshot()
    pre["counter_after"] = read_counter(endpoint_url) if reachable else None
    proxy.stop()
    if fake:
        fake.stop()
    obs = json.loads((work / "observations.json").read_text()) if app_ran else None

    # ── artifact identity ──
    findings, facts = identity.check_installed(lock, venv)
    loaded_findings: List[dict] = []
    loaded_summary: dict = {}
    if obs is not None:
        loaded_findings, loaded_summary = identity.check_loaded(lock, venv, obs.get("loaded_modules", {}), sources)
    else:
        loaded_findings = [{"code": "NO_LOADED_REPORT", "detail": "the application did not report what it loaded"}]
    ok = lambda codes: not [f for f in findings if f["code"] in codes]  # noqa: E731
    ident: Dict[str, oracle.Result] = {
        "GATE.versions_match_lock": (oracle.PASS if ok({"VERSION_MISMATCH", "PACKAGE_MISSING"}) else oracle.FAIL, json.dumps([f for f in findings if f["code"] in ("VERSION_MISMATCH", "PACKAGE_MISSING")])[:300] or "ok"),
        "GATE.tree_digests_match_lock": (oracle.PASS if ok({"TREE_DIGEST_MISMATCH"}) else oracle.FAIL, json.dumps([f for f in findings if f["code"] == "TREE_DIGEST_MISMATCH"])[:300] or "installed package trees equal the locked digests"),
        "GATE.record_hashes_match": (oracle.PASS if ok({"RECORD_MISMATCH"}) else oracle.FAIL, json.dumps([f for f in findings if f["code"] == "RECORD_MISMATCH"])[:300] or "every installed file matches its RECORD hash"),
        "GATE.loaded_from_installed": (oracle.PASS if not loaded_findings else oracle.FAIL,
                                       json.dumps(loaded_findings)[:300] if loaded_findings else f"{loaded_summary.get('modules_checked')} loaded module file(s) are byte-identical to the source at the locked commits"),
    }
    identity_ok = not findings and not loaded_findings

    endpoint = {"alias": alias, "root": declared_root}
    results = judge.judge(decl, profile, obs=obs, records=records, preflight=pre, endpoint=endpoint, identity_results=ident,
                          model_reachable=reachable, app_ran=app_ran)
    led = judge.ledger(decl, profile, results)
    dims = judge.dimensions(results)
    verdict = judge.verdict(led, results, identity_ok=identity_ok, controls=controls)
    mid = next((r for r in results if r["case_id"] == "MODEL.identity"), None)
    identity_verified = bool(mid and mid["status"] == "passed")
    forwarded_ok = any(m.get("upstream_forwarded") and m.get("outcome") == "served" for r in results for m in r["model_calls"])
    classes = ["installed-test"]
    if kind == "fixture":
        classes.append("fixture")
    elif identity_verified and forwarded_ok:
        classes += ["real-service", "real-model"]
    arms = {"components": _arm(results, False), "real_model": "not_run" if not reachable else _arm(results, True)}
    c, a = led["cases"], led["assertions"]
    components = [{"name": comp["name"], "role": comp["role"], "version": comp["version"], "tag": comp.get("tag") or None, "commit": comp["commit"],
                   "tree_sha256_locked": comp["tree_sha256"], "tree_sha256_installed": facts.get(comp["name"], {}).get("installed_tree_sha256"),
                   "installed_version": facts.get(comp["name"], {}).get("installed_version"), "record_ok": facts.get(comp["name"], {}).get("record_ok")}
                  for comp in lock["components"]]
    record = {
        "schema": evidence.SCHEMA, "schema_version": 1, "run_id": run_id, "started": started, "finished": _now(),
        "candidate": {"id": lock["id"], "components": components, "python": prov.get("python"), "pip": prov.get("pip"),
                      "third_party_lock_sha256": lock["third_party_lock_sha256"], "installed_distributions": facts.get("_other_distributions"),
                      "build_note": prov.get("note")},
        "artifact_identity": {"status": "established" if identity_ok else "not_established", "findings": findings + loaded_findings,
                              "loaded_modules_checked": loaded_summary.get("modules_checked", 0), "loaded_by_package": loaded_summary.get("by_package", {})},
        "suite": {"id": "qa-runtime-gate", "revision": suite_revision or _git_head(PKG), "profile": profile, "declaration_sha256": decl_sha,
                  "dataset_digest": corpus_mod.dataset_digest()},
        "environment": {"os": platform.system().lower(), "arch": platform.machine(), "controller_python": platform.python_version()},
        "endpoint": {"alias": alias, "declared_root": declared_root, "reported_root": pre["models"].get(alias), "kind": kind, "reachable": reachable,
                     "identity_verified": identity_verified, "address": "<redacted>", "served_models": sorted(pre["models"]),
                     "system_fingerprints": sorted({m["system_fingerprint"] for r in results for m in r["model_calls"] if m.get("system_fingerprint")}),
                     "readiness_checked_at": pre["t"]},
        "coverage": {"cases": {k: c[k] for k in ("expected", "attempted", "evaluated", "passed", "failed", "skipped", "unevaluated", "not_attempted", "not_run")},
                     "assertions": {k: a[k] for k in ("expected", "evaluated", "passed", "failed", "skipped", "unevaluated", "not_attempted", "not_run")}},
        "dimensions": dims, "arms": arms, "evidence_class": classes, "status": verdict["status"], "reasons": verdict["reasons"],
        "cases": results, "baseline": baseline_metrics(results, obs),
        "application": {"exit_code": app_rc, "tail": app_stdout if not app_ran else ""},
        "limitations": [
            "the oracle's abstention test is lexical (a fixed lexicon of declining phrases), not a reading of the answer",
            "the server-side request counter is a lower bound: the endpoint is shared, so it cannot prove that no other request was made",
            "the build backend used to install the candidate is not hash-pinned; the installed tree is compared with the source at the locked commit instead",
            "the endpoint's identity is what it reports (alias, root, fingerprint); no operator attestation of the weights is available to the gate",
            "a fixture endpoint is never real-model evidence" if kind == "fixture" else "single run on one endpoint; no repeat runs were made to measure variance",
        ],
        "negative_controls": controls,
        "evidence_refs": [],
    }
    if obs is not None:
        record["application"]["python"] = obs.get("python")
    problems = evidence.validate_record(record)
    if problems:
        record["validation_problems"] = problems
        if record["status"] == "pass":
            record["status"] = "fail"
            record["reasons"].append("EVIDENCE_RECORD_INVALID")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=1, default=str), encoding="utf-8")
    return record


def _arm(results: List[dict], model: bool) -> str:
    sel = [r for r in results if r["needs_model"] == model]
    if not sel:
        return "not_applicable"
    if any(r["status"] == "failed" for r in sel):
        return "fail"
    if any(r["status"] == "not_run" for r in sel):
        return "not_run"
    if any(r["status"] in ("unevaluated", "not_attempted", "skipped") for r in sel):
        return "fail"
    return "pass"
