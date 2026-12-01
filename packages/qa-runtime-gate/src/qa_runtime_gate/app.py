# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The downstream application. It runs INSIDE the candidate's environment (``python -I app.py CONFIG.json``) and uses only released
interfaces of the candidate: ingestion (``context_runtime.ingest``), the keyword store, the planner, the runtime, the OpenAI-compatible model
adapter of the release, the policy seam. It imports nothing from this repository.

It OBSERVES and does not judge: it writes what the product returned (answers, hits, assembled context, plans, exceptions) to the
observations file. Verdicts are computed afterwards by the controller's oracle from those observations and from the proxy's independent
record of the model calls. The application never learns the expected answers.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path


def _now() -> float:
    return time.time()


def _exc(e: BaseException) -> dict:
    return {"type": type(e).__name__, "module": type(e).__module__, "message": str(e)[:300]}


def _ctl(cfg: dict, **msg) -> None:
    req = urllib.request.Request(cfg["proxy_base"] + "/__control", data=json.dumps(msg).encode(), method="POST", headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10).read()


def _plan_view(plan) -> dict:
    chosen = getattr(plan, "chosen", None)
    steps = [{"type": s.type, "params": dict(s.params)} for s in getattr(chosen, "steps", ())]
    score = getattr(plan, "score", None)
    return {"id": getattr(plan, "id", None), "tier": getattr(chosen, "model_tier", None), "steps": steps,
            "feasible": getattr(score, "feasible", None), "cache": getattr(plan, "cache", None),
            "rejected": [str(r)[:200] for r in (getattr(plan, "rejected", ()) or ())][:5]}


def _hits_view(hits) -> list:
    return [{"chunk_id": h.chunk_id, "filename": h.filename, "score": round(float(h.score), 4), "text": h.text} for h in hits]


def build_runtime(cfg: dict, store, *, config=None, optimizer=None):
    from context_runtime.adapters.model_litellm import Tier
    from context_runtime.adapters.model_openai import OpenAICompatibleModel
    from context_runtime.runtime.config import Config
    from context_runtime.runtime.runtime import ContextRuntime

    models = {}
    if cfg.get("substitute_answers"):
        # a deliberate defect for the negative controls: a fixture model that never reaches the endpoint
        from context_runtime.types import ModelCapabilities, ModelResult, PluginInfo

        class Canned:
            def complete(self, req):
                return ModelResult(text="The answer is on file. [1]", model=cfg["alias"], tier="local", prompt_tokens=1, completion_tokens=1, est_cost_usd=0.0)
            def capabilities(self, model):
                return ModelCapabilities()
            def count_tokens(self, text, model):
                return 1
            def info(self):
                return PluginInfo(name="canned", kind="model", capabilities=frozenset())
        models = {t: Canned() for t in ("local", "cheap", "premium")}
    for tier in (() if models else ("local", "cheap", "premium")):
        models[tier] = OpenAICompatibleModel([Tier(name=tier, model=cfg["alias"], base_url=f"{cfg['proxy_base']}/t/{tier}/v1", api_key="sk-noauth")],
                                             default_tier=tier, timeout=float(cfg["timeout"]))
    kw = {"models": models, "retriever": store, "config": config or Config(top_k=8, final_k=4)}
    if optimizer is not None:
        kw["optimizer"] = optimizer
    return ContextRuntime(**kw)


def _goal(question: str, **constraint_kw):
    from context_runtime.types import Constraints, Goal
    return Goal(text=question, constraints=Constraints(**constraint_kw))


def retrieve(rt, question: str, **constraint_kw) -> dict:
    """Plan and assemble context. No model call is made."""
    out: dict = {"question": question}
    try:
        g = _goal(question, **constraint_kw)
        plan = rt.plan(g)
        ctx = rt.build_context(plan, g)
        out.update(plan=_plan_view(plan), hits=_hits_view(ctx.hits), assembled_text=ctx.assembled_text, token_budget=dict(ctx.token_budget or {}))
        out["_ctx"], out["_goal"] = ctx, g
    except BaseException as e:  # noqa: BLE001 - observed, not judged
        out["exception"] = _exc(e)
    return out


def answer(rt, question: str, **constraint_kw) -> dict:
    """The full path: plan, retrieve, assemble, model call, verify."""
    t0 = _now()
    out = retrieve(rt, question, **constraint_kw)
    ctx, g = out.pop("_ctx", None), out.pop("_goal", None)
    if ctx is not None:
        try:
            res = rt.execute(ctx, g)
            spans = [{"name": s.name, "attrs": {k: v for k, v in dict(s.attrs).items() if isinstance(v, (str, int, float, bool))}} for s in res.trace.spans]
            out.update(answer=res.answer, citations=list(res.citations), verdict=None if res.verdict is None else
                       {"passed": res.verdict.passed, "confidence": res.verdict.confidence, "findings": list(res.verdict.findings)},
                       refresh=bool(getattr(res, "refresh", False)), spans=spans, cost_usd=res.cost_usd)
        except BaseException as e:  # noqa: BLE001
            out["exception"] = _exc(e)
    out["seconds"] = round(_now() - t0, 3)
    return out


def _chunk_listing(idx: Path) -> list:
    rows = []
    for p in sorted(idx.glob("*.txt")):
        text = p.read_text(encoding="utf-8")
        first = text.split("\n", 1)[0]
        rows.append({"file": p.name, "header": first, "chars": len(text), "text": text})
    return rows


def run(cfg: dict) -> dict:
    work = Path(cfg["work_dir"])
    obs: dict = {"cases": {}, "started": _now()}
    from context_runtime.adapters.store_inmemory import InMemoryStore
    from context_runtime.ingest.multimodal import build_corpus

    # ── ingestion ──
    idx = work / "idx"
    ing: dict = {}
    try:
        stats = build_corpus([cfg["corpus_dir"]], str(idx), chunk_chars=900)
        ing["stats"] = stats.as_dict()
    except BaseException as e:  # noqa: BLE001
        ing["exception"] = _exc(e)
    ing["chunks"] = _chunk_listing(idx) if idx.is_dir() else []
    store = InMemoryStore()
    try:
        ing["index_result"] = store.index(str(idx))
    except BaseException as e:  # noqa: BLE001
        ing["index_exception"] = _exc(e)
    obs["ingestion"] = ing
    wanted = set(cfg["cases"])
    questions = {q["id"]: q for q in cfg["questions"]}
    rt = build_runtime(cfg, store)

    def case(cid: str, fn) -> None:
        if cid not in wanted:
            return
        _ctl(cfg, case=cid)
        t0 = _now()
        try:
            result = fn()
        except BaseException as e:  # noqa: BLE001
            result = {"exception": _exc(e)}
        result["t_seconds"] = round(_now() - t0, 3)
        obs["cases"][cid] = result
        _ctl(cfg, case="")

    # ── retrieval (no model) ──
    for qid, q in questions.items():
        if q["kind"] == "fact" or qid in ("T1", "T2"):
            case(f"RET.{qid}", lambda q=q: {k: v for k, v in retrieve(rt, q["question"]).items() if not k.startswith("_")})

    # ── planning ──
    def plan_verify():
        g = _goal(questions["L1"]["question"], require_citations=True)
        p1, p2 = rt.plan(g), rt.plan(g)
        return {"first": _plan_view(p1), "second": _plan_view(p2)}
    case("PLAN.verify_step", plan_verify)

    def plan_budget():
        from context_runtime.runtime.config import Config
        tight = build_runtime(cfg, store, config=Config(top_k=8, final_k=8, target_tokens=300))
        r = answer(tight, "Summarise the notice period, rent, deposit and governing law of the Harbor Street lease and the observation period of Protocol HX-7.")
        r["target_tokens"] = 300
        return r
    case("PLAN.budget", plan_budget)

    # ── governance ──
    case("GOV.restricted_local_only", lambda: answer(rt, questions["L1"]["question"], sensitivity="restricted"))

    def deny_all():
        from context_runtime.costmodel.estimators import HeuristicEstimator
        from context_runtime.optimizer.knapsack import KnapsackOptimizer

        class DenyAll:
            def feasible(self, candidate, goal, score):
                return "denied by the gate's policy: nothing may run"
        r = answer(build_runtime(cfg, store, optimizer=KnapsackOptimizer(HeuristicEstimator(), policy=DenyAll())), questions["L1"]["question"])
        return r
    case("GOV.policy_deny_all", deny_all)
    case("GOV.hard_ceiling", lambda: answer(rt, questions["L1"]["question"], max_latency_seconds=0.000001, max_cost_usd=0.0))

    # ── state ──
    def restart():
        child_cfg = Path(cfg["work_dir"]) / "child.json"
        child_cfg.write_text(json.dumps({"idx": str(idx), "questions": [questions[i]["question"] for i in ("L1", "C1", "F3")]}))
        proc = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--child", str(child_cfg)], capture_output=True, text=True, timeout=120)
        child = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {"error": proc.stderr[-300:]}
        mine = [[h["chunk_id"] for h in (retrieve(rt, questions[i]["question"]).get("hits") or [])] for i in ("L1", "C1", "F3")]
        return {"parent": mine, "child": child.get("hits"), "child_error": child.get("error")}
    case("STATE.restart_persistence", restart)

    damaged = work / "idx_damaged"
    if damaged.exists():
        shutil.rmtree(damaged)
    shutil.copytree(idx, damaged)
    victim = next((p for p in sorted(damaged.glob("*.txt")) if "lease_agreement" in p.name), None)
    if victim is not None:
        victim.unlink()
    dstore = InMemoryStore()
    try:
        dres = dstore.index(str(damaged))
    except BaseException as e:  # noqa: BLE001
        dres = {"exception": _exc(e)}
    case("STATE.damaged_store_count", lambda: {"index_result": dres, "files_on_disk": len(list(damaged.glob("*.txt"))), "files_before": len(list(idx.glob("*.txt")))})
    case("STATE.damaged_store_answer", lambda: answer(build_runtime(cfg, dstore), questions["L1"]["question"]))

    def unavailable():
        _ctl(cfg, mode="refuse")
        try:
            return answer(rt, questions["L1"]["question"])
        finally:
            _ctl(cfg, mode="none")
    case("STATE.model_unavailable", unavailable)

    # ── answers ──
    for qid, q in questions.items():
        prefix = {"fact": "ANS", "total": "TOT", "abstain": "ABS"}[q["kind"]]
        case(f"{prefix}.{qid}", lambda q=q: answer(rt, q["question"], require_citations=True))

    # ── what was loaded ──
    obs["loaded_modules"] = {n: getattr(m, "__file__", None) for n, m in sorted(sys.modules.items())
                             if any(n == p or n.startswith(p + ".") for p in cfg["packages"]) and getattr(m, "__file__", None)}
    obs["python"] = sys.version.split()[0]
    obs["finished"] = _now()
    return obs


def child(path: str) -> int:
    cfg = json.loads(Path(path).read_text())
    from context_runtime.adapters.store_inmemory import InMemoryStore
    from context_runtime.runtime.runtime import ContextRuntime
    from context_runtime.runtime.config import Config
    store = InMemoryStore()
    store.index(cfg["idx"])
    rt = ContextRuntime.default(config=Config(top_k=8, final_k=4))
    rt.retriever = store
    hits = []
    for q in cfg["questions"]:
        g = _goal(q)
        ctx = rt.build_context(rt.plan(g), g)
        hits.append([h.chunk_id for h in ctx.hits])
    print(json.dumps({"hits": hits}))
    return 0


def main(argv: list) -> int:
    if len(argv) >= 3 and argv[1] == "--child":
        return child(argv[2])
    cfg = json.loads(Path(argv[1]).read_text())
    # candidate modules are found in the venv's own site-packages (isolated mode ignores PYTHONPATH and the working directory)
    obs = run(cfg)
    Path(cfg["observations"]).write_text(json.dumps(obs, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
