# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""``python -m qa_runtime_gate`` : run, controls, validate.

Exit status: 0 the gate passed; 1 it failed; 3 it could not run to the end (NOT RUN: for example the model endpoint was unreachable). NOT RUN is
never exit 0."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import controller, controls as controls_mod, declaration, evidence
from .controller import LOCKS


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--candidate", required=True, help="candidate lock id (data/candidates/<id>.json) or a path")
    p.add_argument("--work", required=True, type=Path, help="work directory (a fresh environment is built here)")
    p.add_argument("--out", required=True, type=Path, help="evidence record to write (JSON)")
    p.add_argument("--profile", default="full", choices=["full", "minimal"])
    p.add_argument("--fixture", action="store_true", help="use the built-in fixture endpoint (evidence class fixture; never real-model)")
    p.add_argument("--endpoint-url", default=os.environ.get("QA_GATE_ENDPOINT_URL"), help="base URL of the model endpoint, without /v1 (or QA_GATE_ENDPOINT_URL)")
    p.add_argument("--alias", default=os.environ.get("QA_GATE_ALIAS"), help="model alias the application must use (or QA_GATE_ALIAS)")
    p.add_argument("--declared-root", default=os.environ.get("QA_GATE_DECLARED_ROOT"), help="the served root the endpoint must report for that alias (or QA_GATE_DECLARED_ROOT)")
    p.add_argument("--call-timeout", type=float, default=120.0)
    p.add_argument("--expect-declaration-sha256", default=None)


def _lock(arg: str) -> Path:
    p = Path(arg)
    return p if p.is_file() else LOCKS / f"{arg}.json"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="qa_runtime_gate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    _common(r)
    c = sub.add_parser("controls", help="run every negative control; each must make the gate fail")
    _common(c)
    c.add_argument("--stale-candidate", default=None, help="lock id of an OLDER candidate to install for the stale-dependency control")
    v = sub.add_parser("validate")
    v.add_argument("record", type=Path)
    d = sub.add_parser("declaration")
    d.add_argument("--profile", default="full")
    args = ap.parse_args(argv)

    if args.cmd == "declaration":
        decl = declaration.load()
        print(json.dumps({"sha256": declaration.digest(), "cases": len(declaration.profile_cases(decl, args.profile)),
                          "assertions": declaration.expected_assertions(decl, args.profile)}))
        return 0
    if args.cmd == "validate":
        rec = json.loads(args.record.read_text())
        problems = evidence.validate_record(rec)
        print(json.dumps({"valid": not problems, "problems": problems, "status": rec.get("status")}, indent=1))
        return 0 if not problems else 1
    kw = dict(lock_path=_lock(args.candidate), work=args.work, out=args.out, profile=args.profile, endpoint_url=args.endpoint_url, alias=args.alias,
              declared_root=args.declared_root, fixture=args.fixture, call_timeout=args.call_timeout, expect_declaration_sha256=args.expect_declaration_sha256)
    if args.cmd == "run":
        rec = controller.run_gate(**kw)
        print(json.dumps({"status": rec["status"], "reasons": rec["reasons"], "coverage": rec["coverage"], "arms": rec["arms"], "evidence_class": rec["evidence_class"]}, indent=1))
        return {"pass": 0, "fail": 1, "not_run": 3}[rec["status"]]
    res = controls_mod.run_all(stale_lock=_lock(args.stale_candidate) if args.stale_candidate else None, **kw)
    print(json.dumps({k: res[k] for k in ("expected", "detected")} | {"controls": [{"id": x["id"], "detected": x["detected"], "gate_status": x["gate_status"], "reasons": x["reasons"]} for x in res["results"]]}, indent=1))
    return 0 if res["detected"] == res["expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
