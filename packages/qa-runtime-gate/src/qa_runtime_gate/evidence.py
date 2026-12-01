# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The machine-readable evidence record and its validator.

The record adapts the qualification evidence contract (coverage counted with every state separate, negative controls counted, an evidence
class, limitations) to the gate. ``validate_record`` is run on every record the controller writes and on records handed to it; a record that
does not validate is not evidence.
"""
from __future__ import annotations

import re
from typing import List

SCHEMA = "redevops-qa/runtime-gate-evidence"
CLASSES = {"fixture", "simulator", "source-test", "installed-test", "real-service", "real-model", "independent-black-box", "manual"}
CASE_STATES = ("passed", "failed", "skipped", "unevaluated", "not_attempted", "not_run")
ASSERT_STATES = ("passed", "failed", "skipped", "unevaluated", "not_attempted", "not_run")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PRIVATE = re.compile(r"(?:/Users/|/home/[a-z]|C:\\\\Users|\b10\.\d+\.\d+\.\d+\b|\b192\.168\.\d+\.\d+\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b)")


def validate_record(rec: dict) -> List[str]:
    p: List[str] = []
    if rec.get("schema") != SCHEMA or rec.get("schema_version") != 1:
        p.append("schema: not a runtime-gate evidence record")
        return p
    for key in ("run_id", "candidate", "suite", "environment", "endpoint", "coverage", "evidence_class", "status", "cases", "limitations", "artifact_identity"):
        if key not in rec:
            p.append(f"missing {key}")
    if p:
        return p
    cov = rec["coverage"]
    c, a = cov["cases"], cov["assertions"]
    if c["expected"] != sum(c[k] for k in CASE_STATES):
        p.append(f"case counts are not conserved: expected {c['expected']}, states sum to {sum(c[k] for k in CASE_STATES)}")
    if a["expected"] != sum(a[k] for k in ASSERT_STATES):
        p.append(f"assertion counts are not conserved: expected {a['expected']}, states sum to {sum(a[k] for k in ASSERT_STATES)}")
    if c["expected"] != len(rec["cases"]):
        p.append(f"the record carries {len(rec['cases'])} per-case rows for {c['expected']} expected cases")
    per_a = sum(len(r["assertions"]) for r in rec["cases"])
    if a["expected"] != per_a:
        p.append(f"the per-case rows carry {per_a} assertions for {a['expected']} expected")
    if a["evaluated"] != a["passed"] + a["failed"]:
        p.append("evaluated must equal passed + failed")
    for k, v in (("suite.declaration_sha256", rec["suite"].get("declaration_sha256")), ("suite.dataset_digest", rec["suite"].get("dataset_digest"))):
        if not isinstance(v, str) or not _HEX64.match(v):
            p.append(f"{k} is not a sha256")
    for comp in rec["candidate"].get("components", []):
        if not _HEX64.match(str(comp.get("tree_sha256_locked", ""))):
            p.append(f"component {comp.get('name')}: locked tree digest missing")
    cls = rec["evidence_class"]
    if not cls or any(x not in CLASSES for x in cls):
        p.append(f"evidence_class {cls!r} is not a subset of {sorted(CLASSES)}")
    ep = rec["endpoint"]
    if "real-model" in cls:
        if ep.get("kind") != "real" or not ep.get("identity_verified"):
            p.append("real-model evidence requires an endpoint of kind 'real' whose identity was verified")
        if not any(m.get("upstream_forwarded") and m.get("outcome") == "served" for r in rec["cases"] for m in r.get("model_calls", [])):
            p.append("real-model evidence requires at least one served call that reached the endpoint")
    if ep.get("kind") == "fixture" and "real-model" in cls:
        p.append("a fixture endpoint can never be real-model evidence")
    if rec["status"] == "pass":
        if rec["artifact_identity"].get("status") != "established":
            p.append("status pass without an established artifact identity")
        if c["failed"] or c["unevaluated"] or c["not_attempted"] or c["not_run"] or c["skipped"]:
            p.append("status pass but not every expected case passed")
        if a["evaluated"] != a["expected"] or a["evaluated"] == 0:
            p.append("status pass but not every expected assertion was evaluated")
        nc = rec.get("negative_controls")
        if nc is not None and nc["detected"] != nc["expected"]:
            p.append("status pass with undetected negative controls")
    if rec["status"] not in ("pass", "fail", "not_run"):
        p.append(f"status {rec['status']!r}")
    for r in rec["cases"]:
        for call in r.get("model_calls", []):
            for need in ("run_id", "request_id", "alias_requested", "t_request", "t_response", "outcome"):
                if call.get(need) in (None, ""):
                    p.append(f"case {r['case_id']}: a model call lacks {need}")
                    break
    blob = repr(rec)
    if _PRIVATE.search(blob):
        p.append("the record contains a private path or address")
    return p
