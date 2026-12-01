# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""Artifact identity: is the code that ran the code the candidate lock names?

Everything here is computed by the controller from files on disk (the installed site-packages tree, the checkout at the pinned commit),
never from what the candidate reports about itself. The one thing the candidate environment contributes is the list of module files it
actually loaded while the scenarios ran (``app.py`` reports ``sys.modules``); this module then checks each of those files byte for byte
against the source tree at the pinned commit.

A distribution *version string* is not an identity: two different commits of agent-harness both say ``0.2.0``. The identity is the digest
of the package tree.
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

_SKIP_DIRS = {"__pycache__", ".git", ".hg", ".svn", ".pytest_cache"}
_SKIP_SUFFIXES = {".pyc", ".pyo"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_digest(root: Path, relative_dirs: Sequence[str]) -> str:
    """The same walk as ``redevops_qa_bridge.pins.tree_digest``: sha256 over ``<relative path>\\0<file sha256>\\n`` (sorted; bytecode and VCS
    metadata skipped). A unit test pins the two implementations to each other."""
    lines: List[str] = []
    for rel in relative_dirs:
        base = root / rel
        if not base.is_dir():
            raise FileNotFoundError(f"{rel!r} is not a directory under {root}")
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for name in sorted(filenames):
                p = Path(dirpath) / name
                if p.suffix in _SKIP_SUFFIXES:
                    continue
                lines.append(f"{p.relative_to(root).as_posix()}\0{sha256_file(p)}\n")
    return hashlib.sha256("".join(sorted(lines)).encode("utf-8")).hexdigest()


def site_packages(venv: Path) -> Path:
    found = sorted((venv / "lib").glob("python3.*/site-packages")) or sorted((venv / "Lib").glob("site-packages"))
    if not found:
        raise FileNotFoundError(f"no site-packages under {venv}")
    return found[0]


def installed_distributions(sp: Path) -> Dict[str, str]:
    """{normalised name: version} of every ``*.dist-info`` under site-packages (the full inventory, not only the candidate)."""
    out: Dict[str, str] = {}
    for info in sorted(sp.glob("*.dist-info")):
        stem = info.name[: -len(".dist-info")]
        name, _, version = stem.rpartition("-")
        out[name.lower().replace("_", "-")] = version
    return out


def _record_hash(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def verify_record(sp: Path, dist: str) -> Tuple[bool, List[str]]:
    """Every hashed file of the distribution's RECORD exists and has the recorded hash. A file edited after installation fails here."""
    wanted = dist.lower().replace("-", "_")
    infos = [d for d in sp.glob("*.dist-info") if d.name.lower().replace("-", "_").startswith(wanted + "_") or d.name.lower().replace("-", "_").startswith(wanted + "-")]
    if len(infos) != 1:
        return False, [f"expected exactly one dist-info for {dist}, found {len(infos)}"]
    problems: List[str] = []
    record = infos[0] / "RECORD"
    if not record.is_file():
        return False, ["RECORD is missing"]
    rows = 0
    for line in record.read_text(encoding="utf-8").splitlines():
        parts = line.rsplit(",", 2)
        if len(parts) != 3 or not parts[1].startswith("sha256="):
            continue
        rows += 1
        target = (sp / parts[0]).resolve()
        if not target.is_file():
            problems.append(f"missing: {parts[0]}")
        elif _record_hash(target) != parts[1][len("sha256="):]:
            problems.append(f"hash differs: {parts[0]}")
    if rows == 0:
        problems.append("RECORD lists no hashed file")
    return not problems, problems


def check_installed(lock: dict, venv: Path) -> Tuple[List[dict], Dict[str, dict]]:
    """Compare the installed tree of every component with the lock. Returns (findings, facts). A finding is a refusal."""
    sp = site_packages(venv)
    inv = installed_distributions(sp)
    findings: List[dict] = []
    facts: Dict[str, dict] = {}
    for comp in lock["components"]:
        dist = comp["dist"].lower().replace("_", "-")
        fact = {"dist": dist, "locked_version": comp["version"], "installed_version": inv.get(dist), "locked_tree_sha256": comp["tree_sha256"]}
        if inv.get(dist) != comp["version"]:
            findings.append({"code": "VERSION_MISMATCH", "component": comp["name"], "locked": comp["version"], "installed": inv.get(dist)})
        try:
            fact["installed_tree_sha256"] = tree_digest(sp, [comp["package"]])
        except FileNotFoundError as exc:
            fact["installed_tree_sha256"] = None
            findings.append({"code": "PACKAGE_MISSING", "component": comp["name"], "detail": str(exc)})
        if fact["installed_tree_sha256"] and fact["installed_tree_sha256"] != comp["tree_sha256"]:
            findings.append({"code": "TREE_DIGEST_MISMATCH", "component": comp["name"], "locked": comp["tree_sha256"], "installed": fact["installed_tree_sha256"]})
        ok, problems = verify_record(sp, dist)
        fact["record_ok"] = ok
        fact["record_problems"] = problems[:5]
        if not ok:
            findings.append({"code": "RECORD_MISMATCH", "component": comp["name"], "detail": problems[:5]})
        facts[comp["name"]] = fact
    extra = sorted(set(inv) - {c["dist"].lower().replace("_", "-") for c in lock["components"]} - set(lock.get("allowed_other_distributions", [])))
    facts["_other_distributions"] = {n: inv[n] for n in sorted(inv)}
    if extra:
        # Not a refusal by itself (third-party libraries are hash-locked separately); the inventory is evidence.
        facts["_unlisted"] = extra
    return findings, facts


def check_loaded(lock: dict, venv: Path, loaded: Dict[str, str], source_trees: Dict[str, Path]) -> Tuple[List[dict], dict]:
    """``loaded`` is {module name: file path} reported from inside the run. Every module of a locked package must (a) have been loaded at all,
    (b) come from the venv's site-packages and (c) be byte for byte the file at the pinned commit."""
    sp = site_packages(venv).resolve()
    findings: List[dict] = []
    summary = {"modules_checked": 0, "by_package": {}}
    for comp in lock["components"]:
        pkg = comp["package"]
        mods = {m: f for m, f in loaded.items() if m == pkg or m.startswith(pkg + ".")}
        summary["by_package"][pkg] = len(mods)
        if not mods:
            if comp["role"] == "candidate":
                findings.append({"code": "NOT_LOADED", "component": comp["name"], "detail": "no module of this package was loaded during the run"})
            continue            # a dependency the run never imported is verified by its installed tree only
        src = source_trees[comp["name"]]
        for mod, file in sorted(mods.items()):
            summary["modules_checked"] += 1
            p = Path(file).resolve()
            try:
                rel = p.relative_to(sp)
            except ValueError:
                findings.append({"code": "LOADED_OUTSIDE_VENV", "component": comp["name"], "module": mod, "file": "<outside site-packages>"})
                continue
            origin = src / rel
            if not origin.is_file():
                findings.append({"code": "LOADED_FILE_NOT_IN_SOURCE", "component": comp["name"], "module": mod, "file": rel.as_posix()})
            elif sha256_file(p) != sha256_file(origin):
                findings.append({"code": "LOADED_BYTES_DIFFER", "component": comp["name"], "module": mod, "file": rel.as_posix()})
    return findings, summary


def python_provenance() -> dict:
    return {"python": sys.version.split()[0], "implementation": sys.implementation.name}
