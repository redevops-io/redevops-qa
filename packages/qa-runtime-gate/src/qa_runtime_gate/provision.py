# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""Install the candidate by exact release and prove what was installed.

Order of events, every step a refusal on mismatch:

1. each component is fetched at its pinned *commit*; HEAD must equal the commit, the tag (when the lock names one) must point at that commit,
   and the tree digest of the package directory at that commit must equal the lock's digest;
2. a fresh virtual environment is created (never an existing one);
3. the third-party libraries are installed with ``pip install --require-hashes --no-deps`` from the hash lock (the lock's own sha256 is
   checked first);
4. each component is installed from the verified checkout (``--no-deps``; the build backend is not hash-pinned, which is why step 5 exists);
5. the installed package trees are compared with the lock by ``identity.check_installed``.

A lock that names the wrong commit, a checkout that was moved, an installation that differs from the source by one byte, and an environment
that contains a package the lock does not know are all refused. Nothing here reads a network address other than the lock's own ``repo``.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import identity


class ProvisionError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _run(argv: List[str], *, cwd: "Path | None" = None, env: "Dict[str, str] | None" = None) -> str:
    proc = subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True)
    if proc.returncode:
        raise ProvisionError("COMMAND_FAILED", f"{' '.join(argv[:4])}... exit {proc.returncode}: {(proc.stderr or proc.stdout).strip()[-600:]}")
    return proc.stdout


def load_lock(path: Path) -> dict:
    lock = json.loads(path.read_text(encoding="utf-8"))
    if lock.get("schema") != "redevops-qa/runtime-gate-candidate" or lock.get("version") != 1:
        raise ProvisionError("LOCK_SCHEMA", f"{path} is not a candidate lock")
    seen = set()
    for c in lock["components"]:
        for key in ("name", "dist", "version", "package", "repo", "commit", "tree_sha256", "role"):
            if not c.get(key):
                raise ProvisionError("LOCK_INCOMPLETE", f"component {c.get('name')!r} lacks {key!r}")
        if len(c["commit"]) != 40 or len(c["tree_sha256"]) != 64:
            raise ProvisionError("LOCK_INCOMPLETE", f"component {c['name']!r}: commit must be 40 hex and tree_sha256 64 hex")
        if c["name"] in seen:
            raise ProvisionError("LOCK_INCOMPLETE", f"component {c['name']!r} twice")
        seen.add(c["name"])
    if not any(c["role"] == "candidate" for c in lock["components"]):
        raise ProvisionError("LOCK_INCOMPLETE", "the lock names no candidate component")
    return lock


def fetch_source(comp: dict, dest: Path) -> Path:
    """Clone ``comp['repo']`` into ``dest`` and detach at the pinned commit; verify HEAD, the tag and the package tree digest."""
    if not (dest / ".git").is_dir():
        dest.parent.mkdir(parents=True, exist_ok=True)
        _run(["git", "clone", "--quiet", "--no-checkout", comp["repo"], str(dest)])
    _run(["git", "fetch", "--quiet", "--tags", "origin"], cwd=dest)
    _run(["git", "checkout", "--quiet", "--detach", comp["commit"]], cwd=dest)
    head = _run(["git", "rev-parse", "HEAD"], cwd=dest).strip()
    if head != comp["commit"]:
        raise ProvisionError("COMMIT_MISMATCH", f"{comp['name']}: HEAD {head} is not the locked commit {comp['commit']}")
    tag = comp.get("tag")
    if tag:
        tagged = _run(["git", "rev-parse", f"refs/tags/{tag}^{{commit}}"], cwd=dest).strip()
        if tagged != comp["commit"]:
            raise ProvisionError("TAG_MISMATCH", f"{comp['name']}: tag {tag} points at {tagged}, the lock says {comp['commit']}")
    if _run(["git", "status", "--porcelain"], cwd=dest).strip():
        raise ProvisionError("DIRTY_SOURCE", f"{comp['name']}: the checkout is not clean")
    root = dest / comp.get("source_root", "")
    digest = identity.tree_digest(root, [comp["package"]])
    if digest != comp["tree_sha256"]:
        raise ProvisionError("SOURCE_DIGEST_MISMATCH", f"{comp['name']}: package tree at {comp['commit'][:12]} is {digest}, the lock says {comp['tree_sha256']}")
    return root


def create_environment(lock: dict, lock_dir: Path, work: Path, *, python: str = sys.executable) -> Tuple[Path, Dict[str, Path], dict]:
    """Build ``work/venv`` and return (venv, {component: source root}, provenance). ``work`` must not hold a venv yet."""
    venv = work / "venv"
    if venv.exists():
        raise ProvisionError("VENV_EXISTS", f"{venv} exists: an environment is built fresh, never reused")
    work.mkdir(parents=True, exist_ok=True)
    third = lock_dir / lock["third_party_lock"]
    if hashlib.sha256(third.read_bytes()).hexdigest() != lock["third_party_lock_sha256"]:
        raise ProvisionError("THIRD_PARTY_LOCK_CHANGED", f"{third.name} does not match the digest in the candidate lock")
    sources: Dict[str, Path] = {}
    for comp in lock["components"]:
        sources[comp["name"]] = fetch_source(comp, work / "src" / comp["name"])
    _run([python, "-m", "venv", str(venv)])
    vpy = str(venv / "bin" / "python")
    clean_env = {"PATH": "/usr/bin:/bin", "HOME": str(work / "home"), "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    (work / "home").mkdir(exist_ok=True)
    _run([vpy, "-m", "pip", "install", "--quiet", "--require-hashes", "--no-deps", "-r", str(third)], env=clean_env)
    for comp in lock["components"]:
        root = sources[comp["name"]]
        repo_root = work / "src" / comp["name"]
        _run([vpy, "-m", "pip", "install", "--quiet", "--no-deps", "--no-cache-dir", str(repo_root)], env=clean_env)
    pip_version = _run([vpy, "-m", "pip", "--version"], env=clean_env).split()[1]
    provenance = {"python": _run([vpy, "-c", "import sys;print(sys.version.split()[0])"]).strip(), "pip": pip_version,
                  "third_party_lock": lock["third_party_lock"], "third_party_lock_sha256": lock["third_party_lock_sha256"],
                  "build_backend_pinned": False,
                  "note": "the build backend is not hash-pinned; the installed tree is therefore compared with the source tree at the locked commit"}
    findings, _facts = identity.check_installed(lock, venv)
    if findings:
        raise ProvisionError("INSTALLED_DIFFERS_FROM_LOCK", json.dumps(findings)[:900])
    return venv, sources, provenance
