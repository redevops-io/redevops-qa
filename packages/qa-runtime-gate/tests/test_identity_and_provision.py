# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from qa_runtime_gate import identity, provision

BRIDGE = Path(__file__).resolve().parents[2] / "qa-bridge" / "src"


def _record_line(root: Path, rel: str) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256((root / rel).read_bytes()).digest()).rstrip(b"=").decode()
    return f"{rel},sha256={digest},{(root / rel).stat().st_size}"


def make_site(tmp: Path, *, tamper: bool = False) -> Path:
    sp = tmp / "venv" / "lib" / "python3.12" / "site-packages"
    (sp / "demo_pkg").mkdir(parents=True)
    (sp / "demo_pkg" / "__init__.py").write_text("X = 1\n")
    (sp / "demo_pkg" / "core.py").write_text("def f():\n    return 1\n")
    info = sp / "demo_pkg-1.0.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Name: demo-pkg\nVersion: 1.0.0\n")
    rows = [_record_line(sp, "demo_pkg/__init__.py"), _record_line(sp, "demo_pkg/core.py"), "demo_pkg-1.0.0.dist-info/RECORD,,"]
    (info / "RECORD").write_text("\n".join(rows) + "\n")
    if tamper:
        (sp / "demo_pkg" / "core.py").write_text("def f():\n    return 2\n")
    return tmp / "venv"


def lock_for(venv: Path, digest_of: Path = None) -> dict:
    sp = identity.site_packages(venv)
    return {"components": [{"name": "demo", "dist": "demo-pkg", "version": "1.0.0", "package": "demo_pkg", "role": "candidate",
                            "tree_sha256": identity.tree_digest(sp, ["demo_pkg"])}]}


def test_tree_digest_is_the_same_algorithm_as_the_bridge_pins(tmp_path):
    sys.path.insert(0, str(BRIDGE))
    try:
        from redevops_qa_bridge import pins
    finally:
        sys.path.remove(str(BRIDGE))
    root = make_site(tmp_path)
    sp = identity.site_packages(root)
    (sp / "demo_pkg" / "__pycache__").mkdir()
    (sp / "demo_pkg" / "__pycache__" / "core.cpython-312.pyc").write_bytes(b"ignored")
    assert identity.tree_digest(sp, ["demo_pkg"]) == pins.tree_digest(sp, ("demo_pkg",))


def test_a_clean_installation_matches_its_lock(tmp_path):
    venv = make_site(tmp_path)
    findings, facts = identity.check_installed(lock_for(venv), venv)
    assert findings == [] and facts["demo"]["record_ok"] is True


def test_one_edited_byte_is_refused_three_ways(tmp_path):
    venv = make_site(tmp_path)
    lock = lock_for(venv)
    (identity.site_packages(venv) / "demo_pkg" / "core.py").write_text("def f():\n    return 2\n")
    codes = {f["code"] for f in identity.check_installed(lock, venv)[0]}
    assert {"TREE_DIGEST_MISMATCH", "RECORD_MISMATCH"} <= codes


def test_a_version_string_is_not_an_identity(tmp_path):
    """Two different trees with the same version string: the version check passes and the tree digest refuses."""
    venv = make_site(tmp_path)
    lock = lock_for(venv)
    (identity.site_packages(venv) / "demo_pkg" / "extra.py").write_text("Y = 2\n")
    codes = {f["code"] for f in identity.check_installed(lock, venv)[0]}
    assert "VERSION_MISMATCH" not in codes and "TREE_DIGEST_MISMATCH" in codes


def test_a_wrong_version_and_a_missing_package_are_refused(tmp_path):
    venv = make_site(tmp_path)
    lock = lock_for(venv)
    lock["components"][0]["version"] = "1.0.1"
    assert "VERSION_MISMATCH" in {f["code"] for f in identity.check_installed(lock, venv)[0]}
    lock["components"][0].update(version="1.0.0", package="no_such_pkg")
    assert "PACKAGE_MISSING" in {f["code"] for f in identity.check_installed(lock, venv)[0]}


def test_loaded_modules_must_come_from_the_venv_and_equal_the_source_bytes(tmp_path):
    venv = make_site(tmp_path)
    sp = identity.site_packages(venv)
    src = tmp_path / "src"
    (src / "demo_pkg").mkdir(parents=True)
    for n in ("__init__.py", "core.py"):
        (src / "demo_pkg" / n).write_bytes((sp / "demo_pkg" / n).read_bytes())
    lock = lock_for(venv)
    loaded = {"demo_pkg": str(sp / "demo_pkg" / "__init__.py"), "demo_pkg.core": str(sp / "demo_pkg" / "core.py")}
    findings, summary = identity.check_loaded(lock, venv, loaded, {"demo": src})
    assert findings == [] and summary["modules_checked"] == 2
    # shadowed by a file outside the environment
    outside = tmp_path / "elsewhere" / "core.py"
    outside.parent.mkdir()
    outside.write_text("def f():\n    return 1\n")
    assert [f["code"] for f in identity.check_loaded(lock, venv, {**loaded, "demo_pkg.core": str(outside)}, {"demo": src})[0]] == ["LOADED_OUTSIDE_VENV"]
    # edited after install
    (sp / "demo_pkg" / "core.py").write_text("def f():\n    return 3\n")
    assert [f["code"] for f in identity.check_loaded(lock, venv, loaded, {"demo": src})[0]] == ["LOADED_BYTES_DIFFER"]
    # nothing of the candidate loaded at all
    assert [f["code"] for f in identity.check_loaded(lock, venv, {}, {"demo": src})[0]] == ["NOT_LOADED"]


def test_a_dependency_that_was_never_imported_is_not_a_refusal_but_the_candidate_must_be_loaded(tmp_path):
    venv = make_site(tmp_path)
    lock = lock_for(venv)
    lock["components"][0]["role"] = "dependency-of-candidate"
    assert identity.check_loaded(lock, venv, {}, {"demo": tmp_path})[0] == []


# ── provisioning against a local repository (no network) ──

def _git(repo: Path, *a):
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def upstream(tmp_path):
    repo = tmp_path / "upstream"
    (repo / "demo_pkg").mkdir(parents=True)
    (repo / "demo_pkg" / "__init__.py").write_text("X = 1\n")
    _git(repo, "init", "-q")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "one")
    _git(repo, "tag", "v1")
    return repo


def comp_for(repo: Path) -> dict:
    return {"name": "demo", "dist": "demo-pkg", "version": "1.0.0", "package": "demo_pkg", "repo": str(repo), "tag": "v1", "commit": _git(repo, "rev-parse", "HEAD"),
            "tree_sha256": identity.tree_digest(repo, ["demo_pkg"]), "role": "candidate"}


def test_fetch_source_accepts_the_exact_commit_tag_and_tree(upstream, tmp_path):
    root = provision.fetch_source(comp_for(upstream), tmp_path / "w")
    assert (root / "demo_pkg" / "__init__.py").is_file()


def test_fetch_source_refuses_a_wrong_tree_digest_a_moved_tag_and_a_wrong_commit(upstream, tmp_path):
    good = comp_for(upstream)
    with pytest.raises(provision.ProvisionError) as e:
        provision.fetch_source({**good, "tree_sha256": "0" * 64}, tmp_path / "a")
    assert e.value.code == "SOURCE_DIGEST_MISMATCH"
    (upstream / "demo_pkg" / "__init__.py").write_text("X = 2\n")
    _git(upstream, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "two")
    _git(upstream, "tag", "-f", "v1")                      # the tag moves to a different commit than the lock names
    with pytest.raises(provision.ProvisionError) as e:
        provision.fetch_source(good, tmp_path / "b")
    assert e.value.code == "TAG_MISMATCH"
    with pytest.raises(provision.ProvisionError):
        provision.fetch_source({**good, "commit": "1" * 40}, tmp_path / "c")


def test_the_candidate_locks_in_the_repository_are_complete_and_name_the_release_not_a_branch():
    for p in sorted((Path(provision.__file__).parent / "data" / "candidates").glob("*.json")):
        lock = provision.load_lock(p)
        cand = [c for c in lock["components"] if c["role"] == "candidate"]
        assert len(cand) == 1 and cand[0]["tag"].startswith("v") and cand[0]["version"] == cand[0]["tag"][1:]
        assert hashlib.sha256((p.parent / lock["third_party_lock"]).read_bytes()).hexdigest() == lock["third_party_lock_sha256"]
        assert "--hash=sha256:" in (p.parent / lock["third_party_lock"]).read_text()


def test_an_incomplete_lock_is_refused(tmp_path):
    p = tmp_path / "l.json"
    p.write_text(json.dumps({"schema": "redevops-qa/runtime-gate-candidate", "version": 1, "components": [{"name": "x"}]}))
    with pytest.raises(provision.ProvisionError):
        provision.load_lock(p)
