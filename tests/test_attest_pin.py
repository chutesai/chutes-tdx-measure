"""chutes-attest is a dependency pinned to one commit: pyproject.toml names it (git), requirements.lock
names GitHub's archive of the same commit with its sha256, and the installed chutes-attest is that
archive or that commit. ``make attest-archive`` checks the archive against the commit's tree."""

import importlib.metadata
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPOSITORY = "https://github.com/chutesai/chutes-attest"


def read(name):
    with open(os.path.join(ROOT, name)) as stream:
        return stream.read()


def pyproject_commit():
    pins = re.findall(r'"chutes-attest @ git\+' + re.escape(REPOSITORY) + r'@([0-9a-f]{40})"', read("pyproject.toml"))
    assert len(pins) == 1, pins
    return pins[0]


def lock_pin():
    """(commit, sha256) of the requirements.lock entry: the archive URL and its one hash."""
    pins = re.findall(r"^chutes-attest @ " + re.escape(REPOSITORY) + r"/archive/([0-9a-f]{40})\.tar\.gz \\\n"
                      r"    --hash=sha256:([0-9a-f]{64})\n(?! )", read("requirements.lock"), re.M)
    assert len(pins) == 1, pins
    return pins[0]


def test_pyproject_and_lock_name_one_commit():
    assert lock_pin()[0] == pyproject_commit()
    # One chutes-attest entry, and no other direct reference in the lock.
    assert len(re.findall(r"^chutes-attest\b", read("requirements.lock"), re.M)) == 1
    assert len(re.findall(r"^\S+ @ ", read("requirements.lock"), re.M)) == 1


def test_the_installed_chutes_attest_is_the_pinned_one():
    commit, sha256 = lock_pin()
    direct = json.loads(importlib.metadata.distribution("chutes-attest").read_text("direct_url.json") or "null")
    assert isinstance(direct, dict), "chutes-attest is not installed from the pinned archive or commit"
    if "vcs_info" in direct:
        assert direct["url"].removesuffix(".git") == REPOSITORY
        assert direct["vcs_info"] == {**direct["vcs_info"], "vcs": "git", "commit_id": commit}
    else:
        assert direct["url"] == f"{REPOSITORY}/archive/{commit}.tar.gz"
        assert direct["archive_info"]["hashes"]["sha256"] == sha256
