"""WO-233: what runs between a tag and a developer's machine is written down.

The release workflow can publish this package, and the npm launcher downloads a
program and runs it. Both took things on trust that a reviewer never saw: actions
on tags that can be moved, a build backend at whatever version was newest, a
checksum fetched from beside the file it vouched for. These tests read the files
as text, so they run from a bare clone.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
CLI = (ROOT / "npm" / "bin" / "cli.js").read_text(encoding="utf-8")
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _jobs() -> dict[str, str]:
    """Each job's text, by name, without its comment lines."""
    body = "\n".join(line for line in WORKFLOW.split("\njobs:\n", 1)[1].splitlines()
                     if not line.lstrip().startswith("#"))
    names = re.findall(r"^  ([a-z][a-z0-9_-]*):[ \t]*$", body, re.MULTILINE)
    parts = re.split(r"^  [a-z][a-z0-9_-]*:[ \t]*$", body, flags=re.MULTILINE)[1:]
    return dict(zip(names, parts, strict=True))


def test_wo_233_every_action_is_pinned_to_a_commit():
    """A tag or a branch can be moved to other code after the workflow was reviewed.
    Each pin names its version, so an upgrade is a visible change."""
    uses = re.findall(r"^\s*(?:- )?uses: (\S+)(.*)$", WORKFLOW, re.MULTILINE)
    assert len(uses) >= 8
    for action, comment in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), action
        assert re.fullmatch(r" # v\d+\.\d+\.\d+", comment), (action, comment)


def test_wo_233_no_build_code_runs_where_a_publishing_token_can_be_minted():
    jobs = _jobs()
    assert list(jobs) == ["test", "build", "publish", "npm"]
    holders = {name for name, text in jobs.items() if "id-token: write" in text}
    assert holders == {"publish", "npm"}
    assert "uv build" in jobs["build"] and "upload-artifact" in jobs["build"]
    # The PyPI job downloads what `build` made and uploads it. Nothing of the project's runs.
    assert "needs: build" in jobs["publish"] and "download-artifact" in jobs["publish"]
    assert "run:" not in jobs["publish"] and "checkout" not in jobs["publish"]
    for name in holders:
        assert not re.search(r"\buv (?:build|sync|run|pip)\b|pip install", jobs[name]), name


def test_wo_233_a_release_runs_from_a_tag_on_the_default_branch():
    """Before anything is built. A version number can be used once, so a tag on a
    branch nobody merged, or a manual run on a branch, must stop here and not at a
    registry. No check is left that a run on another ref would skip."""
    build = _jobs()["build"]
    guard = build.index("A release runs from a v* tag on the default branch")
    assert guard < build.index("Tag must match the packaged version") < build.index("uv build")
    assert "refs/tags/v*) ;;" in build and "exit 1" in build
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" "origin/$DEFAULT_BRANCH"' in build
    assert "fetch-depth: 0" in build                 # the ancestry question needs the history
    assert not re.search(r"^\s*if:", WORKFLOW, re.MULTILINE)
    assert "needs: test" in build and "needs: publish" in _jobs()["npm"]


def test_wo_233_what_runs_at_release_time_is_an_exact_version():
    """The build backend, uv and npm are fetched when the release runs, and no
    lockfile covers them."""
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==\d[\w.]*", r) for r in PYPROJECT["build-system"]["requires"])
    installs = re.findall(r"npm install -g (\S+)", WORKFLOW)
    assert installs and all(re.fullmatch(r"npm@\d+\.\d+\.\d+", spec) for spec in installs)
    launcher_uv = re.search(r'UV_VERSION = "([^"]+)"', CLI).group(1)
    for name in ("test", "build"):
        assert f'version: "{launcher_uv}"' in _jobs()[name], name


def test_wo_234_the_launcher_is_staged_for_approval_and_never_published_from_here():
    """`npm stage publish` puts the launcher in npm's staging area; a maintainer's
    approval with 2FA publishes it. A direct `npm publish` anywhere in this file would
    skip that, and so would an approval run from here. The npm that runs must have
    the command."""
    jobs = _jobs()
    commands = re.findall(r"\bnpm (?:stage )?publish\b", "\n".join(jobs.values()))
    assert commands == ["npm stage publish"]
    assert "npm stage publish --provenance --access public" in jobs["npm"]
    assert not re.search(r"npm stage (?:approve|reject)|--otp", WORKFLOW)
    # `npm stage` arrived in npm 11.15.0 (npm's staged publishing page, read 2026-12-13).
    floor = tuple(map(int, re.search(r"need=(\d+\.\d+\.\d+)", jobs["npm"]).group(1).split(".")))
    pinned = tuple(map(int, re.search(r"npm install -g npm@(\d+\.\d+\.\d+)", jobs["npm"]).group(1).split(".")))
    assert (11, 15, 0) <= floor <= pinned


def test_wo_233_the_launcher_checks_uv_against_digests_it_carries():
    """A checksum fetched beside the archive proves only that the download arrived whole."""
    table = CLI.split("const TARGETS = {", 1)[1].split("\n};", 1)[0]
    targets = re.findall(r'^  "([a-z0-9]+-[a-z0-9]+)": \{', table, re.MULTILINE)
    digests = re.findall(r'sha256: "([0-9a-f]{64})"', table)
    assert sorted(targets) == ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-arm64", "win32-x64"]
    assert len(digests) == len(set(digests)) == len(targets)
    assert "const expected = target.sha256;" in CLI
    assert "}.sha256" not in CLI and CLI.count("fetchBuffer(`") == 1      # one download: the archive
    assert CLI.index("actual !== expected") < CLI.index("fs.writeFileSync(archivePath")


def test_wo_233_the_launchers_overrides_are_documented():
    """A variable that runs any code, named in no README, is one a reader cannot weigh."""
    readme = (ROOT / "npm" / "README.md").read_text(encoding="utf-8")
    variables = sorted(set(re.findall(r"process\.env\.(LOGANALYZER_[A-Z_]+)", CLI)))
    assert variables == ["LOGANALYZER_CACHE", "LOGANALYZER_FROM"]
    for variable in variables:
        assert f"`{variable}`" in readme, variable
