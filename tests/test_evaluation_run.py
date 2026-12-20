import hashlib
import json
import runpy
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from evaluation import run
from evaluation.run import HERE, EvaluationError, Project, evaluate, fetch, load_projects, main, markdown
from vuln_triage.cache import Cache
from vuln_triage.notes import Note
from vuln_triage.scan import scan

LOCK = b"jinja2==2.11.2\n"
PROJECT = Project(
    name="Example",
    repo="example/app",
    commit="a" * 40,
    path="requirements.txt",
    format="requirements",
    sha256=hashlib.sha256(LOCK).hexdigest(),
    kind="test",
)


def write_projects(path: Path, entries: Any) -> Path:
    path.write_text(json.dumps(entries), encoding="utf-8")
    return path


def test_the_shipped_project_list_loads() -> None:
    projects = load_projects(HERE / "projects.json")
    assert len(projects) == 6
    assert {p.format for p in projects} == {"requirements", "poetry.lock", "package-lock", "uv.lock"}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"commit": "main"}, "bad commit"),
        ({"commit": "A" * 40}, "bad commit"),
        ({"repo": "example"}, "bad repo"),
        ({"repo": "a/b/c"}, "bad repo"),
        ({"path": "../../etc/passwd"}, "bad path"),
        ({"path": "a b.txt"}, "bad path"),
        ({"sha256": "abc"}, "bad sha256"),
    ],
)
def test_project_fields_that_could_reach_a_url_or_file_name_are_checked(
    tmp_path: Path, change: dict[str, str], message: str
) -> None:
    entry = asdict(PROJECT) | change
    with pytest.raises(EvaluationError, match=message):
        load_projects(write_projects(tmp_path / "p.json", [entry]))


@pytest.mark.parametrize(
    "entries",
    [
        [],
        {"name": "x"},
        ["not an object"],
        [{k: v for k, v in asdict(PROJECT).items() if k != "kind"}],
        [asdict(PROJECT) | {"extra": "x"}],
        [asdict(PROJECT) | {"kind": 3}],
    ],
)
def test_project_list_shape_is_checked(tmp_path: Path, entries: Any) -> None:
    with pytest.raises(EvaluationError):
        load_projects(write_projects(tmp_path / "p.json", entries))


def test_url_and_file_name() -> None:
    assert PROJECT.url == f"https://raw.githubusercontent.com/example/app/{'a' * 40}/requirements.txt"
    assert PROJECT.file_name == "example_app-aaaaaaaaaaaa-requirements.txt"


def client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_fetch_downloads_checks_and_saves(tmp_path: Path) -> None:
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, content=LOCK)

    assert fetch(PROJECT, tmp_path, client(handler)) == LOCK
    assert seen == [PROJECT.url]
    assert (tmp_path / PROJECT.file_name).read_bytes() == LOCK
    # The saved copy matches, so the second call sends nothing, even with no client.
    assert fetch(PROJECT, tmp_path, None) == LOCK


def test_a_saved_copy_that_changed_is_downloaded_again(tmp_path: Path) -> None:
    (tmp_path / PROJECT.file_name).write_bytes(b"tampered==1.0\n")
    assert fetch(PROJECT, tmp_path, client(lambda r: httpx.Response(200, content=LOCK))) == LOCK
    with pytest.raises(EvaluationError, match="--offline sends nothing"):
        fetch(replace(PROJECT, sha256="b" * 64), tmp_path, None)


def test_a_download_that_doesnt_match_the_pin_is_refused_and_not_saved(tmp_path: Path) -> None:
    with pytest.raises(EvaluationError, match="doesn't match the pinned sha256"):
        fetch(PROJECT, tmp_path, client(lambda r: httpx.Response(200, content=b"other==1.0\n")))
    assert not (tmp_path / PROJECT.file_name).exists()


def test_fetch_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(EvaluationError, match="answered 404"):
        fetch(PROJECT, tmp_path, client(lambda r: httpx.Response(404)))
    monkeypatch.setattr(run, "MAX_BYTES", 5)
    with pytest.raises(EvaluationError, match="over 5 bytes"):
        fetch(PROJECT, tmp_path, client(lambda r: httpx.Response(200, content=LOCK)))


def test_evaluate_an_offline_scan_marks_it_incomplete(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3") as cache:
        report = scan(PROJECT.file_name, LOCK, cache, None, PROJECT.format)
    notes = [Note("fine", "model"), Note("t", "template", rejected="contains a link")]
    row = evaluate(PROJECT, report, notes)
    assert row["packages"] == 1
    assert row["not_checked"] == 1
    assert row["counts"]["findings"] == 0
    assert row["notes"] == {"asked": 2, "passed": 1, "failed_because": {"contains a link": 1}}
    assert row["project"]["name"] == "Example"


def row(name: str, urgent: int, depth: int, kev_places: list[int], notes: dict[str, Any]) -> dict[str, Any]:
    return {
        "project": {"name": name, "kind": "old release"},
        "packages": 100,
        "not_checked": 0,
        "kev_checked": True,
        "counts": {"findings": 50, "kev": len(kev_places), "by_tier": {"likely": 2}, "critical_or_high": 20},
        "comparison": {
            "urgent": urgent,
            "severity_depth": depth,
            "kev_places": kev_places,
            "top10_shared": 4,
            "high_not_urgent": 18,
            "urgent_not_high": 1,
        },
        "notes": notes,
    }


def test_markdown_tables_and_note_summary() -> None:
    results = {
        "date": "2026-12-20",
        "version": "0.1.0",
        "model": "qwen2.5-coder:7b",
        "projects": [
            row("A", 3, 40, [7], {"asked": 10, "passed": 7, "failed_because": {"contains a link": 2, "empty": 1}}),
            row("B", 0, 0, [], {"asked": 10, "passed": 9, "failed_because": {"contains a link": 1}}),
        ],
    }
    text = markdown(results)
    assert "| A | old release | 100 | 50 | 1 | 2 | 20 | 3 → 40 |" in text
    assert "| B | old release | 100 | 50 | 0 | 2 | 20 | none urgent |" in text
    assert "| A | 7 | 4 | 18 | 1 |" in text
    assert "| B | none | 4 | 18 | 1 |" in text
    assert "16 of 20 notes passed the check (80%)" in text
    assert text.index("- contains a link: 3") < text.index("- empty: 1")
    assert "Incomplete" not in text


def test_markdown_without_notes_and_with_an_incomplete_scan() -> None:
    incomplete = row("A", 0, 0, [], {"asked": 0, "passed": 0, "failed_because": {}}) | {"kev_checked": False}
    text = markdown({"date": "d", "version": "v", "model": None, "projects": [incomplete]})
    assert "Model notes" not in text
    assert "Incomplete scans (some packages or the KEV list missing): A." in text


@contextmanager
def no_sources() -> Iterator[None]:
    yield None


@pytest.mark.parametrize("flags", [["--offline"], ["--offline", "--notes", "3"], []])
def test_main_writes_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], flags: list[str]
) -> None:
    # The saved copy is used, and sources are stubbed, so nothing is sent.
    monkeypatch.setattr(run, "open_sources", no_sources)
    projects = write_projects(tmp_path / "p.json", [asdict(PROJECT)])
    (tmp_path / "work" / "lockfiles").mkdir(parents=True)
    (tmp_path / "work" / "lockfiles" / PROJECT.file_name).write_bytes(LOCK)
    out = tmp_path / "out"
    args = ["--projects", str(projects), "--work", str(tmp_path / "work"), "--out", str(out), *flags]
    assert main(args) == 0
    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert results["projects"][0]["project"]["name"] == "Example"
    assert results["model"] == ("qwen2.5-coder:7b" if "--notes" in flags else None)
    assert (out / "RESULTS.md").read_text(encoding="utf-8").startswith("# Evaluation results")
    assert b"\r\n" not in (out / "RESULTS.md").read_bytes()
    assert capsys.readouterr().out == "Example: 0 findings\n"


def test_main_refuses_a_negative_note_count(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["--notes", "-1"])
    assert stopped.value.code == 2
    assert "--notes can't be negative" in capsys.readouterr().err


def test_runs_as_a_module(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["run", "--notes", "-1"])
    monkeypatch.delitem(sys.modules, "evaluation.run")  # runpy warns when it's already imported
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("evaluation.run", run_name="__main__")
    assert stopped.value.code == 2
    assert "--notes can't be negative" in capsys.readouterr().err
