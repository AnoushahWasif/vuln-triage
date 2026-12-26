import io
import json
import runpy
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from importlib.metadata import entry_points
from pathlib import Path

import httpx
import pytest
from test_output import JINJA2, report
from test_scan import REQUIREMENTS, World

from vuln_triage import cli
from vuln_triage.cli import FAILED, OK, UNCHECKED, USAGE, default_cache, main
from vuln_triage.lookup import Lookup, Unreadable
from vuln_triage.parsers import MAX_BYTES
from vuln_triage.rank import Finding, Tier
from vuln_triage.scan import Sources

NO_KEV_FILE = b"jinja2==2.11.2\nrequests==2.32.4\n"


class Run:
    def __init__(self, tmp_path: Path, world: World, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp = tmp_path
        self.world = world
        self.cache = tmp_path / "cache" / "cache.sqlite3"

        @contextmanager
        def fake_sources() -> Iterator[Sources]:
            yield world.sources()

        monkeypatch.setattr(cli, "open_sources", fake_sources)

    def file(self, data: bytes, name: str = "requirements.txt") -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def __call__(self, *args: str | Path) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = main(["scan", *map(str, args), "--cache", str(self.cache)], out, err)
        return code, out.getvalue(), err.getvalue()


class KevDown(World):
    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.cisa.gov":
            return httpx.Response(503)
        return super().handler(request)


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def run(tmp_path: Path, world: World, monkeypatch: pytest.MonkeyPatch) -> Run:
    return Run(tmp_path, world, monkeypatch)


def test_table_to_stdout(run: Run) -> None:
    code, out, err = run(run.file(REQUIREMENTS))
    assert code == OK
    assert out.splitlines()[0].endswith("requirements.txt (requirements): 3 packages, 4 findings")
    assert "1  Exploited now  kev-demo 1.0.0" in out
    assert err == ""


def test_json_to_stdout_with_a_summary_on_stderr(run: Run) -> None:
    code, out, err = run(run.file(REQUIREMENTS), "--format", "json")
    assert code == OK
    data = json.loads(out)
    assert data["findings"][0]["id"] == "GHSA-kevd-emo0-0001"
    assert err == "vuln-triage: 4 findings in 3 packages, 1 line skipped\n"


def test_sarif_to_a_file(run: Run) -> None:
    target = run.tmp / "results.sarif"
    code, out, err = run(run.file(REQUIREMENTS), "--format", "sarif", "--output", target)
    assert code == OK
    assert out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert b"\r\n" not in target.read_bytes()
    assert err.startswith("vuln-triage: 4 findings")


def test_table_to_a_file_is_utf8(run: Run) -> None:
    target = run.tmp / "report.txt"
    code, out, _ = run(run.file(REQUIREMENTS), "--output", target)
    assert code == OK
    assert out == ""
    assert "Exploited now" in target.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("data", "gate", "expected"),
    [
        (REQUIREMENTS, ["--fail-on", "kev"], FAILED),
        (NO_KEV_FILE, ["--fail-on", "kev"], OK),
        (NO_KEV_FILE, ["--fail-on", "likely"], FAILED),  # PYSEC-2021-66 at the 90.09th percentile
        (b"requests==2.32.4\n", ["--fail-on", "likely"], OK),
        (b"requests==2.32.4\n", ["--fail-on", "possible"], FAILED),
        (b"requests==2.32.4\n", ["--fail-on", "any"], FAILED),
        (b"left-pad==1.0.0\n", ["--fail-on", "any"], OK),
        (REQUIREMENTS, ["--fail-on-epss", "0.5"], FAILED),  # kev-demo, 0.99999
        (NO_KEV_FILE, ["--fail-on-epss", "0.5"], OK),
        (NO_KEV_FILE, ["--fail-on-epss", "0.03"], FAILED),  # PYSEC-2021-66, 0.036
        (NO_KEV_FILE, ["--fail-on-epss", "0.04"], OK),
        (b"requests==2.32.4\n", ["--fail-on-epss", "0"], FAILED),  # 0 means any finding with a score
        (NO_KEV_FILE, ["--fail-on", "kev", "--fail-on-epss", "0.03"], FAILED),
    ],
)
def test_gates(run: Run, data: bytes, gate: list[str], expected: int) -> None:
    code, _, _ = run(run.file(data), *gate)
    assert code == expected


def test_a_development_only_finding_still_trips_a_gate_and_says_what_it_is(run: Run) -> None:
    lock = b'[[package]]\nname = "kev-demo"\nversion = "1.0.0"\ngroups = ["dev"]\n'
    code, out, err = run(run.file(lock, "poetry.lock"), "--fail-on", "kev", "--format", "json")
    assert code == FAILED
    assert json.loads(out)["findings"][0]["dev_only"] is True
    assert "listed as development only" in err


def test_a_tripped_gate_names_the_findings(run: Run) -> None:
    _, _, err = run(run.file(REQUIREMENTS), "--fail-on", "kev")
    assert err == (
        "vuln-triage: failing on 1 finding:\n"
        "  kev-demo 1.0.0  GHSA-kevd-emo0-0001  Exploited now: on KEV since 2021-12-10, used in ransomware; "
        "EPSS 1.00, top 1%\n"
    )


def test_long_gate_lists_are_cut_at_20(capsys: pytest.CaptureFixture[str]) -> None:
    many = [Finding(JINJA2, (f"GHSA-{n}",), (), "", None, None, None, None, Tier.NO_CVE, ("x",)) for n in range(23)]
    err = io.StringIO()
    assert cli._gate(report(many), "any", None, err) == FAILED
    lines = err.getvalue().splitlines()
    assert lines[0] == "vuln-triage: failing on 23 findings:"
    assert len(lines) == 22
    assert lines[-1] == "  and 3 more"


def test_offline_with_an_empty_cache_never_passes_a_gate(run: Run) -> None:
    code, out, err = run(run.file(REQUIREMENTS), "--offline", "--fail-on", "any")
    assert code == UNCHECKED
    assert "None of the 3 packages could be checked" in out
    assert err == "vuln-triage: the gate couldn't be fully checked: 3 packages had no data\n"
    assert not run.world.calls


def test_the_stderr_summary_names_what_was_missed(run: Run) -> None:
    # With SARIF going to a file, this line is all a CI log shows.
    target = run.tmp / "results.sarif"
    code, _, err = run(run.file(REQUIREMENTS), "--offline", "--format", "sarif", "--output", target)
    assert code == OK
    assert err == "vuln-triage: 0 findings in 3 packages, 3 packages not checked, 1 line skipped\n"
    assert json.loads(target.read_text(encoding="utf-8"))["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_unreadable_records_are_in_the_summary() -> None:
    gone = [Unreadable(JINJA2, f"PYSEC-{n}", "x") for n in range(2)]
    assert cli._summary(report(lookup=Lookup(unreadable=gone))) == "0 findings in 3 packages, 2 advisories unreadable"


def test_offline_without_a_gate_just_reports(run: Run) -> None:
    code, _, _ = run(run.file(REQUIREMENTS), "--offline")
    assert code == OK


def test_offline_after_an_online_scan_uses_the_cache(run: Run) -> None:
    path = run.file(REQUIREMENTS)
    run(path)
    run.world.calls.clear()
    code, out, _ = run(path, "--offline", "--fail-on", "kev")
    assert code == FAILED
    assert ", offline)" in out.splitlines()[0]
    assert not run.world.calls


def test_no_kev_list_leaves_kev_and_likely_gates_unchecked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, KevDown(), monkeypatch)
    path = run.file(b"requests==2.32.4\n")
    code, _, err = run(path, "--fail-on", "kev")
    assert code == UNCHECKED
    assert err.endswith("the gate couldn't be fully checked: the KEV list wasn't available\n")
    assert run(path, "--fail-on", "likely")[0] == UNCHECKED
    # possible and any don't depend on KEV: every CVE finding is in them either way.
    assert run(path, "--fail-on", "possible")[0] == FAILED
    assert run(path, "--fail-on-epss", "0.5")[0] == OK


def test_a_hit_fails_even_when_the_scan_is_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, KevDown(), monkeypatch)
    # kev-demo's EPSS puts it in Likely even without KEV, so the gate has a real hit.
    code, _, err = run(run.file(REQUIREMENTS), "--fail-on", "likely")
    assert code == FAILED
    assert "couldn't be fully checked" not in err


def test_missing_epss_leaves_epss_gates_unchecked() -> None:
    incomplete = report()
    incomplete.enrichment.epss_missing.append("CVE-2026-0001")
    err = io.StringIO()
    assert cli._gate(incomplete, None, 0.1, err) == UNCHECKED
    assert cli._gate(incomplete, "likely", None, err) == UNCHECKED
    assert cli._gate(incomplete, "kev", None, err) == OK
    assert cli._gate(incomplete, "possible", None, err) == OK
    assert "1 CVE had no EPSS answer" in err.getvalue()


def test_unreadable_records_leave_any_gate_unchecked() -> None:
    incomplete = report(lookup=Lookup(unreadable=[Unreadable(JINJA2, "PYSEC-2021-66", "x")]))
    err = io.StringIO()
    assert cli._gate(incomplete, "any", None, err) == UNCHECKED
    assert err.getvalue().endswith("1 advisory couldn't be read\n")


def test_stdin_needs_a_format(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"requests==2.32.4\n")))
    code, _, err = run("-")
    assert code == USAGE
    assert "reading stdin needs --input-format" in err


def test_stdin_with_a_format(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"requests==2.32.4\n")))
    code, out, _ = run("-", "--input-format", "requirements")
    assert code == OK
    assert out.startswith("stdin (requirements): 1 package, 1 finding")


def test_stdin_over_the_size_limit(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"#" * (MAX_BYTES + 1))))
    code, _, err = run("-", "--input-format", "requirements")
    assert code == USAGE
    assert err == "vuln-triage: -: File is over 5 MB\n"


def test_file_over_the_size_limit_is_not_read(run: Run) -> None:
    code, _, err = run(run.file(b"#" * (MAX_BYTES + 1)))
    assert code == USAGE
    assert err.endswith("requirements.txt: File is over 5 MB\n")
    assert not run.world.calls


@pytest.mark.parametrize(
    ("target", "message"),
    [
        ("missing.txt", "can't read"),
        (".", "is a folder; give the lockfile or SBOM inside it"),
    ],
)
def test_files_that_cant_be_read(run: Run, target: str, message: str) -> None:
    code, _, err = run(run.tmp / target)
    assert code == USAGE
    assert message in err


def test_a_file_the_parser_refuses(run: Run) -> None:
    code, _, err = run(run.file(b"not toml [", "uv.lock"))
    assert code == USAGE
    assert err.startswith("vuln-triage: ")
    assert "uv.lock: " in err


def test_a_file_of_unknown_kind(run: Run) -> None:
    code, _, err = run(run.file(b"{}", "Pipfile.lock"))
    assert code == USAGE
    assert "Name the format" in err


def test_hostile_file_names_are_printed_safely(run: Run) -> None:
    code, _, err = run(run.tmp / "missing\x1b[2J.txt")
    assert code == USAGE
    assert "\x1b" not in err


def test_a_damaged_cache(run: Run) -> None:
    run.cache.parent.mkdir()
    run.cache.write_bytes(b"this is not sqlite" * 100)
    code, _, err = run(run.file(REQUIREMENTS))
    assert code == USAGE
    assert "isn't a vuln-triage cache, or it's damaged" in err


def test_a_cache_folder_that_cant_be_made(run: Run, tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, not a folder")
    out, err = io.StringIO(), io.StringIO()
    code = main(["scan", str(run.file(REQUIREMENTS)), "--cache", str(blocker / "cache.sqlite3")], out, err)
    assert code == USAGE
    assert "can't use the cache at" in err.getvalue()


def test_output_never_replaces_the_scanned_file(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    path = run.file(REQUIREMENTS)
    monkeypatch.chdir(run.tmp)
    for target in (path, "requirements.txt", "./sub/../requirements.txt"):
        code, _, err = run(path, "--output", target)
        assert code == USAGE
        assert "--output is the file being scanned" in err
    assert path.read_bytes() == REQUIREMENTS
    assert not run.world.calls


def test_a_cache_path_that_is_a_folder(run: Run) -> None:
    run.cache.mkdir(parents=True)
    code, _, err = run(run.file(REQUIREMENTS))
    assert code == USAGE
    assert "can't be opened as a cache file" in err


def test_an_output_that_cant_be_written(run: Run) -> None:
    code, _, err = run(run.file(REQUIREMENTS), "--output", run.tmp / "no-such-folder" / "out.json")
    assert code == USAGE
    assert "can't write" in err


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["scan"],
        ["scan", "x.txt", "--format", "xml"],
        ["scan", "x.txt", "--fail-on", "critical"],
        ["scan", "x.txt", "--fail-on-epss", "1.5"],
        ["scan", "x.txt", "--fail-on-epss", "-0.1"],
        ["scan", "x.txt", "--fail-on-epss", "nan"],
        ["scan", "x.txt", "--fail-on-epss", "inf"],
        ["scan", "x.txt", "--fail-on-epss", "ten percent"],
        ["scan", "x.txt", "--input-format", "yarn"],
    ],
)
def test_bad_arguments(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(args) == USAGE
    assert "usage: vuln-triage" in capsys.readouterr().err


def test_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "--help"]) == OK
    help_text = capsys.readouterr().out
    assert "--fail-on {kev,likely,possible,any}" in help_text
    assert "3  a gate was set but couldn't be fully checked" in help_text


def test_ctrl_c_exits_130(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(*_: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan", interrupted)
    assert run(run.file(REQUIREMENTS))[0] == 130


def test_output_goes_out_as_utf8_bytes_whatever_the_console_code_page() -> None:
    raw = io.BytesIO()
    legacy = io.TextIOWrapper(raw, encoding="cp1252")
    cli._write(legacy, "summary: \u4e2d\u6587 and \u2026\n")
    assert raw.getvalue() == "summary: \u4e2d\u6587 and \u2026\n".encode()


@pytest.mark.parametrize(
    ("env", "windows", "expected"),
    [
        ({"LOCALAPPDATA": "C:/Users/a/AppData/Local"}, True, "C:/Users/a/AppData/Local/vuln-triage/cache.sqlite3"),
        ({"XDG_CACHE_HOME": "/srv/cache"}, False, "/srv/cache/vuln-triage/cache.sqlite3"),
    ],
)
def test_default_cache_location(env: dict[str, str], windows: bool, expected: str) -> None:
    assert default_cache(env, windows) == Path(expected)


@pytest.mark.parametrize(("env", "windows"), [({}, True), ({}, False), ({"XDG_CACHE_HOME": "relative/cache"}, False)])
def test_default_cache_falls_back_to_the_home_folder(env: dict[str, str], windows: bool) -> None:
    path = default_cache(env, windows)
    assert path.is_relative_to(Path.home())
    assert path.parts[-2:] == ("vuln-triage", "cache.sqlite3")


def test_python_dash_m(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "argv", ["vuln-triage", "scan", "--help"])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("vuln_triage", run_name="__main__")
    assert stopped.value.code == OK
    assert "--fail-on-epss P" in capsys.readouterr().out


def test_console_script_is_installed() -> None:
    (script,) = entry_points(group="console_scripts", name="vuln-triage")
    assert script.value == "vuln_triage.cli:main"


def fake_ollama(monkeypatch: pytest.MonkeyPatch, answer: str | None) -> list[httpx.Request]:
    """Ollama answering every question with this text, or not running when answer is None."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if answer is None:
            raise httpx.ConnectError("refused")
        return httpx.Response(200, json={"message": {"role": "assistant", "content": answer}})

    monkeypatch.setattr(
        cli, "new_ollama_client", lambda url: httpx.Client(base_url=url, transport=httpx.MockTransport(handler))
    )
    return calls


def test_json_has_a_template_note_per_finding_by_default(run: Run) -> None:
    code, out, _ = run(run.file(REQUIREMENTS), "--format", "json")
    notes = [f["note"] for f in json.loads(out)["findings"]]
    assert code == OK
    assert len(notes) == 4
    assert all(n["source"] == "template" and n["rejected"] is None for n in notes)
    assert notes[0]["text"].startswith("kev-demo 1.0.0 has GHSA-kevd-emo0-0001 (CVE-2021-44228)")


def test_notes_off(run: Run) -> None:
    _, out, _ = run(run.file(REQUIREMENTS), "--format", "json", "--notes", "off")
    assert [f["note"] for f in json.loads(out)["findings"]] == [None] * 4


def test_ollama_notes_are_used_and_counted(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_ollama(monkeypatch, "Upgrade this package soon.")
    code, out, err = run(run.file(REQUIREMENTS), "--format", "json", "--notes", "ollama", "--ollama-model", "tiny")
    notes = [f["note"] for f in json.loads(out)["findings"]]
    assert code == OK
    assert len(calls) == 4
    assert json.loads(calls[0].content)["model"] == "tiny"
    assert notes[0] == {"text": "Upgrade this package soon.", "source": "model", "rejected": None}
    assert "vuln-triage: 4 notes of 4 from tiny\n" in err


def test_ollama_not_running_falls_back_and_says_why(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_ollama(monkeypatch, None)
    code, out, err = run(run.file(REQUIREMENTS), "--format", "json", "--notes", "ollama")
    notes = [f["note"] for f in json.loads(out)["findings"]]
    assert code == OK
    assert len(calls) == 1
    assert {n["source"] for n in notes} == {"template"}
    assert "0 notes of 4 from qwen2.5-coder:7b; the rest use the template: Ollama isn't running (4)" in err


def test_rejected_model_notes_are_counted_by_reason(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_ollama(monkeypatch, "See https://example.org")
    _, _, err = run(run.file(REQUIREMENTS), "--notes", "ollama")
    assert "0 notes of 4 from qwen2.5-coder:7b; the rest use the template: contains a link (4)" in err


def test_ollama_with_no_findings_prints_nothing_extra(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_ollama(monkeypatch, "unused")
    code, _, err = run(run.file(b"six==1.16.0\n"), "--notes", "ollama")
    assert (code, calls, err) == (OK, [], "")


def test_an_ollama_url_off_this_machine_is_refused_before_the_scan(run: Run) -> None:
    code, out, err = run(run.file(REQUIREMENTS), "--notes", "ollama", "--ollama-url", "http://10.0.0.5:11434")
    assert (code, out) == (USAGE, "")
    assert err.startswith("vuln-triage: --ollama-url: Ollama must be a plain http:// address on this machine")
    assert sum(run.world.calls.values()) == 0


def test_sarif_results_carry_the_note(run: Run) -> None:
    target = run.tmp / "out.sarif"
    run(run.file(REQUIREMENTS), "--format", "sarif", "--output", target)
    result = json.loads(target.read_text(encoding="utf-8"))["runs"][0]["results"][0]
    assert result["properties"]["note"]["source"] == "template"
    assert result["properties"]["note"]["text"].startswith("kev-demo 1.0.0 has GHSA-kevd-emo0-0001")


class Served:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, exit_code: int | None = None) -> None:
        self.calls: list[dict[str, object]] = []
        self.exit_code = exit_code
        monkeypatch.setattr("uvicorn.run", self.run)

    def run(self, app: object, **options: object) -> None:
        self.calls.append({"app": app, **options})
        if self.exit_code is not None:
            raise SystemExit(self.exit_code)


def serve(*args: str) -> tuple[int, str]:
    err = io.StringIO()
    return main(["serve", *args], io.StringIO(), err), err.getvalue()


def test_serve_defaults_to_this_machine(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    served = Served(monkeypatch)
    code, err = serve("--cache", str(tmp_path / "c" / "cache.sqlite3"))
    assert (code, err) == (OK, "")
    [call] = served.calls
    assert (call["host"], call["port"], call["server_header"]) == ("127.0.0.1", 8000, False)
    assert (tmp_path / "c").is_dir()


def test_serve_with_docs_and_offline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from fastapi.testclient import TestClient  # noqa: PLC0415

    served = Served(monkeypatch)
    serve("--cache", str(tmp_path / "cache.sqlite3"), "--docs", "--offline", "--port", "9000")
    app = served.calls[0]["app"]
    client = TestClient(app)  # type: ignore[arg-type]
    assert client.get("/docs").status_code == 200
    assert client.post("/scan", params={"name": "requirements.txt"}, content=b"a==1").json()["offline"] is True
    assert served.calls[0]["port"] == 9000


def test_serve_on_another_host_warns(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    Served(monkeypatch)
    code, err = serve("--host", "0.0.0.0", "--cache", str(tmp_path / "cache.sqlite3"))  # noqa: S104
    assert code == OK
    assert err.startswith("vuln-triage: warning: listening on 0.0.0.0; anyone who can reach it can run scans")


def test_serve_failing_to_start_exits_1(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    Served(monkeypatch, exit_code=3)  # what uvicorn does when the port is taken, after logging why
    assert serve("--cache", str(tmp_path / "cache.sqlite3"))[0] == FAILED


def test_serve_without_the_api_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    code, err = serve()
    assert code == USAGE
    assert err == "vuln-triage: serve needs the api extra: pip install 'vuln-triage[api]'\n"


def test_serve_with_a_cache_folder_that_cant_be_made(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    code, err = serve("--cache", str(blocker / "sub" / "cache.sqlite3"))
    assert code == USAGE
    assert err.startswith("vuln-triage: can't use the cache at")


def test_serve_with_the_page(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from fastapi.testclient import TestClient  # noqa: PLC0415

    web = tmp_path / "dist"
    web.mkdir()
    (web / "index.html").write_text("<!doctype html><title>page</title>", newline="\n")
    served = Served(monkeypatch)
    assert serve("--cache", str(tmp_path / "cache.sqlite3"), "--web", str(web))[0] == OK
    response = TestClient(served.calls[0]["app"]).get("/")  # type: ignore[arg-type]
    assert "<title>page</title>" in response.text


@pytest.mark.parametrize("make", ["nothing", "empty folder", "a file"])
def test_serve_refuses_a_page_folder_without_index_html(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, make: str
) -> None:
    web = tmp_path / "dist"
    if make == "empty folder":
        web.mkdir()
    elif make == "a file":
        web.write_text("x")
    served = Served(monkeypatch)
    code, err = serve("--cache", str(tmp_path / "cache.sqlite3"), "--web", str(web))
    assert code == USAGE
    assert err.endswith("has no index.html; build the page first: cd web && npm ci && npm run build\n")
    assert served.calls == []


@pytest.mark.parametrize("value", ["0", "65536", "http", "-1"])
def test_serve_refuses_bad_ports(value: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["serve", "--port", value]) == USAGE
    assert "is not a port number" in capsys.readouterr().err
