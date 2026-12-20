"""Scan each pinned public lockfile and write results.json and RESULTS.md next to this file.

    uv run python -m evaluation.run                # scan all, template notes
    uv run python -m evaluation.run --notes 10     # also ask local Ollama for the first 10 notes per project
    uv run python -m evaluation.run --offline      # again from the cache, sending nothing

The lockfiles are downloaded at a fixed commit and checked against a sha256, so a rerun reads the same
bytes. OSV, EPSS and KEV change daily, so the findings don't stay the same: results.json records the date.
"""

import argparse
import hashlib
import json
import re
from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any

import httpx

from evaluation.metrics import compare, counts, note_results
from vuln_triage.cache import Cache
from vuln_triage.explain import DEFAULT_MODEL, Ollama, explain
from vuln_triage.explain import new_client as new_ollama_client
from vuln_triage.notes import Note
from vuln_triage.scan import Report, open_sources, scan

HERE = Path(__file__).parent
RAW = "https://raw.githubusercontent.com"
MAX_BYTES = 10_000_000
FIELDS = ("name", "repo", "commit", "path", "format", "sha256", "kind")
# Only what a GitHub repo, a full commit SHA and a repo path can look like: these end up in a URL and a file name.
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
PATH = re.compile(r"^(?!.*\.\.)[A-Za-z0-9_./-]+$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class EvaluationError(Exception):
    pass


@dataclass(frozen=True)
class Project:
    name: str
    repo: str
    commit: str
    path: str
    format: str
    sha256: str
    kind: str

    @property
    def url(self) -> str:
        return f"{RAW}/{self.repo}/{self.commit}/{self.path}"

    @property
    def file_name(self) -> str:
        return f"{self.repo.replace('/', '_')}-{self.commit[:12]}-{Path(self.path).name}"


def load_projects(path: Path) -> list[Project]:
    entries = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not entries:
        raise EvaluationError(f"{path}: expected a non-empty list of projects")
    projects = []
    for entry in entries:
        texts = isinstance(entry, dict) and all(isinstance(v, str) for v in entry.values())
        if not texts or set(entry) != set(FIELDS):
            raise EvaluationError(f"{path}: each project needs exactly these text fields: {', '.join(FIELDS)}")
        project = Project(**entry)
        for value, pattern, what in (
            (project.repo, REPO, "repo"),
            (project.commit, COMMIT, "commit (a full SHA)"),
            (project.path, PATH, "path"),
            (project.sha256, SHA256, "sha256"),
        ):
            if not pattern.match(value):
                raise EvaluationError(f"{project.name}: bad {what}: {value!r}")
        projects.append(project)
    return projects


def fetch(project: Project, folder: Path, client: httpx.Client | None) -> bytes:
    """The lockfile's bytes, from the folder if a checked copy is there, otherwise downloaded and checked."""
    saved = folder / project.file_name
    if saved.is_file():
        data = saved.read_bytes()
        if hashlib.sha256(data).hexdigest() == project.sha256:
            return data
    if client is None:
        raise EvaluationError(f"{project.name}: no checked copy in {folder}, and --offline sends nothing")
    with client.stream("GET", project.url) as response:
        if response.status_code != httpx.codes.OK:
            raise EvaluationError(f"{project.name}: {project.url} answered {response.status_code}")
        body = bytearray()
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > MAX_BYTES:
                raise EvaluationError(f"{project.name}: over {MAX_BYTES} bytes")
    data = bytes(body)
    if hashlib.sha256(data).hexdigest() != project.sha256:
        raise EvaluationError(f"{project.name}: the download doesn't match the pinned sha256")
    folder.mkdir(parents=True, exist_ok=True)
    saved.write_bytes(data)
    return data


def evaluate(project: Project, report: Report, notes: Sequence[Note]) -> dict[str, Any]:
    """notes: the model's notes for the first findings, or none when the model wasn't asked."""
    findings = report.ranking.findings
    asked, passed, reasons = note_results(notes)
    return {
        "project": asdict(project),
        "packages": len(report.parsed.packages),
        # Packages OSV couldn't be asked about, or records that couldn't be read: the scan is incomplete.
        "not_checked": len(report.lookup.not_fetched) + len(report.lookup.unreadable),
        "kev_checked": report.enrichment.kev_checked,
        "counts": asdict(counts(findings)),
        "comparison": asdict(compare(findings)),
        "notes": {"asked": asked, "passed": passed, "failed_because": reasons},
    }


def markdown(results: dict[str, Any]) -> str:
    rows = results["projects"]
    lines = [
        "# Evaluation results",
        "",
        f"Run on {results['date']} with vuln-triage {results['version']}. "
        "OSV, EPSS and KEV change daily, so a later run gives different numbers.",
        "",
        "| Project | Kind | Packages | Findings | KEV | Likely | Critical or high | Urgent, by severity at row |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        c, k = row["counts"], row["comparison"]
        depth = f"{k['urgent']} → {k['severity_depth']}" if k["urgent"] else "none urgent"
        lines.append(
            f"| {row['project']['name']} | {row['project']['kind']} | {row['packages']} | {c['findings']} "
            f"| {c['kev']} | {c['by_tier']['likely']} | {c['critical_or_high']} | {depth} |"
        )
    lines += [
        "",
        "*Urgent* means on CISA KEV or likely to be exploited (EPSS in the top 10%, or critical with a fix). "
        '"3 → 40" means the 3 urgent findings fill the first 3 rows here, and sorting by severity alone '
        "shows the last of them at row 40 (ties broken by package name).",
        "",
        "| Project | KEV findings at severity row | Shared in first 10 | Critical or high, not urgent "
        "| Urgent, not critical or high |",
        "|---|---|---:|---:|---:|",
    ]
    for row in rows:
        k = row["comparison"]
        places = ", ".join(str(p) for p in k["kev_places"]) or "none"
        lines.append(
            f"| {row['project']['name']} | {places} | {k['top10_shared']} | {k['high_not_urgent']} "
            f"| {k['urgent_not_high']} |"
        )
    asked = sum(r["notes"]["asked"] for r in rows)
    if asked:
        passed = sum(r["notes"]["passed"] for r in rows)
        reasons: dict[str, int] = {}
        for row in rows:
            for reason, n in row["notes"]["failed_because"].items():
                reasons[reason] = reasons.get(reason, 0) + n
        lines += [
            "",
            f"## Model notes ({results['model']})",
            "",
            f"{passed} of {asked} notes passed the check ({passed / asked:.0%}). "
            "The rest were replaced by the template note:",
            "",
            *[f"- {reason}: {n}" for reason, n in sorted(reasons.items(), key=lambda kv: -kv[1])],
        ]
    incomplete = [r["project"]["name"] for r in rows if r["not_checked"] or not r["kev_checked"]]
    if incomplete:
        lines += ["", f"Incomplete scans (some packages or the KEV list missing): {', '.join(incomplete)}."]
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluation.run")
    parser.add_argument("--projects", type=Path, default=HERE / "projects.json")
    parser.add_argument("--work", type=Path, default=HERE / ".work", help="downloads and the cache (not in git)")
    parser.add_argument("--out", type=Path, default=HERE)
    parser.add_argument("--offline", action="store_true", help="use the saved lockfiles and cached data only")
    parser.add_argument("--notes", type=int, default=0, metavar="N", help="ask Ollama for the first N notes a project")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    args = parser.parse_args(argv)
    if args.notes < 0:
        parser.error("--notes can't be negative")
    projects = load_projects(args.projects)
    rows = []
    with ExitStack() as stack:
        cache = stack.enter_context(Cache(args.work / "cache.sqlite3"))
        sources = None if args.offline else stack.enter_context(open_sources())
        client = None if args.offline else stack.enter_context(httpx.Client(timeout=60, follow_redirects=False))
        ollama = Ollama(stack.enter_context(new_ollama_client()), args.model) if args.notes else None
        for project in projects:
            data = fetch(project, args.work / "lockfiles", client)
            report = scan(project.file_name, data, cache, sources, project.format)
            notes = explain(report.ranking.findings[: args.notes], ollama) if ollama else []
            rows.append(evaluate(project, report, notes))
            print(f"{project.name}: {rows[-1]['counts']['findings']} findings")
    results = {
        "date": datetime.now(UTC).date().isoformat(),
        "version": version("vuln-triage"),
        "model": args.model if args.notes else None,
        "projects": rows,
    }
    args.out.mkdir(parents=True, exist_ok=True)
    text = json.dumps(results, indent=2, ensure_ascii=False) + "\n"
    (args.out / "results.json").write_text(text, encoding="utf-8", newline="\n")
    (args.out / "RESULTS.md").write_text(markdown(results), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
