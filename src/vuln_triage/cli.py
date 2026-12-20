"""vuln-triage scan FILE: rank a lockfile's vulnerabilities and optionally fail a build on them."""

import argparse
import json
import math
import os
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import TextIO

import httpx

from vuln_triage.cache import Cache, CacheError
from vuln_triage.explain import DEFAULT_MODEL, DEFAULT_URL, Ollama, explain
from vuln_triage.explain import new_client as new_ollama_client
from vuln_triage.output import count, printable, table, to_json
from vuln_triage.parsers import MAX_BYTES, ParseError
from vuln_triage.rank import Finding, Tier
from vuln_triage.sarif import sarif
from vuln_triage.scan import PARSERS, Report, open_sources, scan

OK, FAILED, USAGE, UNCHECKED = 0, 1, 2, 3
GATES = {"kev": Tier.EXPLOITED, "likely": Tier.LIKELY, "possible": Tier.POSSIBLE, "any": Tier.NO_CVE}
EPILOG = """exit codes:
  0  no gate tripped (or no gate set)
  1  a --fail-on or --fail-on-epss gate tripped
  2  bad arguments, or the file can't be read
  3  a gate was set but couldn't be fully checked (packages or records missing, no KEV list,
     no EPSS answer); an incomplete scan never passes a gate"""


def default_cache(env: Mapping[str, str] = os.environ, windows: bool = os.name == "nt") -> Path:
    """The per-user cache folder, not the folder the scan runs in, so no project gets a stray data/."""
    if windows:
        base = env.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    else:
        # The XDG spec says to ignore a relative XDG_CACHE_HOME.
        xdg = env.get("XDG_CACHE_HOME", "")
        base = xdg if xdg.startswith("/") else str(Path.home() / ".cache")
    return Path(base) / "vuln-triage" / "cache.sqlite3"


def fraction(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not math.isfinite(value) or not 0 <= value <= 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not between 0 and 1")
    return value


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="vuln-triage", description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    scan_ = commands.add_parser(
        "scan",
        help="rank the vulnerabilities in a lockfile or SBOM",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan_.add_argument(
        "file", help="requirements.txt, uv.lock, poetry.lock, package-lock.json, CycloneDX or SPDX JSON; - for stdin"
    )
    scan_.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    scan_.add_argument("--output", type=Path, metavar="PATH", help="write the report here (UTF-8) instead of to stdout")
    scan_.add_argument("--input-format", choices=list(PARSERS), help="the file's format, if its name doesn't say")
    scan_.add_argument("--offline", action="store_true", help="use only cached data; send nothing")
    scan_.add_argument("--cache", type=Path, metavar="PATH", help=f"cache file (default {default_cache()})")
    scan_.add_argument("--fail-on", choices=list(GATES), help="exit 1 if any finding is in this tier or a worse one")
    scan_.add_argument(
        "--fail-on-epss", type=fraction, metavar="P", help="exit 1 if any finding has an EPSS score of P or more"
    )
    scan_.add_argument(
        "--notes",
        choices=["template", "ollama", "off"],
        default="template",
        help="a short note per finding in JSON and SARIF: built from the advisory fields (default), "
        "written by a local Ollama model and checked (slow: about 30 s a note on a laptop CPU, "
        "first 50 findings only), or none",
    )
    scan_.add_argument("--ollama-model", default=DEFAULT_MODEL, metavar="NAME", help=f"default {DEFAULT_MODEL}")
    scan_.add_argument(
        "--ollama-url", default=DEFAULT_URL, metavar="URL", help=f"on this machine only; default {DEFAULT_URL}"
    )
    serve = commands.add_parser("serve", help="run the HTTP API that the web page uses")
    serve.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1: only this machine can connect")
    serve.add_argument("--port", type=port, default=8000)
    serve.add_argument("--offline", action="store_true", help="scans use only cached data; send nothing")
    serve.add_argument("--cache", type=Path, metavar="PATH", help=f"cache file (default {default_cache()})")
    serve.add_argument("--docs", action="store_true", help="turn on /docs and /openapi.json (development only)")
    serve.add_argument("--web", type=Path, metavar="DIR", help="also serve the built page from DIR (web/dist)")
    return root


def port(text: str) -> int:
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port number (1 to 65535)")
    return int(text)


class _UsageError(Exception):
    """Stop with this message and exit code 2. The message is safe to show."""


def main(argv: Sequence[str] | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    out, err = stdout or sys.stdout, stderr or sys.stderr
    try:
        args = parser().parse_args(argv)
    except SystemExit as e:  # argparse has already printed the message
        return e.code if isinstance(e.code, int) else USAGE
    try:
        return _serve(args, err) if args.command == "serve" else _scan(args, out, err)
    except _UsageError as e:
        print(f"vuln-triage: {e}", file=err)
        return USAGE
    except KeyboardInterrupt:
        return 130


def _scan(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    name = str(args.file)
    if name == "-" and args.input_format is None:
        raise _UsageError("reading stdin needs --input-format, since there's no file name to go by")
    if args.output is not None and name != "-" and args.output.resolve() == Path(name).resolve():
        raise _UsageError("--output is the file being scanned; the report would replace it")
    ollama_client = _ollama_client(args)
    report = _run(name, _read(name), args)
    if args.notes != "off":
        report = _with_notes(report, args, ollama_client, err)
    text = _render(report, args.format)
    if args.output is None:
        _write(out, text)
    else:
        try:
            args.output.write_text(text, encoding="utf-8", newline="\n")
        except OSError as e:
            raise _UsageError(f"can't write {args.output}: {e.strerror or e}") from None
    if args.format != "table" or args.output is not None:
        print(f"vuln-triage: {_summary(report)}", file=err)
    return _gate(report, args.fail_on, args.fail_on_epss, err)


def _serve(args: argparse.Namespace, err: TextIO) -> int:
    try:
        # Imported here: the api extra is optional, and the scan command doesn't need it.
        import uvicorn  # noqa: PLC0415

        from vuln_triage.api import create_app  # noqa: PLC0415
    except ImportError:
        raise _UsageError("serve needs the api extra: pip install 'vuln-triage[api]'") from None
    if args.web is not None and not (args.web / "index.html").is_file():
        shown = printable(str(args.web), 200)
        raise _UsageError(f"{shown} has no index.html; build the page first: cd web && npm ci && npm run build")
    cache_path: Path = args.cache or default_cache()
    try:
        cache_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as e:
        raise _UsageError(f"can't use the cache at {cache_path}: {e.strerror or e}") from None
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"vuln-triage: warning: listening on {printable(args.host, 60)}; anyone who can reach it can run "
            "scans, and there's no login",
            file=err,
        )
    app = create_app(cache_path, None if args.offline else open_sources, docs=args.docs, web=args.web)
    try:
        uvicorn.run(app, host=args.host, port=args.port, server_header=False, log_level="info")
    except SystemExit as e:
        # uvicorn exits with 3 when it can't start (a port in use), after logging why. 3 means
        # "gate not checked" for scan, so any failure here is reported as 1.
        return FAILED if e.code else OK
    return OK


def _read(name: str) -> bytes:
    shown = printable(name, 200)
    too_big = f"{shown}: File is over {MAX_BYTES // (1024 * 1024)} MB"
    if name == "-":
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
    else:
        path = Path(name)
        try:
            if path.is_dir():
                raise _UsageError(f"{shown} is a folder; give the lockfile or SBOM inside it")
            if path.stat().st_size > MAX_BYTES:
                raise _UsageError(too_big)
            data = path.read_bytes()
        except OSError as e:
            raise _UsageError(f"can't read {shown}: {e.strerror or e}") from None
    if len(data) > MAX_BYTES:
        raise _UsageError(too_big)
    return data


def _run(name: str, data: bytes, args: argparse.Namespace) -> Report:
    cache_path: Path = args.cache or default_cache()
    try:
        # The cache lists what the project depends on, so only its owner can read the folder.
        cache_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with ExitStack() as stack:
            cache = stack.enter_context(Cache(cache_path))
            sources = None if args.offline else stack.enter_context(open_sources())
            return scan("stdin" if name == "-" else name, data, cache, sources, args.input_format)
    except ParseError as e:
        raise _UsageError(f"{printable(name, 200)}: {e}") from None
    except CacheError as e:
        raise _UsageError(str(e)) from None
    except OSError as e:
        raise _UsageError(f"can't use the cache at {cache_path}: {e.strerror or e}") from None


def _ollama_client(args: argparse.Namespace) -> httpx.Client | None:
    """Checked before the scan, so a bad --ollama-url fails fast instead of after the lookups."""
    if args.notes != "ollama":
        return None
    try:
        return new_ollama_client(args.ollama_url)
    except ValueError as e:
        raise _UsageError(f"--ollama-url: {e}") from None


def _with_notes(report: Report, args: argparse.Namespace, client: httpx.Client | None, err: TextIO) -> Report:
    if client is None:
        return replace(report, notes=tuple(explain(report.ranking.findings, None)))
    with client:
        notes = explain(report.ranking.findings, Ollama(client, args.ollama_model))
    if notes:
        reasons = Counter(n.rejected for n in notes if n.source == "template")
        from_model = len(notes) - sum(reasons.values())
        text = f"{count(from_model, 'note')} of {len(notes)} from {printable(args.ollama_model, 60)}"
        if reasons:
            text += "; the rest use the template: " + "; ".join(
                f"{printable(str(r), 120)} ({n})" for r, n in reasons.most_common(3)
            )
        print(f"vuln-triage: {text}", file=err)
    return replace(report, notes=tuple(notes))


def _render(report: Report, format_: str) -> str:
    if format_ == "table":
        return table(report)
    document = to_json(report) if format_ == "json" else sarif(report)
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _write(stream: TextIO, text: str) -> None:
    # Bytes, so a console or pipe in a legacy code page can't fail on a non-ASCII advisory summary.
    buffer = getattr(stream, "buffer", None)
    if buffer is None:
        stream.write(text)
        return
    stream.flush()
    buffer.write(text.encode("utf-8"))
    buffer.flush()


def _summary(report: Report) -> str:
    findings = count(len(report.ranking.findings), "finding")
    parts = [f"{findings} in {count(len(report.parsed.packages), 'package')}"]
    if report.lookup.not_fetched:
        parts.append(f"{count(len(report.lookup.not_fetched), 'package')} not checked")
    if report.lookup.unreadable:
        parts.append(f"{count(len(report.lookup.unreadable), 'advisory', 'advisories')} unreadable")
    if report.parsed.skipped:
        parts.append(f"{count(len(report.parsed.skipped), 'line')} skipped")
    return ", ".join(parts)


def _gate(report: Report, fail_on: str | None, fail_epss: float | None, err: TextIO) -> int:
    if fail_on is None and fail_epss is None:
        return OK
    findings = report.ranking.findings
    hits = [
        f
        for f in findings
        if (fail_on is not None and f.tier <= GATES[fail_on])
        or (fail_epss is not None and f.epss is not None and f.epss.epss >= fail_epss)
    ]
    if hits:
        print(f"vuln-triage: failing on {count(len(hits), 'finding')}:", file=err)
        for finding in hits[:20]:
            print(f"  {_line(finding)}", file=err)
        if len(hits) > 20:
            print(f"  and {len(hits) - 20} more", file=err)
        return FAILED

    unknown = []
    if report.lookup.not_fetched:
        unknown.append(f"{count(len(report.lookup.not_fetched), 'package')} had no data")
    if report.lookup.unreadable:
        unknown.append(f"{count(len(report.lookup.unreadable), 'advisory', 'advisories')} couldn't be read")
    # Without KEV, an exploited CVE with a low EPSS ranks Possible and slips past kev and likely.
    if fail_on in ("kev", "likely") and not report.enrichment.kev_checked:
        unknown.append("the KEV list wasn't available")
    if (fail_on == "likely" or fail_epss is not None) and report.enrichment.epss_missing:
        unknown.append(f"{count(len(report.enrichment.epss_missing), 'CVE')} had no EPSS answer")
    if unknown:
        print(f"vuln-triage: the gate couldn't be fully checked: {'; '.join(unknown)}", file=err)
        return UNCHECKED
    return OK


def _line(finding: Finding) -> str:
    package = f"{finding.package.name} {finding.package.version}"
    return printable(f"{package}  {finding.id}  {finding.tier.label}: {'; '.join(finding.reasons)}", 200)
