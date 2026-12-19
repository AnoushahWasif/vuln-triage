import json
import re
import threading
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from vuln_triage.cache import Cache
from vuln_triage.parsers import Package, ParseError
from vuln_triage.rank import Tier
from vuln_triage.scan import PARSERS, Sources, detect, open_sources, scan
from vuln_triage.sources.epss import Epss
from vuln_triage.sources.http import JsonHttp
from vuln_triage.sources.kev import Kev
from vuln_triage.sources.osv import Osv

DATA = Path(__file__).parent / "data"
T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
JINJA2 = Package("PyPI", "jinja2", "2.11.2")
REQUESTS = Package("PyPI", "requests", "2.32.4")
KEV_DEMO = Package("PyPI", "kev-demo", "1.0.0")
REQUIREMENTS = b"jinja2==2.11.2\nrequests==2.32.4\nkev-demo==1.0.0\nflask>=2\n"
# Made up, so one finding is on the recorded KEV list (CVE-2021-44228 is in tests/data/kev/feed.json).
KEV_RECORD: dict[str, Any] = {
    "id": "GHSA-kevd-emo0-0001",
    "modified": "2026-01-01T00:00:00Z",
    "aliases": ["CVE-2021-44228"],
    "summary": "Remote code execution in kev-demo",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "kev-demo"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
        }
    ],
}


class World:
    """OSV, FIRST and CISA answering from the recorded files, counting requests per host."""

    def __init__(self) -> None:
        self.calls: Counter[str] = Counter()
        self.lock = threading.Lock()
        self.records: dict[str, Any] = {
            p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (DATA / "osv").glob("*-*.json")
        }
        self.records[KEV_RECORD["id"]] = KEV_RECORD
        self.affects = {
            JINJA2: ["GHSA-h75v-3vvj-5mfj", "PYSEC-2021-66"],
            REQUESTS: ["GHSA-gc5v-m9x4-r6x2"],
            KEV_DEMO: [KEV_RECORD["id"]],
        }
        scores = json.loads((DATA / "epss" / "scores.json").read_text(encoding="utf-8"))
        self.scores = {row["cve"]: row for row in scores["data"]}
        self.feed = json.loads((DATA / "kev" / "feed.json").read_text(encoding="utf-8"))

    def handler(self, request: httpx.Request) -> httpx.Response:
        # OSV records are fetched from several threads at once.
        with self.lock:
            self.calls[request.url.host] += 1
        if request.url.host == "api.first.org":
            rows = [self.scores[c] for c in request.url.params["cve"].split(",") if c in self.scores]
            return httpx.Response(200, json={"status": "OK", "total": len(rows), "data": rows})
        if request.url.host == "www.cisa.gov":
            return httpx.Response(200, json=self.feed)
        if request.url.path == "/v1/querybatch":
            results = []
            for q in json.loads(request.content)["queries"]:
                package = Package(q["package"]["ecosystem"], q["package"]["name"], q["version"])
                ids = self.affects.get(package, [])
                results.append({"vulns": [{"id": i, "modified": self.records[i]["modified"]} for i in ids]})
            return httpx.Response(200, json={"results": results})
        return httpx.Response(200, json=self.records[request.url.path.removeprefix("/v1/vulns/")])

    def sources(self) -> Sources:
        def http(base: str, name: str) -> JsonHttp:
            client = httpx.Client(base_url=base, transport=httpx.MockTransport(self.handler))
            return JsonHttp(client, name, sleep=lambda _: None)

        return Sources(
            Osv(http("https://api.osv.dev", "OSV")),
            Epss(http("https://api.first.org", "FIRST")),
            Kev(http("https://www.cisa.gov", "CISA")),
        )


@pytest.fixture
def cache(tmp_path: Path) -> Iterator[Cache]:
    with Cache(tmp_path / "cache.sqlite3", now=lambda: T0) as opened:
        yield opened


@pytest.fixture
def world() -> World:
    return World()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("requirements.txt", "requirements"),
        ("reqs/prod.txt", "requirements"),
        ("C:\\project\\Requirements-Dev.TXT", "requirements"),
        ("uv.lock", "uv.lock"),
        ("backend/poetry.lock", "poetry.lock"),
        ("package-lock.json", "package-lock"),
        ("npm-shrinkwrap.json", "package-lock"),
        ("bom.json", "cyclonedx"),
        ("app.cdx.json", "cyclonedx"),
        ("app.spdx.json", "spdx"),
        # XML goes to the SBOM parser so its message says XML isn't supported.
        ("bom.xml", "cyclonedx"),
        ("app.spdx.xml", "spdx"),
    ],
)
def test_format_from_the_file_name(name: str, expected: str) -> None:
    # The content isn't read when the name says what the file is.
    assert detect(name, b"not looked at") == expected


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ({"bomFormat": "CycloneDX", "specVersion": "1.6"}, "cyclonedx"),
        ({"spdxVersion": "SPDX-2.3"}, "spdx"),
        ({"lockfileVersion": 3, "packages": {}}, "package-lock"),
    ],
)
def test_format_of_other_json_from_its_keys(document: dict[str, Any], expected: str) -> None:
    assert detect("sbom.json", json.dumps(document).encode()) == expected


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("sbom.json", b'{"name": "something else"}'),
        ("sbom.json", b'[{"bomFormat": "CycloneDX"}]'),
        ("sbom.json", b'{"bomFormat": "cyclonedx"}'),  # CycloneDX spells its own name exactly
        ("Pipfile.lock", b"{}"),
        ("yarn.lock", b"# yarn lockfile v1\n"),
        ("requirements.in", b"django\n"),
        ("", b""),
    ],
)
def test_unknown_formats_are_refused_with_the_choices(name: str, data: bytes) -> None:
    with pytest.raises(ParseError, match=re.escape("Name the format: one of requirements, uv.lock")):
        detect(name, data)


def test_json_that_cant_be_read_says_so() -> None:
    with pytest.raises(ParseError, match="Not valid JSON"):
        detect("sbom.json", b"{")
    with pytest.raises(ParseError, match="nested more than"):
        detect("sbom.json", b"[" * 100 + b"]" * 100)


def test_scan_ranks_the_whole_file(cache: Cache, world: World) -> None:
    report = scan("requirements.txt", REQUIREMENTS, cache, world.sources())

    assert report.input_format == "requirements"
    assert report.offline is False
    assert report.parsed.packages == [JINJA2, REQUESTS, KEV_DEMO]
    assert len(report.parsed.skipped) == 1
    assert "flask" in report.parsed.skipped[0]
    assert report.enrichment.kev_checked is True
    assert report.enrichment.kev_version == "2026.12.18"
    first = report.ranking.findings[0]
    assert (first.package, first.tier) == (KEV_DEMO, Tier.EXPLOITED)
    assert [f.id for f in report.ranking.findings] == [
        "GHSA-kevd-emo0-0001",
        "PYSEC-2021-66",  # EPSS percentile 0.90
        "GHSA-h75v-3vvj-5mfj",
        "GHSA-gc5v-m9x4-r6x2",
    ]
    assert {u.package.name: u.to for u in report.ranking.upgrades} == {
        "kev-demo": "1.0.1",
        "jinja2": "3.1.4",
        "requests": "2.33.0",
    }
    # One query, four records, one EPSS batch, one feed.
    assert world.calls == {"api.osv.dev": 5, "api.first.org": 1, "www.cisa.gov": 1}


def test_offline_scan_after_an_online_one_gives_the_same_order(cache: Cache, world: World) -> None:
    online = scan("requirements.txt", REQUIREMENTS, cache, world.sources())
    world.calls.clear()

    offline = scan("requirements.txt", REQUIREMENTS, cache, None)

    assert offline.offline is True
    assert [f.id for f in offline.ranking.findings] == [f.id for f in online.ranking.findings]
    assert offline.lookup.not_fetched == []
    assert not world.calls


def test_offline_scan_with_an_empty_cache_lists_every_package_as_not_fetched(cache: Cache) -> None:
    report = scan("requirements.txt", REQUIREMENTS, cache, None)

    assert report.lookup.not_fetched == [JINJA2, REQUESTS, KEV_DEMO]
    assert report.ranking.findings == []
    # Nothing to check, so nothing to say about KEV either way.
    assert report.enrichment.kev_checked is True


def test_a_file_with_no_packages_sends_nothing(cache: Cache, world: World) -> None:
    report = scan("requirements.txt", b"# nothing pinned\nflask\n", cache, world.sources())

    assert report.ranking.findings == []
    assert len(report.parsed.skipped) == 1
    assert not world.calls


def test_clean_packages_ask_osv_only(cache: Cache, world: World) -> None:
    report = scan("requirements.txt", b"left-pad==1.0.0\n", cache, world.sources())

    assert report.ranking.findings == []
    assert world.calls == {"api.osv.dev": 1}


def test_named_format_overrides_the_file_name(cache: Cache, world: World) -> None:
    report = scan("deps.lst", b"requests==2.32.4\n", cache, world.sources(), input_format="requirements")

    assert report.input_format == "requirements"
    assert [f.id for f in report.ranking.findings] == ["GHSA-gc5v-m9x4-r6x2"]


def test_unknown_named_format_is_a_programming_error(cache: Cache) -> None:
    with pytest.raises(ValueError, match="unknown input format 'yarn'"):
        scan("yarn.lock", b"", cache, None, input_format="yarn")


def test_a_file_its_parser_refuses_raises_before_anything_is_sent(cache: Cache, world: World) -> None:
    with pytest.raises(ParseError):
        scan("uv.lock", b"this is not toml [", cache, world.sources())
    assert not world.calls


def test_every_format_has_a_parser() -> None:
    assert set(PARSERS) == {"requirements", "uv.lock", "poetry.lock", "package-lock", "cyclonedx", "spdx"}


def test_real_sources_use_the_fixed_hosts_and_are_closed_afterwards() -> None:
    with open_sources() as sources:
        clients = [s._http._client for s in (sources.osv, sources.epss, sources.kev)]
        assert [str(c.base_url) for c in clients] == [
            "https://api.osv.dev",
            "https://api.first.org",
            "https://www.cisa.gov",
        ]
        assert not any(c.is_closed for c in clients)
    assert all(c.is_closed for c in clients)
