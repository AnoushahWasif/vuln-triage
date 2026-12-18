"""OSV client tests. Responses under tests/data/osv were recorded from api.osv.dev on 18 Dec 2026."""

import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from vuln_triage.parsers import Package
from vuln_triage.sources.http import JsonHttp, SourceError
from vuln_triage.sources.osv import (
    BATCH,
    MAX_PAGES,
    MAX_SUMMARY,
    Osv,
    RecordError,
    Ref,
    parse_record,
)

DATA = Path(__file__).parent / "data" / "osv"
JINJA2 = Package("PyPI", "jinja2", "2.11.2")
LODASH = Package("npm", "lodash", "4.17.15")
REQUESTS = Package("PyPI", "requests", "2.32.4")


def recorded(name: str) -> Any:
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def client(handler: Any) -> Osv:
    http = httpx.Client(base_url="https://api.osv.dev", transport=httpx.MockTransport(handler))
    return Osv(JsonHttp(http, "OSV", sleep=lambda _: None))


def replay(request: httpx.Request) -> httpx.Response:
    if request.method == "POST" and request.url.path == "/v1/querybatch":
        return httpx.Response(200, json=recorded("batch.json"))
    name = request.url.path.removeprefix("/v1/vulns/")
    path = DATA / f"{name}.json"
    if request.method == "GET" and path.is_file():
        return httpx.Response(200, content=path.read_bytes())
    return httpx.Response(404, json={"code": 5, "message": "Bug not found."})


# querybatch


def test_query_with_recorded_batch() -> None:
    found = client(replay).query([JINJA2, LODASH, REQUESTS])
    assert [r.id for r in found[JINJA2]][:2] == ["GHSA-cpwx-vrp4-4pq7", "GHSA-g3rq-g295-4j3m"]
    assert len(found[JINJA2]) == 10
    assert len(found[LODASH]) == 5
    assert {r.id for r in found[REQUESTS]} == {"GHSA-gc5v-m9x4-r6x2", "PYSEC-2026-2275"}
    assert all(r.modified for refs in found.values() for r in refs)


def test_query_sends_ecosystem_name_and_version_only() -> None:
    bodies: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"results": [{}]})

    assert client(handler).query([JINJA2]) == {JINJA2: []}
    assert bodies == [{"queries": [{"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "2.11.2"}]}]


def test_query_of_nothing_sends_nothing() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("no request expected")

    assert client(handler).query([]) == {}


def test_query_splits_into_batches_of_1000() -> None:
    sizes: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        queries = json.loads(request.content)["queries"]
        sizes.append(len(queries))
        return httpx.Response(200, json={"results": [{} for _ in queries]})

    packages = [Package("npm", f"p{i}", "1.0.0") for i in range(BATCH * 2 + 5)]
    found = client(handler).query(packages)
    assert sizes == [BATCH, BATCH, 5]
    assert len(found) == len(packages)


def test_query_follows_page_tokens_for_that_package_only() -> None:
    bodies: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        bodies.append(body)
        if len(bodies) == 1:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "vulns": [{"id": "GHSA-aaaa-aaaa-aaaa", "modified": "2026-01-01T00:00:00Z"}],
                            "next_page_token": "t1",
                        },
                        {"vulns": [{"id": "GHSA-bbbb-bbbb-bbbb", "modified": "2026-01-01T00:00:00Z"}]},
                    ]
                },
            )
        return httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-cccc-cccc-cccc", "modified": "2026-01-02T00:00:00Z"}]}]}
        )

    found = client(handler).query([JINJA2, LODASH])
    assert [r.id for r in found[JINJA2]] == ["GHSA-aaaa-aaaa-aaaa", "GHSA-cccc-cccc-cccc"]
    assert [r.id for r in found[LODASH]] == ["GHSA-bbbb-bbbb-bbbb"]
    assert bodies[1]["queries"] == [
        {"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "2.11.2", "page_token": "t1"}
    ]


def test_endless_page_tokens_are_cut_off() -> None:
    calls: list[int] = []

    def handler(_: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, json={"results": [{"vulns": [], "next_page_token": "again"}]})

    with pytest.raises(SourceError, match="kept sending more pages"):
        client(handler).query([JINJA2])
    assert len(calls) == MAX_PAGES


def test_empty_page_token_ends_paging() -> None:
    found = client(lambda _: httpx.Response(200, json={"results": [{"next_page_token": ""}]})).query([JINJA2])
    assert found == {JINJA2: []}


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"results": []}, "answered 1 queries with something else"),
        ({"results": [{}, {}]}, "answered 1 queries with something else"),
        ({"results": "nope"}, "answered 1 queries with something else"),
        ([], "answered 1 queries with something else"),
        ({"results": ["x"]}, "query result that isn't an object"),
        ({"results": [{"vulns": {}}]}, "unexpected shape"),
        ({"results": [{"next_page_token": 5}]}, "unexpected shape"),
        ({"results": [{"vulns": ["GHSA-x"]}]}, "entry that isn't an object"),
        ({"results": [{"vulns": [{"id": "../../admin", "modified": "x"}]}]}, "id in an unexpected form"),
        ({"results": [{"vulns": [{"id": "GHSA-a/b", "modified": "x"}]}]}, "id in an unexpected form"),
        ({"results": [{"vulns": [{"id": 7, "modified": "x"}]}]}, "id in an unexpected form"),
        ({"results": [{"vulns": [{"id": "GHSA-aaaa-aaaa-aaaa"}]}]}, "no modified time"),
    ],
)
def test_bad_batch_answers(answer: Any, message: str) -> None:
    with pytest.raises(SourceError, match=message):
        client(lambda _: httpx.Response(200, json=answer)).query([JINJA2])


# vulns/{id}


def test_record_fetches_by_id() -> None:
    data = client(replay).record("GHSA-h75v-3vvj-5mfj")
    assert data is not None
    assert data["id"] == "GHSA-h75v-3vvj-5mfj"


def test_record_that_osv_no_longer_has_is_none() -> None:
    assert client(replay).record("GHSA-zzzz-zzzz-zzzz") is None


@pytest.mark.parametrize("bad", ["../etc/passwd", "a/b", "GHSA x", "", "ab", "x" * 101, "GHSA-%2e%2e", "-GHSA"])
def test_record_refuses_ids_that_could_change_the_path(bad: str) -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("no request expected")

    with pytest.raises(SourceError, match="unexpected form"):
        client(handler).record(bad)


def test_record_id_with_colon_is_quoted() -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.raw_path.decode())
        return httpx.Response(404)

    client(handler).record("RHSA-2023:1234")
    assert paths == ["/v1/vulns/RHSA-2023%3A1234"]


def test_record_that_isnt_an_object() -> None:
    with pytest.raises(SourceError, match="something other than a record"):
        client(lambda _: httpx.Response(200, json=["GHSA"])).record("GHSA-aaaa-aaaa-aaaa")


# parse_record


def test_parse_recorded_jinja2_record() -> None:
    vuln = parse_record(recorded("GHSA-h75v-3vvj-5mfj.json"), "GHSA-h75v-3vvj-5mfj")
    assert vuln.aliases == ("CVE-2024-34064", "PYSEC-2026-1474")
    assert vuln.cves == ("CVE-2024-34064",)
    assert vuln.severity == "MODERATE"
    assert vuln.cvss == ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",)
    assert vuln.summary
    assert not vuln.withdrawn
    (affected,) = vuln.affecting(JINJA2)
    assert affected.fixed == ("3.1.4",)


def test_pysec_record_has_no_severity() -> None:
    vuln = parse_record(recorded("PYSEC-2021-66.json"), "PYSEC-2021-66")
    assert vuln.severity is None
    assert vuln.cvss == ()
    assert vuln.cves == ("CVE-2020-28493",)
    assert vuln.affecting(JINJA2)[0].fixed == ("2.11.3",)


def test_record_covering_several_packages_matches_only_the_one_asked() -> None:
    vuln = parse_record(recorded("GHSA-35jh-r3h4-6jhm.json"), "GHSA-35jh-r3h4-6jhm")
    assert len(vuln.affected) == 5
    (affected,) = vuln.affecting(LODASH)
    assert affected.name == "lodash"
    assert affected.fixed == ("4.17.21",)
    assert vuln.affecting(Package("npm", "lodash.template", "4.5.0"))[0].fixed == ()
    # same name in another ecosystem is a different package
    assert vuln.affecting(Package("PyPI", "lodash", "4.17.15")) == ()


def test_pypi_names_match_in_normal_form() -> None:
    vuln = parse_record(recorded("GHSA-h75v-3vvj-5mfj.json"), "GHSA-h75v-3vvj-5mfj")
    assert vuln.affecting(Package("PyPI", "Jinja2", "2.11.2"))
    # npm names are case-sensitive
    lodash = parse_record(recorded("GHSA-35jh-r3h4-6jhm.json"), "GHSA-35jh-r3h4-6jhm")
    assert lodash.affecting(Package("npm", "Lodash", "4.17.15")) == ()


def record(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = copy.deepcopy(recorded("GHSA-h75v-3vvj-5mfj.json"))
    for key, value in changes.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    return data


def test_git_ranges_are_ignored() -> None:
    data = record(
        affected=[
            {
                "package": {"ecosystem": "PyPI", "name": "jinja2"},
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": "https://github.com/pallets/jinja",
                        "events": [{"introduced": "0"}, {"fixed": "a" * 40}],
                    },
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.4"}]},
                ],
            }
        ]
    )
    assert parse_record(data, "GHSA-h75v-3vvj-5mfj").affected[0].fixed == ("3.1.4",)


def test_withdrawn_is_kept_and_marked() -> None:
    assert parse_record(record(withdrawn="2026-01-01T00:00:00Z"), "GHSA-h75v-3vvj-5mfj").withdrawn


def test_summary_falls_back_to_first_line_of_details() -> None:
    vuln = parse_record(record(summary=None, details="First line.\nSecond line."), "GHSA-h75v-3vvj-5mfj")
    assert vuln.summary == "First line."


def test_summary_loses_control_characters_and_is_capped() -> None:
    vuln = parse_record(record(summary="\x1b[31mred\x1b[0m " + "x" * 1000), "GHSA-h75v-3vvj-5mfj")
    assert "\x1b" not in vuln.summary
    assert vuln.summary.startswith("[31mred [0m")
    assert len(vuln.summary) == MAX_SUMMARY
    assert vuln.summary.endswith("…")


def test_no_summary_or_details_is_empty() -> None:
    assert parse_record(record(summary=None, details=None), "GHSA-h75v-3vvj-5mfj").summary == ""


def test_unknown_severity_word_is_none() -> None:
    assert parse_record(record(database_specific={"severity": "APOCALYPTIC"}), "GHSA-h75v-3vvj-5mfj").severity is None


def test_lower_case_severity_is_read() -> None:
    assert parse_record(record(database_specific={"severity": "high"}), "GHSA-h75v-3vvj-5mfj").severity == "HIGH"


def test_aliases_in_odd_forms_are_dropped_not_trusted() -> None:
    vuln = parse_record(record(aliases=["CVE-2024-34064", "<script>", "a/b"]), "GHSA-h75v-3vvj-5mfj")
    assert vuln.aliases == ("CVE-2024-34064",)


def test_non_cvss_severity_entries_are_skipped() -> None:
    vuln = parse_record(record(severity=[{"type": "Ubuntu", "score": "medium"}]), "GHSA-h75v-3vvj-5mfj")
    assert vuln.cvss == ()


def one_range(*events: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"package": {"ecosystem": "PyPI", "name": "j"}, "ranges": [{"type": "ECOSYSTEM", "events": list(events)}]}]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"id": "GHSA-other-other-othe"}, "different record"),
        ({"modified": None}, "modified is missing"),
        ({"modified": 5}, "modified is missing"),
        ({"modified": "yesterday"}, "modified isn't a date"),
        ({"aliases": "CVE-1"}, "aliases isn't a list"),
        ({"aliases": [1]}, "aliases isn't a list"),
        ({"affected": {}}, "affected isn't a list"),
        ({"affected": ["x"]}, "without a package"),
        ({"affected": [{"package": {"name": "jinja2"}}]}, "without an ecosystem and name"),
        ({"affected": [{"package": {"ecosystem": "PyPI", "name": "j"}, "ranges": "x"}]}, "ranges isn't a list"),
        ({"affected": [{"package": {"ecosystem": "PyPI", "name": "j"}, "ranges": [1]}]}, "ranges has an entry"),
        ({"affected": one_range({"fixed": "1", "introduced": "0"})}, "single key"),
        ({"affected": one_range({"patched": "1"})}, "unknown kind"),
        ({"affected": one_range({"fixed": 1})}, "isn't text"),
        ({"severity": {}}, "severity isn't a list"),
        ({"severity": ["CVSS"]}, "severity has an entry"),
    ],
)
def test_bad_records(changes: dict[str, Any], message: str) -> None:
    data = record()
    data.update(changes)
    if changes.get("modified", "") is None:
        del data["modified"]
    with pytest.raises(RecordError, match=message):
        parse_record(data, "GHSA-h75v-3vvj-5mfj")


def test_ref_is_hashable_for_cache_keys() -> None:
    assert {Ref("GHSA-a", "t"), Ref("GHSA-a", "t")} == {Ref("GHSA-a", "t")}


def test_an_id_repeated_across_pages_is_kept_once() -> None:
    entry = {"id": "GHSA-aaaa-aaaa-aaaa", "modified": "2026-01-01T00:00:00Z"}
    answers = iter(
        [
            {"results": [{"vulns": [entry], "next_page_token": "t1"}]},
            {"results": [{"vulns": [entry, {"id": "GHSA-bbbb-bbbb-bbbb", "modified": "2026-01-01T00:00:00Z"}]}]},
        ]
    )
    found = client(lambda _: httpx.Response(200, json=next(answers))).query([JINJA2])
    assert [r.id for r in found[JINJA2]] == ["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"]
