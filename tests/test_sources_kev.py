"""KEV client tests. tests/data/kev/feed.json is the CISA feed of 18 Dec 2026 (catalog 2026.12.18)
cut down to 3 of its 1,861 entries, with count set to 3 to match. Nothing else was changed.
"""

import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from vuln_triage.sources import one_line
from vuln_triage.sources.http import JsonHttp, Policy, SourceError
from vuln_triage.sources.kev import MAX_NAME, PATH, Entry, Kev, parse_catalog

RECORDED = Path(__file__).parent / "data" / "kev" / "feed.json"


def feed() -> Any:
    return json.loads(RECORDED.read_text(encoding="utf-8"))


def with_items(*items: Any) -> Any:
    data = feed()
    data["vulnerabilities"] = list(items)
    data["count"] = len(items)
    return data


def item(**changes: Any) -> Any:
    base = copy.deepcopy(feed()["vulnerabilities"][2])
    base.update(changes)
    return base


def client(handler: Any, policy: Policy | None = None) -> Kev:
    http = httpx.Client(base_url="https://www.cisa.gov", transport=httpx.MockTransport(handler))
    return Kev(JsonHttp(http, "CISA", policy, sleep=lambda _: None))


def test_recorded_feed() -> None:
    catalog = client(lambda _: httpx.Response(200, content=RECORDED.read_bytes())).catalog()
    assert catalog.version == "2026.12.18"
    assert list(catalog.entries) == ["CVE-2026-152070", "CVE-2024-4577", "CVE-2021-44228"]
    assert catalog.entries["CVE-2021-44228"] == Entry(
        "CVE-2021-44228", "2021-12-10", True, "Apache Log4j2 Remote Code Execution Vulnerability"
    )
    # "Unknown" ransomware use is not "Known"
    assert catalog.entries["CVE-2026-152070"].ransomware is False


def test_request_is_a_plain_get_of_the_feed() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=RECORDED.read_bytes())

    client(handler).catalog()
    (request,) = seen
    assert (request.method, request.url.host, request.url.path, request.url.query) == (
        "GET",
        "www.cisa.gov",
        PATH,
        b"",
    )


def test_not_found_is_an_error() -> None:
    with pytest.raises(SourceError, match="404"):
        client(lambda _: httpx.Response(404)).catalog()


def test_feed_over_the_size_cap_is_refused() -> None:
    small = Policy(max_bytes=1000)
    with pytest.raises(SourceError, match="more than 1,000 bytes"):
        client(lambda _: httpx.Response(200, content=RECORDED.read_bytes()), small).catalog()


def test_empty_list_is_a_valid_catalog() -> None:
    assert parse_catalog(with_items()).entries == {}


@pytest.mark.parametrize("data", [[], "feed", None])
def test_not_an_object(data: Any) -> None:
    with pytest.raises(SourceError, match="isn't a JSON object"):
        parse_catalog(data)


@pytest.mark.parametrize(
    "changes",
    [{"catalogVersion": None}, {"catalogVersion": 2026}, {"vulnerabilities": None}, {"vulnerabilities": {}}],
)
def test_no_version_or_no_list(changes: dict[str, Any]) -> None:
    data = feed()
    data.update(changes)
    with pytest.raises(SourceError, match="no catalog version or no list"):
        parse_catalog(data)


@pytest.mark.parametrize("count", [1861, 2, None, "3"])
def test_count_must_match_the_list(count: Any) -> None:
    data = feed()
    data["count"] = count
    with pytest.raises(SourceError, match="lists 3"):
        parse_catalog(data)


def test_entry_that_isnt_an_object_names_its_position() -> None:
    with pytest.raises(SourceError, match="entry 2 isn't an object"):
        parse_catalog(with_items(item(), "CVE-2021-44228"))


@pytest.mark.parametrize("cve", [None, "", "cve-2021-44228", "CVE-2021-1", "GHSA-35jh-r3h4-6jhm", "CVE-2021-44228 "])
def test_unusable_cve_id_refuses_the_feed(cve: Any) -> None:
    with pytest.raises(SourceError, match="entry 1 has no usable CVE id"):
        parse_catalog(with_items(item(cveID=cve)))


@pytest.mark.parametrize("added", [None, "", "2021-12-32", "12/10/2021", "2021-12-10T00:00:00Z"])
def test_unusable_date_refuses_the_feed(added: Any) -> None:
    with pytest.raises(SourceError, match=r"entry 1 \(CVE-2021-44228\) has no usable date"):
        parse_catalog(with_items(item(dateAdded=added)))


@pytest.mark.parametrize("ransomware", ["Unknown", "known", "", None, True])
def test_only_known_counts_as_ransomware(ransomware: Any) -> None:
    entry = parse_catalog(with_items(item(knownRansomwareCampaignUse=ransomware))).entries["CVE-2021-44228"]
    assert entry.ransomware is False


def test_name_is_cleaned_and_capped() -> None:
    long = "\x1b[31mLog4j\x1b[0m " + "x" * 500 + "\nsecond line"
    entry = parse_catalog(with_items(item(vulnerabilityName=long))).entries["CVE-2021-44228"]
    # The escape byte goes; the printable rest of the sequence is harmless text.
    assert entry.name.startswith("[31mLog4j [0m xxx")
    assert len(entry.name) == MAX_NAME
    assert "second line" not in entry.name


@pytest.mark.parametrize("name", [None, 7, ["Log4j"]])
def test_missing_name_is_empty(name: Any) -> None:
    assert parse_catalog(with_items(item(vulnerabilityName=name))).entries["CVE-2021-44228"].name == ""


def test_listed_twice_keeps_earlier_date_and_any_ransomware_flag() -> None:
    later = item(dateAdded="2023-01-01", knownRansomwareCampaignUse="Unknown", vulnerabilityName="later")
    earlier = item(dateAdded="2021-12-10", knownRansomwareCampaignUse="Known", vulnerabilityName="earlier")
    for order in [(later, earlier), (earlier, later)]:
        entry = parse_catalog(with_items(*order)).entries["CVE-2021-44228"]
        assert entry == Entry("CVE-2021-44228", "2021-12-10", True, "earlier")


@pytest.mark.parametrize(("text", "expected"), [("", ""), ("  \n ", ""), ("a\x00b\tc", "a b c"), ("abcdef", "abcd…")])
def test_one_line(text: str, expected: str) -> None:
    assert one_line(text, 5) == expected
