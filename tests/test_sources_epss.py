"""EPSS client tests. tests/data/epss/scores.json was recorded from api.first.org on 18 Dec 2026."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from vuln_triage.sources.epss import BATCH, Epss, Score
from vuln_triage.sources.http import JsonHttp, SourceError

RECORDED = Path(__file__).parent / "data" / "epss" / "scores.json"
ASKED = ["CVE-2021-23337", "CVE-2026-25645", "CVE-2024-34064", "CVE-2020-28493", "CVE-2021-44228", "CVE-2099-0001"]


def client(handler: Any) -> Epss:
    http = httpx.Client(base_url="https://api.first.org", transport=httpx.MockTransport(handler))
    return Epss(JsonHttp(http, "FIRST", sleep=lambda _: None))


def answer(rows: list[Any], **extra: Any) -> Any:
    return lambda _: httpx.Response(200, json={"status": "OK", "total": len(rows), "data": rows, **extra})


def row(cve: str = "CVE-2021-44228", epss: Any = "0.5", percentile: Any = "0.9", day: Any = "2026-12-18") -> Any:
    return {"cve": cve, "epss": epss, "percentile": percentile, "date": day}


def asked_in(request: httpx.Request) -> list[str]:
    return request.url.params["cve"].split(",")


def test_recorded_answer() -> None:
    scores = client(lambda _: httpx.Response(200, content=RECORDED.read_bytes())).scores(ASKED)
    assert len(scores) == 5
    assert scores["CVE-2021-23337"] == Score("CVE-2021-23337", 0.20608, 0.97636, "2026-12-18")
    assert scores["CVE-2021-44228"].percentile == 1.0
    # FIRST leaves out a CVE it has no score for
    assert "CVE-2099-0001" not in scores


def test_request_is_a_get_with_the_ids_only() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"total": 0, "data": []})

    client(handler).scores(["CVE-2021-44228", "CVE-2024-34064"])
    (request,) = seen
    assert request.method == "GET"
    assert request.url.host == "api.first.org"
    assert request.url.path == "/data/v1/epss"
    assert dict(request.url.params) == {"cve": "CVE-2021-44228,CVE-2024-34064"}


def test_repeated_ids_asked_once() -> None:
    seen: list[list[str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(asked_in(request))
        return httpx.Response(200, json={"total": 0, "data": []})

    client(handler).scores(["CVE-2021-44228", "CVE-2021-44228"])
    assert seen == [["CVE-2021-44228"]]


def test_no_ids_no_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request expected")

    assert client(handler).scores([]) == {}


def test_batches_of_100() -> None:
    cves = [f"CVE-2024-{n:05d}" for n in range(250)]
    seen: list[list[str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        chunk = asked_in(request)
        seen.append(chunk)
        return httpx.Response(200, json={"total": len(chunk), "data": [row(c) for c in chunk]})

    scores = client(handler).scores(cves)
    assert [len(chunk) for chunk in seen] == [BATCH, BATCH, 50]
    assert list(scores) == cves


@pytest.mark.parametrize(
    "bad",
    [
        "CVE-2021-44228&limit=1",
        "cve-2021-44228",
        "CVE-21-44228",
        "CVE-2021-123",
        "GHSA-35jh-r3h4-6jhm",
        " CVE-2021-44228",
        "CVE-2021-44228\n",
    ],
)
def test_anything_but_a_cve_id_refused_before_asking(bad: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request expected")

    with pytest.raises(ValueError, match="not a CVE id"):
        client(handler).scores(["CVE-2021-44228", bad])


def test_six_digit_cve_number_accepted() -> None:
    scores = client(answer([row("CVE-2026-152070")])).scores(["CVE-2026-152070"])
    assert scores["CVE-2026-152070"].epss == 0.5


def test_plain_numbers_accepted() -> None:
    scores = client(answer([row(epss=0, percentile=1)])).scores(["CVE-2021-44228"])
    assert (scores["CVE-2021-44228"].epss, scores["CVE-2021-44228"].percentile) == (0.0, 1.0)


def test_not_found_is_an_error() -> None:
    with pytest.raises(SourceError, match="404"):
        client(lambda _: httpx.Response(404)).scores(["CVE-2021-44228"])


@pytest.mark.parametrize("body", [[], {"status": "OK"}, {"data": {}}, {"data": "none"}])
def test_answer_without_a_data_list(body: Any) -> None:
    with pytest.raises(SourceError, match="without a data list"):
        client(lambda _: httpx.Response(200, json=body)).scores(["CVE-2021-44228"])


def test_partial_answer_is_an_error() -> None:
    handler = answer([row()], total=2)
    with pytest.raises(SourceError, match="only part"):
        client(handler).scores(["CVE-2021-44228", "CVE-2024-34064"])


def test_score_for_another_cve_is_an_error() -> None:
    with pytest.raises(SourceError, match="wasn't asked for"):
        client(answer([row("CVE-2024-34064")])).scores(["CVE-2021-44228"])


def test_two_scores_for_one_cve_is_an_error() -> None:
    with pytest.raises(SourceError, match="two scores"):
        client(answer([row(), row(epss="0.1")])).scores(["CVE-2021-44228"])


@pytest.mark.parametrize("bad_row", ["CVE-2021-44228", None, {"epss": "0.5"}, {"cve": 7}])
def test_row_without_an_id(bad_row: Any) -> None:
    with pytest.raises(SourceError, match="without a CVE id"):
        client(answer([bad_row])).scores(["CVE-2021-44228"])


@pytest.mark.parametrize("value", ["abc", "", "1.5", "-0.1", "nan", "inf", True, None, [0.5], 2])
@pytest.mark.parametrize("field", ["epss", "percentile"])
def test_value_outside_0_to_1_or_not_a_number(field: str, value: Any) -> None:
    with pytest.raises(SourceError, match="from 0 to 1"):
        client(answer([row(**{field: value})])).scores(["CVE-2021-44228"])


@pytest.mark.parametrize("day", ["2026-13-01", "18-12-2026", "2026-12-18T00:00:00", "20261218", "", None, 20261218])
def test_unusable_date(day: Any) -> None:
    with pytest.raises(SourceError, match="no usable date"):
        client(answer([row(day=day)])).scores(["CVE-2021-44228"])


def test_server_error_retried_then_answered() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(503)
        return httpx.Response(200, content=json.dumps({"total": 1, "data": [row()]}).encode())

    assert "CVE-2021-44228" in client(handler).scores(["CVE-2021-44228"])
    assert len(calls) == 2
