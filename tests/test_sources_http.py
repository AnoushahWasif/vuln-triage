import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import httpx
import pytest

from vuln_triage.sources.http import JsonHttp, Policy, SourceError, _retry_after, new_client

Handler = Callable[[httpx.Request], httpx.Response]


def make(handler: Handler, policy: Policy | None = None) -> tuple[JsonHttp, list[float]]:
    waits: list[float] = []
    client = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(handler))
    return JsonHttp(client, "Example", policy, sleep=waits.append), waits


def sequence(*responses: httpx.Response | Exception) -> Handler:
    queue = iter(responses)

    def handler(request: httpx.Request) -> httpx.Response:
        item = next(queue)
        if isinstance(item, Exception):
            raise item
        return item

    return handler


def test_get_returns_json() -> None:
    http, waits = make(lambda _: httpx.Response(200, json={"ok": True}))
    assert http.get("/x") == {"ok": True}
    assert waits == []


def test_post_sends_json_body() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"echo": json.loads(request.content)})

    http, _ = make(handler)
    assert http.post("/q", {"a": 1}) == {"echo": {"a": 1}}
    assert seen[0].method == "POST"
    assert seen[0].headers["content-type"] == "application/json"


def test_404_on_get_is_none() -> None:
    http, _ = make(lambda _: httpx.Response(404, json={"code": 5}))
    assert http.get("/missing") is None


def test_404_on_post_is_an_error() -> None:
    http, _ = make(lambda _: httpx.Response(404))
    with pytest.raises(SourceError, match="doesn't exist"):
        http.post("/q", {})


@pytest.mark.parametrize("status", [400, 401, 403, 413])
def test_other_client_errors_fail_at_once(status: int) -> None:
    calls: list[int] = []

    def handler(_: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(status, text="secret internals")

    http, waits = make(handler)
    with pytest.raises(SourceError, match=f"answered {status}") as error:
        http.get("/x")
    assert len(calls) == 1
    assert waits == []
    assert "secret" not in str(error.value)


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
def test_retryable_status_then_success(status: int) -> None:
    http, waits = make(sequence(httpx.Response(status), httpx.Response(200, json=[1])))
    assert http.get("/x") == [1]
    assert waits == [0.5]


def test_backoff_doubles_and_gives_up() -> None:
    http, waits = make(lambda _: httpx.Response(503))
    with pytest.raises(SourceError, match="Example answered 503 for /x, 4 attempts"):
        http.get("/x")
    assert waits == [0.5, 1.0, 2.0]


def test_backoff_is_capped() -> None:
    policy = Policy(attempts=4, backoff=10.0, max_wait=15.0)
    http, waits = make(lambda _: httpx.Response(500), policy)
    with pytest.raises(SourceError):
        http.get("/x")
    assert waits == [10.0, 15.0, 15.0]


def test_retry_after_seconds_is_honoured() -> None:
    http, waits = make(sequence(httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(200, json={})))
    http.get("/x")
    assert waits == [7.0]


def test_retry_after_is_capped() -> None:
    http, waits = make(sequence(httpx.Response(429, headers={"Retry-After": "86400"}), httpx.Response(200, json={})))
    http.get("/x")
    assert waits == [30.0]


def test_retry_after_never_shortens_the_backoff() -> None:
    http, waits = make(sequence(httpx.Response(503, headers={"Retry-After": "0"}), httpx.Response(200, json={})))
    http.get("/x")
    assert waits == [0.5]


def test_retry_after_http_date() -> None:
    soon = datetime.now(UTC) + timedelta(seconds=20)
    assert 15 < _retry_after(format_datetime(soon, usegmt=True), 30.0) <= 20


@pytest.mark.parametrize("value", [None, "", "soon", "-5", "1.5", "Wed, 99 Foo 2026 00:00:00"])
def test_unreadable_retry_after_is_zero(value: str | None) -> None:
    assert _retry_after(value, 30.0) == 0.0


def test_retry_after_in_the_past_is_zero() -> None:
    past = datetime.now(UTC) - timedelta(hours=1)
    assert _retry_after(format_datetime(past, usegmt=True), 30.0) == 0.0


def test_timeouts_are_retried() -> None:
    http, waits = make(sequence(httpx.ReadTimeout("slow"), httpx.Response(200, json={"ok": 1})))
    assert http.get("/x") == {"ok": 1}
    assert waits == [0.5]


def test_timeouts_until_giving_up() -> None:
    http, _ = make(lambda _: (_ for _ in ()).throw(httpx.ConnectTimeout("slow")))
    with pytest.raises(SourceError, match="Example timed out for /x, 4 attempts"):
        http.get("/x")


def test_connection_errors_until_giving_up() -> None:
    http, _ = make(lambda _: (_ for _ in ()).throw(httpx.ConnectError("refused")))
    with pytest.raises(SourceError, match="Example couldn't be reached for /x"):
        http.get("/x")


def test_declared_oversized_body_is_refused() -> None:
    policy = Policy(max_bytes=100)
    http, _ = make(lambda _: httpx.Response(200, headers={"Content-Length": "101"}, content=b"{}"), policy)
    with pytest.raises(SourceError, match="more than 100 bytes"):
        http.get("/x")


def test_undeclared_oversized_body_is_cut_off_while_reading() -> None:
    def chunks() -> Iterator[bytes]:
        yield b"[" + b"1," * 40
        yield b"1," * 40
        yield b"1]"

    policy = Policy(max_bytes=100)
    http, _ = make(lambda _: httpx.Response(200, content=chunks()), policy)
    with pytest.raises(SourceError, match="more than 100 bytes"):
        http.get("/x")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"not json", "isn't valid JSON"),
        (b"\xff\xfe{}", "isn't UTF-8"),
        (b"[" * 100 + b"]" * 100, "nested more than 64"),
        (b"1" * 5000, "isn't valid JSON"),
    ],
)
def test_bad_bodies(body: bytes, message: str) -> None:
    http, _ = make(lambda _: httpx.Response(200, content=body))
    with pytest.raises(SourceError, match=message):
        http.get("/x")


def test_new_client_is_https_only_without_redirects() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        new_client("http://api.osv.dev")
    client = new_client("https://api.osv.dev")
    assert client.follow_redirects is False
    assert client.timeout.read == 15.0
    assert client.headers["User-Agent"].startswith("vuln-triage/")


def test_redirects_are_not_followed() -> None:
    http, _ = make(lambda _: httpx.Response(302, headers={"Location": "https://evil.example/"}))
    with pytest.raises(SourceError, match="answered 302"):
        http.get("/x")


def test_retry_after_date_without_a_zone_is_zero() -> None:
    # RFC 2822 "-0000" means the zone is unknown, so the wait can't be worked out
    assert _retry_after("Fri, 18 Dec 2026 10:00:00 -0000", 30.0) == 0.0


@pytest.mark.parametrize("status", [503, 403])
def test_error_messages_leave_out_the_query(status: int) -> None:
    http = JsonHttp(
        httpx.Client(base_url="https://example.org", transport=httpx.MockTransport(lambda _: httpx.Response(status))),
        "Example",
        sleep=lambda _: None,
    )
    with pytest.raises(SourceError) as error:
        http.get("/data?cve=CVE-2021-44228,CVE-2024-4577")
    assert "/data" in str(error.value)
    assert "CVE" not in str(error.value)
