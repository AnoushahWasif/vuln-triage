import asyncio
import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_scan import REQUIREMENTS, World

from vuln_triage.api import HEADERS, MAX_SCANS, PAGE_CSP, create_app, shown_name
from vuln_triage.parsers import MAX_BYTES
from vuln_triage.scan import Sources


@pytest.fixture
def cache(tmp_path: Path) -> Path:
    return tmp_path / "cache.sqlite3"


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def scanner(cache: Path, world: World) -> TestClient:
    @contextmanager
    def sources() -> Iterator[Sources]:
        yield world.sources()

    return TestClient(create_app(cache, sources), raise_server_exceptions=False)


@pytest.fixture
def client(cache: Path) -> TestClient:
    app = create_app(cache, None)

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret path C:\\Users\\someone\\cache.sqlite3")

    return TestClient(app, raise_server_exceptions=False)


def has_headers(response_headers: object) -> bool:
    return all(response_headers.get(k) == v for k, v in HEADERS.items())  # type: ignore[attr-defined]


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert has_headers(response.headers)


def test_unknown_path_is_a_plain_404_with_the_headers(client: TestClient) -> None:
    response = client.get("/nope/<script>")
    assert response.status_code == 404
    assert response.json() == {"error": "not found"}
    assert "script" not in response.text
    assert has_headers(response.headers)


def test_wrong_method(client: TestClient) -> None:
    response = client.post("/health")
    assert response.status_code == 405
    assert response.json() == {"error": "method not allowed"}
    assert has_headers(response.headers)


def test_an_unhandled_error_hides_its_details(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.ERROR, logger="vuln_triage.api"):
        response = client.get("/boom")
    assert response.status_code == 500
    assert response.json() == {"error": "internal server error"}
    assert "secret" not in response.text
    assert has_headers(response.headers)
    # The details go to the server log instead.
    assert "secret path" in caplog.text


def test_a_validation_error_doesnt_echo_the_input(cache: Path) -> None:
    app = create_app(cache, None)

    @app.get("/count")
    async def count(n: int) -> dict[str, int]:
        return {"n": n}

    response = TestClient(app).get("/count", params={"n": "<img src=x>"})
    assert response.status_code == 422
    assert response.json() == {"error": "the request isn't in the expected shape"}
    assert "img" not in response.text
    assert has_headers(response.headers)


def test_docs_are_off_by_default(client: TestClient) -> None:
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/redoc").status_code == 404


def test_docs_can_be_turned_on_for_development(cache: Path) -> None:
    client = TestClient(create_app(cache, None, docs=True))
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").json()["info"]["title"] == "vuln-triage"
    assert "Content-Security-Policy" not in client.get("/docs").headers
    assert client.get("/health").headers["Content-Security-Policy"] == HEADERS["Content-Security-Policy"]


def test_scan_returns_the_cli_json_with_template_notes(scanner: TestClient) -> None:
    response = scanner.post("/scan", params={"name": "requirements.txt"}, content=REQUIREMENTS)
    assert response.status_code == 200
    data = response.json()
    assert data["input"] == {"file": "requirements.txt", "format": "requirements", "packages": 3}
    assert data["findings"][0]["id"] == "GHSA-kevd-emo0-0001"
    assert {f["note"]["source"] for f in data["findings"]} == {"template"}
    assert data["offline"] is False
    assert has_headers(response.headers)


def test_the_format_can_be_named(scanner: TestClient) -> None:
    response = scanner.post("/scan", params={"name": "deps.lst", "format": "requirements"}, content=REQUIREMENTS)
    assert response.json()["input"]["format"] == "requirements"


def test_offline_scans_read_only_the_cache(client: TestClient) -> None:
    response = client.post("/scan", params={"name": "requirements.txt"}, content=REQUIREMENTS)
    assert response.status_code == 200
    assert response.json()["offline"] is True


@pytest.mark.parametrize(
    ("params", "body", "status", "message"),
    [
        ({"name": "requirements.txt"}, b"", 400, "the request body is empty; send the file's contents"),
        ({"name": "notes.md"}, b"hello", 400, "Can't tell what kind of file this is."),
        ({"name": "x.txt", "format": "pdf"}, b"a==1", 400, "unknown format; use one of requirements"),
        ({"name": "package-lock.json"}, b"{not json", 400, "Not valid JSON (line 1)"),
        ({"name": "bom.cdx.xml"}, b"<bom/>", 400, "CycloneDX XML is not supported, only JSON"),
        ({}, b"a==1", 422, "the request isn't in the expected shape"),
        ({"name": "x" * 256}, b"a==1", 422, "the request isn't in the expected shape"),
    ],
)
def test_bad_requests(client: TestClient, params: dict[str, str], body: bytes, status: int, message: str) -> None:
    response = client.post("/scan", params=params, content=body)
    assert response.status_code == status
    assert response.json()["error"].startswith(message)
    assert has_headers(response.headers)


def test_a_file_over_the_limit_is_refused_while_reading(client: TestClient) -> None:
    def chunks() -> Iterator[bytes]:
        # No Content-Length: the size is only known by counting.
        for _ in range(6):
            yield b"#" * (1024 * 1024)

    response = client.post("/scan", params={"name": "requirements.txt"}, content=chunks())
    assert response.status_code == 413
    assert response.json() == {"error": "the file is over 5 MB"}


def test_a_declared_length_over_the_limit_is_refused_before_reading(client: TestClient) -> None:
    response = client.post(
        "/scan",
        params={"name": "requirements.txt"},
        content=b"a==1",
        headers={"Content-Length": str(MAX_BYTES + 1)},
    )
    assert response.status_code == 413


def test_a_file_exactly_at_the_limit_is_read(client: TestClient) -> None:
    body = b"a==1\n" + b"#" * (MAX_BYTES - 5)
    response = client.post("/scan", params={"name": "requirements.txt"}, content=body)
    assert response.status_code == 200


def test_too_many_scans_at_once(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(asyncio.Semaphore, "locked", lambda self: True)
    response = client.post("/scan", params={"name": "requirements.txt"}, content=b"a==1")
    assert response.status_code == 429
    assert response.json() == {"error": "too many scans running; try again in a minute"}
    assert MAX_SCANS == 2


def test_a_broken_cache_is_a_503_without_details(tmp_path: Path) -> None:
    bad = tmp_path / "cache.sqlite3"
    bad.write_bytes(b"this is not a database")
    client = TestClient(create_app(bad, None))
    response = client.post("/scan", params={"name": "requirements.txt"}, content=b"a==1")
    assert response.status_code == 503
    assert response.json() == {"error": "the cache can't be used right now"}
    assert "sqlite" not in response.text.lower()


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("requirements.txt", "requirements.txt"),
        ("C:\\Users\\someone\\project\\uv.lock", "uv.lock"),
        ("/home/someone/project/package-lock.json", "package-lock.json"),
        ("evil\x1b[31m.txt", "evil [31m.txt"),
        ("../", "upload"),
    ],
)
def test_only_the_cleaned_base_name_is_shown(name: str, shown: str) -> None:
    assert shown_name(name) == shown


def test_the_report_uses_the_cleaned_name(client: TestClient) -> None:
    response = client.post("/scan", params={"name": "C:\\secret\\path\\requirements.txt"}, content=b"a==1")
    assert json.loads(response.text)["input"]["file"] == "requirements.txt"
    assert "secret" not in response.text


@pytest.fixture
def page(tmp_path: Path, cache: Path) -> TestClient:
    web = tmp_path / "dist"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<!doctype html><title>vuln-triage</title>", newline="\n")
    (web / "assets" / "index-abc.js").write_text("console.log(1)", newline="\n")
    # A file with an API route's name: the route must still win.
    (web / "health").write_text("not the health check", newline="\n")
    (tmp_path / "secret.txt").write_text("outside the page folder", newline="\n")
    return TestClient(create_app(cache, None, web=web), raise_server_exceptions=False)


def page_headers(response_headers: object) -> bool:
    expected = {**HEADERS, "Content-Security-Policy": PAGE_CSP}
    return all(response_headers.get(k) == v for k, v in expected.items())  # type: ignore[attr-defined]


def test_the_page_is_served_at_the_root_with_its_csp(page: TestClient) -> None:
    response = page.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "<title>vuln-triage</title>" in response.text
    assert page_headers(response.headers)


def test_the_page_csp_allows_only_this_origin_and_no_inline_code() -> None:
    rules = dict(rule.strip().split(" ", 1) for rule in PAGE_CSP.split(";"))
    assert rules["default-src"] == "'none'"
    for name in ("script-src", "style-src", "img-src", "connect-src"):
        assert rules[name] == "'self'"
    assert rules["frame-ancestors"] == rules["base-uri"] == rules["form-action"] == "'none'"
    assert "unsafe-inline" not in PAGE_CSP
    assert "unsafe-eval" not in PAGE_CSP


def test_page_assets_are_served(page: TestClient) -> None:
    response = page.get("/assets/index-abc.js")
    assert response.status_code == 200
    assert response.text == "console.log(1)"
    assert page_headers(response.headers)


def test_api_routes_win_over_page_files_and_keep_the_api_csp(page: TestClient) -> None:
    health = page.get("/health")
    assert health.json() == {"status": "ok"}
    assert has_headers(health.headers)
    scan = page.post("/scan", params={"name": "requirements.txt"}, content=REQUIREMENTS)
    assert scan.status_code == 200
    assert has_headers(scan.headers)


def test_a_missing_page_file_is_the_plain_json_404(page: TestClient) -> None:
    response = page.get("/assets/nope.js")
    assert response.status_code == 404
    assert response.json() == {"error": "not found"}


@pytest.mark.parametrize("path", ["/../secret.txt", "/%2e%2e/secret.txt", "/assets/..%2f..%2fsecret.txt"])
def test_files_outside_the_page_folder_cant_be_reached(page: TestClient, path: str) -> None:
    response = page.get(path)
    assert response.status_code == 404
    assert "outside the page folder" not in response.text


def test_only_get_works_on_page_paths(page: TestClient) -> None:
    response = page.post("/")
    assert response.status_code == 405
    assert response.json() == {"error": "method not allowed"}


def test_without_a_page_the_root_is_a_404(client: TestClient) -> None:
    assert client.get("/").status_code == 404
