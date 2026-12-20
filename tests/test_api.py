import logging

import pytest
from fastapi.testclient import TestClient

from vuln_triage.api import HEADERS, create_app


@pytest.fixture
def client() -> TestClient:
    app = create_app()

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


def test_a_validation_error_doesnt_echo_the_input() -> None:
    app = create_app()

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


def test_docs_can_be_turned_on_for_development() -> None:
    client = TestClient(create_app(docs=True))
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").json()["info"]["title"] == "vuln-triage"
    assert "Content-Security-Policy" not in client.get("/docs").headers
    assert client.get("/health").headers["Content-Security-Policy"] == HEADERS["Content-Security-Policy"]
