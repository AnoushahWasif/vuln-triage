"""The HTTP API behind the web page: GET /health now, POST /scan next (ARCHITECTURE, api).

Every response carries the security headers, and every error is a fixed JSON message: no stack
trace, file path or piece of the request goes back to the caller (Information disclosure row).
"""

import logging
from collections.abc import Awaitable, Callable
from http import HTTPStatus

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

log = logging.getLogger(__name__)

HEADERS = {
    # The API only ever returns JSON, so nothing in a response may load or run anything.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def error(status: int, message: str | None = None) -> JSONResponse:
    return JSONResponse({"error": message or HTTPStatus(status).phrase.lower()}, status_code=status)


def create_app(docs: bool = False) -> FastAPI:
    """docs=True turns on /docs and /openapi.json, for local development only."""
    app = FastAPI(
        title="vuln-triage",
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )

    @app.middleware("http")
    async def headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        try:
            response = await call_next(request)
        except Exception:
            # Caught here rather than by an exception handler, so a 500 gets the headers too.
            log.exception("unhandled error on %s %s", request.method, request.url.path)
            response = error(500)
        response.headers.update(HEADERS)
        if docs and request.url.path == "/docs":
            # Swagger UI loads its script and styles from a CDN; this page exists only in development.
            del response.headers["Content-Security-Policy"]
        return response

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        # exc.detail can hold text from the request, so only the status is used.
        return error(exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, __: RequestValidationError) -> JSONResponse:
        # FastAPI's default body echoes the input back; this one doesn't.
        return error(422, "the request isn't in the expected shape")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
