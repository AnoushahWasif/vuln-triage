"""The HTTP API behind the web page: GET /health and POST /scan (ARCHITECTURE, api), and the built
page itself when one is given, so the page and the API share an origin and need no CORS.

Every response carries the security headers, and every error is a fixed JSON message: no stack
trace, file path or piece of the request goes back to the caller (Information disclosure row).

The file to scan is the raw request body, read into memory and dropped after the scan. Multipart
isn't used because Starlette spools uploads over 1 MB to a temporary file on disk (decision 8).
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from contextlib import AbstractContextManager, ExitStack
from dataclasses import replace
from http import HTTPStatus
from pathlib import Path, PurePath
from typing import Any

from fastapi import FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.staticfiles import StaticFiles

from vuln_triage.cache import Cache, CacheError
from vuln_triage.explain import explain
from vuln_triage.output import printable, to_json
from vuln_triage.parsers import MAX_BYTES, ParseError
from vuln_triage.scan import PARSERS, Sources, open_sources, scan

log = logging.getLogger(__name__)

HEADERS = {
    # The API only ever returns JSON, so nothing in a response may load or run anything.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# The built page: its own script, styles and icon, and fetch() back to this server. No inline code
# (Vite emits none), so text from an advisory can't run even if it ever reached the DOM as HTML.
PAGE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
API_PATHS = ("/health", "/scan")


def error(status: int, message: str | None = None) -> JSONResponse:
    return JSONResponse({"error": message or HTTPStatus(status).phrase.lower()}, status_code=status)


MAX_SCANS = 2  # at once; each one can make hundreds of OSV requests
TOO_BIG = f"the file is over {MAX_BYTES // (1024 * 1024)} MB"

SourcesFactory = Callable[[], AbstractContextManager[Sources]]


def shown_name(name: str) -> str:
    """Only the base name goes into the report, cleaned: the rest of a path says nothing useful."""
    base = printable(PurePath(name.replace("\\", "/")).name, 100)
    return base if base not in ("", ".", "..") else "upload"


async def _body(request: Request) -> bytes | JSONResponse:
    """The whole body, or the error to send. Never more than MAX_BYTES is held."""
    length = request.headers.get("content-length", "")
    if length.isdigit() and int(length) > MAX_BYTES:
        return error(413, TOO_BIG)
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_BYTES:
            return error(413, TOO_BIG)
    if not data:
        return error(400, "the request body is empty; send the file's contents")
    return bytes(data)


def create_app(
    cache_path: Path, sources: SourcesFactory | None = open_sources, docs: bool = False, web: Path | None = None
) -> FastAPI:
    """sources=None makes every scan offline. docs=True turns on /docs and /openapi.json, for development.
    web is the built page (web/dist), served at /."""
    running = asyncio.Semaphore(MAX_SCANS)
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
        if web is not None and request.url.path not in API_PATHS:
            response.headers["Content-Security-Policy"] = PAGE_CSP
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

    @app.post("/scan", response_model=None)
    async def scan_file(
        request: Request,
        name: str = Query(min_length=1, max_length=255),
        format: str | None = Query(default=None, max_length=20),
    ) -> JSONResponse | dict[str, Any]:
        if format is not None and format not in PARSERS:
            return error(400, f"unknown format; use one of {', '.join(PARSERS)}")
        data = await _body(request)
        if isinstance(data, JSONResponse):
            return data
        if running.locked():
            return error(429, "too many scans running; try again in a minute")
        async with running:
            try:
                return await run_in_threadpool(_scan, shown_name(name), data, format)
            except ParseError as e:
                return error(400, str(e))
            except CacheError:
                log.exception("cache error")
                return error(503, "the cache can't be used right now")

    def _scan(name: str, data: bytes, input_format: str | None) -> dict[str, Any]:
        # Opened in the worker thread: an SQLite connection stays in the thread that made it.
        with ExitStack() as stack:
            cache = stack.enter_context(Cache(cache_path))
            found = stack.enter_context(sources()) if sources is not None else None
            report = scan(name, data, cache, found, input_format)
        # Template notes only: a model note takes about 30 s, too slow for a request.
        return to_json(replace(report, notes=tuple(explain(report.ranking.findings, None))))

    if web is not None:
        # Mounted last, so the routes above always win over a file of the same name.
        app.mount("/", StaticFiles(directory=web, html=True), name="web")
    return app
