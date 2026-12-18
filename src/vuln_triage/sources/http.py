"""JSON over HTTPS with timeouts, retries and a size cap, shared by the OSV, EPSS and KEV clients.

Hosts are fixed by each client, never taken from input (ARCHITECTURE, Spoofing row). Every error
message is safe to show: it names the host and the problem, never a response body.
"""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from importlib.metadata import version
from typing import Any

import httpx

from vuln_triage.parsers import MAX_DEPTH, json_depth

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})


class SourceError(Exception):
    """A source couldn't be reached or sent something unusable. The message is safe to show."""


@dataclass(frozen=True)
class Policy:
    attempts: int = 4
    backoff: float = 0.5  # seconds before the 2nd attempt, doubling after that
    max_wait: float = 30.0  # cap on any one wait, including a server's Retry-After
    max_bytes: int = 10 * 1024 * 1024


def new_client(base_url: str) -> httpx.Client:
    if not base_url.startswith("https://"):
        raise ValueError("sources are HTTPS only")
    return httpx.Client(
        base_url=base_url,
        timeout=httpx.Timeout(15.0, connect=5.0),
        follow_redirects=False,
        headers={"User-Agent": f"vuln-triage/{version('vuln-triage')}"},
    )


class JsonHttp:
    def __init__(
        self,
        client: httpx.Client,
        name: str,
        policy: Policy | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._name = name
        self._policy = policy or Policy()
        self._sleep = sleep

    def get(self, path: str) -> Any | None:
        """The JSON body, or None for a 404."""
        return self._request("GET", path, None)

    def post(self, path: str, body: Any) -> Any:
        result = self._request("POST", path, body)
        if result is None:
            raise SourceError(f"{self._name} said {_shown(path)} doesn't exist (404)")
        return result

    def _request(self, method: str, path: str, body: Any) -> Any | None:
        policy = self._policy
        for attempt in range(1, policy.attempts + 1):
            wait = min(policy.backoff * 2 ** (attempt - 1), policy.max_wait)
            try:
                with self._client.stream(method, path, json=body) as response:
                    status = response.status_code
                    if status == 200:
                        return self._parse(self._read(response))
                    if status == 404:
                        return None
                    if status not in RETRY_STATUS:
                        raise SourceError(f"{self._name} answered {status} for {_shown(path)}")
                    problem = f"answered {status}"
                    wait = max(wait, _retry_after(response.headers.get("Retry-After"), policy.max_wait))
            except httpx.TimeoutException:
                problem = "timed out"
            except httpx.TransportError:
                problem = "couldn't be reached"
            if attempt < policy.attempts:
                self._sleep(wait)
        raise SourceError(f"{self._name} {problem} for {_shown(path)}, {policy.attempts} attempts")

    def _read(self, response: httpx.Response) -> bytes:
        limit = self._policy.max_bytes
        declared = response.headers.get("Content-Length", "")
        if declared.isdigit() and int(declared) > limit:
            raise SourceError(f"{self._name} sent more than {limit:,} bytes")
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > limit:
                raise SourceError(f"{self._name} sent more than {limit:,} bytes")
            chunks.append(chunk)
        return b"".join(chunks)

    def _parse(self, data: bytes) -> Any:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise SourceError(f"{self._name} sent a body that isn't UTF-8") from None
        if json_depth(text) > MAX_DEPTH:
            raise SourceError(f"{self._name} sent JSON nested more than {MAX_DEPTH} levels deep")
        try:
            return json.loads(text)
        except ValueError:
            # JSONDecodeError, and Python's limit on very long integers
            raise SourceError(f"{self._name} sent a body that isn't valid JSON") from None


def _shown(path: str) -> str:
    """The path without its query: an EPSS query string holds up to 100 CVE ids."""
    return path.split("?", 1)[0]


def _retry_after(value: str | None, cap: float) -> float:
    """Seconds from a Retry-After header (seconds or an HTTP date), or 0 if missing or unreadable."""
    if not value:
        return 0.0
    value = value.strip()
    if value.isdigit():
        return min(float(value), cap)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return 0.0
    if when.tzinfo is None:
        return 0.0
    return min(max(when.timestamp() - time.time(), 0.0), cap)
