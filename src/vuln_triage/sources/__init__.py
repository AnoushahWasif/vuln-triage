"""Clients for the public data sources: OSV, EPSS and KEV."""

import re

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def one_line(text: str, limit: int) -> str:
    """First line of third-party text, without control characters (terminal escapes), capped.

    It's still untrusted text wherever it's shown or sent.
    """
    lines = text.strip().splitlines()
    line = _CONTROL.sub(" ", lines[0]).strip() if lines else ""
    return line if len(line) <= limit else line[: limit - 1] + "…"
