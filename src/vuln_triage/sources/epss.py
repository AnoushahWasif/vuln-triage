"""FIRST.org EPSS: the estimated chance that a CVE is exploited in the next 30 days.

GET /data/v1/epss?cve=A,B,C answers for up to 100 CVEs at once (its page size). A CVE that FIRST
has no score for is left out of the answer; that is normal for new or rejected CVEs, not an error.
"""

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from vuln_triage.sources import is_date
from vuln_triage.sources.http import JsonHttp, SourceError

API = "https://api.first.org"
PATH = "/data/v1/epss"
# The API's default page size. Asking for more per request would need paging.
BATCH = 100
# CVE-2024-1234 up to CVE-2026-152070 and beyond. Checked before an id goes into a URL.
CVE = re.compile(r"CVE-\d{4}-\d{4,19}")


@dataclass(frozen=True)
class Score:
    cve: str
    epss: float  # probability, 0 to 1
    percentile: float  # share of all scored CVEs with a lower score, 0 to 1
    date: str  # the day the model scored it, YYYY-MM-DD


class Epss:
    def __init__(self, http: JsonHttp) -> None:
        self._http = http

    def scores(self, cves: Iterable[str]) -> dict[str, Score]:
        """Scores for the CVEs FIRST knows. Raises ValueError for anything that isn't a CVE id."""
        unique = list(dict.fromkeys(cves))
        for cve in unique:
            if not CVE.fullmatch(cve):
                raise ValueError(f"not a CVE id: {cve!r}")
        found: dict[str, Score] = {}
        for start in range(0, len(unique), BATCH):
            chunk = unique[start : start + BATCH]
            found.update(self._batch(chunk))
        return found

    def _batch(self, chunk: list[str]) -> dict[str, Score]:
        answer = self._http.get(f"{PATH}?cve={','.join(chunk)}")
        if answer is None:
            raise SourceError(f"FIRST said {PATH} doesn't exist (404)")
        rows = answer.get("data") if isinstance(answer, dict) else None
        total = answer.get("total") if isinstance(answer, dict) else None
        if not isinstance(rows, list):
            raise SourceError("FIRST sent an EPSS answer without a data list")
        if isinstance(total, int) and total > len(rows):
            raise SourceError("FIRST sent only part of the EPSS answer")
        asked = set(chunk)
        found: dict[str, Score] = {}
        for row in rows:
            score = _score(row)
            if score.cve not in asked:
                raise SourceError("FIRST sent a score for a CVE that wasn't asked for")
            if score.cve in found:
                raise SourceError(f"FIRST sent two scores for {score.cve}")
            found[score.cve] = score
        return found


def _score(row: Any) -> Score:
    if not isinstance(row, dict) or not isinstance(row.get("cve"), str):
        raise SourceError("FIRST sent an EPSS row without a CVE id")
    cve = row["cve"]
    day = row.get("date")
    if not isinstance(day, str) or not is_date(day):
        raise SourceError(f"FIRST sent no usable date for {cve}")
    return Score(cve, _fraction(row.get("epss"), cve), _fraction(row.get("percentile"), cve), day)


def _fraction(value: Any, cve: str) -> float:
    """The API sends numbers as strings ("0.029740000"); plain numbers are taken too."""
    number: float | None = None
    if isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            number = None
    elif isinstance(value, int | float) and not isinstance(value, bool):
        number = float(value)
    if number is None or not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise SourceError(f"FIRST sent an EPSS value for {cve} that isn't a number from 0 to 1")
    return number
