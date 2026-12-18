"""CISA Known Exploited Vulnerabilities: CVEs known to be exploited in the wild.

The catalog is one JSON file (2.0 MB, 1,861 entries on 18 Dec 2026), downloaded whole, so CISA
learns nothing about the project being scanned. A feed that can't be read entry by entry is
refused as a whole: skipping a bad entry would quietly show an exploited CVE as not exploited.
"""

from dataclasses import dataclass
from typing import Any

from vuln_triage.sources import is_date, one_line
from vuln_triage.sources.epss import CVE
from vuln_triage.sources.http import JsonHttp, SourceError

FEED = "https://www.cisa.gov"
PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_NAME = 200


@dataclass(frozen=True)
class Entry:
    cve: str
    added: str  # YYYY-MM-DD, the day CISA put it on the list
    ransomware: bool  # CISA knows it's used in ransomware campaigns
    name: str  # CISA's title for it, third-party text


@dataclass(frozen=True)
class Catalog:
    version: str
    entries: dict[str, Entry]


class Kev:
    def __init__(self, http: JsonHttp) -> None:
        self._http = http

    def catalog(self) -> Catalog:
        data = self._http.get(PATH)
        if data is None:
            raise SourceError("CISA said the KEV feed doesn't exist (404)")
        return parse_catalog(data)


def parse_catalog(data: Any) -> Catalog:
    if not isinstance(data, dict):
        raise SourceError("the KEV feed isn't a JSON object")
    version, count, items = data.get("catalogVersion"), data.get("count"), data.get("vulnerabilities")
    if not isinstance(version, str) or not isinstance(items, list):
        raise SourceError("the KEV feed has no catalog version or no list of vulnerabilities")
    if count != len(items):
        raise SourceError(f"the KEV feed says it has {count} entries but lists {len(items)}")
    entries: dict[str, Entry] = {}
    for number, item in enumerate(items, start=1):
        entry = _entry(item, number)
        known = entries.get(entry.cve)
        # Not seen in the real feed; if it happens, the earlier date and any ransomware flag win.
        if known is not None:
            entry = Entry(
                entry.cve,
                min(entry.added, known.added),
                entry.ransomware or known.ransomware,
                known.name if known.added <= entry.added else entry.name,
            )
        entries[entry.cve] = entry
    return Catalog(one_line(version, 40), entries)


def _entry(item: Any, number: int) -> Entry:
    if not isinstance(item, dict):
        raise SourceError(f"KEV entry {number} isn't an object")
    cve, added = item.get("cveID"), item.get("dateAdded")
    if not isinstance(cve, str) or not CVE.fullmatch(cve):
        raise SourceError(f"KEV entry {number} has no usable CVE id")
    if not isinstance(added, str) or not is_date(added):
        raise SourceError(f"KEV entry {number} ({cve}) has no usable date added")
    name = item.get("vulnerabilityName")
    return Entry(
        cve,
        added,
        item.get("knownRansomwareCampaignUse") == "Known",
        one_line(name, MAX_NAME) if isinstance(name, str) else "",
    )
