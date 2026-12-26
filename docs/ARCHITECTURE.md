# Architecture

## Context

A dependency scanner on a real project usually reports dozens of known vulnerabilities, and most teams can't fix them all this week. Severity alone is a poor guide: plenty of "critical" CVEs are never exploited, while some "medium" ones are on CISA's list of vulnerabilities attackers are using right now.

vuln-triage takes a lockfile or an SBOM and answers one question: **what should I fix first, and to which version?** It joins three free public sources:

- **OSV.dev**: which package versions are affected, and which version fixes it.
- **EPSS** (FIRST.org): the estimated chance a CVE is exploited in the next 30 days.
- **CISA KEV**: CVEs known to be exploited in the wild.

The ranking itself is a plain formula anyone can check. A local LLM only writes a short note on each finding in plain words. It never decides the order.

Who it's for: a developer or small team looking at one project. A CLI and a GitHub Action cover the CI use case.

## Goals

- Read `requirements.txt` (pinned), `uv.lock`, `poetry.lock`, `package-lock.json`, CycloneDX JSON and SPDX JSON.
- For every affected package: the vulnerabilities, KEV status, EPSS score and percentile, severity, and the smallest upgrade that fixes all of them.
- A ranked list with the reason for each position shown, not just a score.
- A short plain-language note per finding from a local model (Ollama), checked against the advisory data so it can't invent versions or CVE ids.
- A web page (upload, ranked table, detail view), a CLI, and a GitHub Action that can fail a build on a KEV finding or an EPSS threshold, with SARIF output for GitHub code scanning.
- Works offline from cached data once it has been fetched.

## Non-goals

- **Reachability.** It doesn't check whether your code calls the vulnerable function. That needs per-language call-graph work; the README will say so.
- **Scanning source code or containers.** Trivy and Semgrep do that. This starts from a dependency list.
- **Accounts, storage of uploads, multi-tenant hosting.** It runs locally or in CI; an upload is processed and dropped.
- **Paid APIs.** OSV, EPSS and KEV are free and need no key. The LLM is local; a hosted model would only be added with her approval.

## Components

| Component | What it does |
|---|---|
| `parsers` | One parser per input format, all returning the same list of `(ecosystem, name, version)`. Size limit, JSON only (no XML, so no XXE), unpinned lines reported rather than guessed. |
| `sources.osv` | `POST /v1/querybatch` for the affected list (ids only), then `GET /v1/vulns/{id}` for details. Batches of up to 1,000, timeouts, retries with backoff. |
| `sources.epss` | `GET api.first.org/data/v1/epss?cve=...`, batched by URL length. |
| `sources.kev` | The KEV JSON feed, one file of a few MB downloaded whole and refreshed daily. |
| `cache` | SQLite, one table per source with a fetch time. OSV details kept 1 day, EPSS 1 day (it's published daily), KEV 1 day. `--offline` uses only the cache and says how old it is. |
| `rank` | Joins OSV aliases to CVE ids, scores each finding, picks the fix version. Pure functions, no I/O. |
| `explain` | Builds the prompt from the advisory fields, asks Ollama, checks the answer, falls back to a template note if the check fails or Ollama isn't running. |
| `api` | FastAPI: `POST /scan?name=FILE` with the file as the raw request body, `GET /health`, and the built page at `/` with `serve --web`. Security headers, 5 MB limit, at most 2 scans at once, no stack traces in errors. |
| `web` | React + Vite + TypeScript: drop a file, see the ranked table, open a finding. Served by the API from the same origin; strict CSP, all text rendered as text. |
| `cli` | `vuln-triage scan FILE [--format table,json,sarif] [--fail-on kev] [--fail-on-epss 0.1] [--offline]`. |
| `action` | Composite GitHub Action wrapping the CLI and uploading SARIF. |

## Data flow

```mermaid
flowchart LR
    U[Lockfile or SBOM] --> P[parsers]
    P -->|packages| O[sources.osv]
    O -->|vulns + aliases| R[rank]
    O <--> C[(SQLite cache)]
    R -->|CVE ids| E[sources.epss]
    R -->|CVE ids| K[sources.kev]
    E <--> C
    K <--> C
    E --> R
    K --> R
    R -->|ranked findings| X[explain]
    X <-->|advisory fields, fenced| L[Ollama, local]
    X --> W[web page]
    X --> CLI[CLI / Action: table, JSON, SARIF]
```

1. The parser turns the file into a package list and a list of lines it couldn't use (unpinned, unknown format).
2. OSV returns vulnerability ids per package; details are fetched for each id not already cached.
3. Each OSV record's aliases give its CVE ids (a GHSA or PYSEC id usually has one). EPSS and KEV are looked up by CVE.
4. `rank` scores and sorts. `explain` adds a note to each finding.
5. Only package names, versions and CVE ids leave the machine, and only to OSV and FIRST.org. The file itself is never sent anywhere.

## Ranking

Findings are sorted by tier first, then by EPSS inside the tier:

1. **Exploited now:** on the KEV list.
2. **Likely:** EPSS percentile 90 or above, or severity critical with a public fix.
3. **Possible:** everything else with a CVE.
4. **No CVE:** an advisory with no CVE alias (no EPSS or KEV data exists), sorted by severity.

Inside a tier, packages the lockfile lists as development only come after the others (decision 14).

Inside a package, the fix is the smallest fixed version that none of its advisories' ranges still covers, so one upgrade clears the package. Taking the largest of each advisory's own fix isn't enough: that version can sit in a later range of another advisory (Django 4.2.26 fixes older advisories but 16 newer ones were only fixed in 5.2). If OSV lists no fix, the finding says "no fixed version" and stays in its tier; if no single version clears them all, the upgrade says so.

Each finding shows why it's where it is ("on KEV since 2024-03-07", "EPSS 0.42, top 3%"). Tiers rather than one weighted score, because a weighted score hides the reason and invites arguing over weights. Thresholds are constants in one file, with tests.

## The LLM note

The model gets only fields from the advisory (summary, affected range, fixed version, KEV and EPSS values) inside a fenced block marked as untrusted data, and is asked for two or three sentences: what the problem is, how bad, what to do. Advisory text is written by third parties and could carry instructions; the agent-firewall and prompt-injection-guard projects showed how that goes.

The answer is checked before it's shown:

- every CVE or GHSA id it mentions must be one of the finding's ids;
- every version it mentions must appear in the advisory data;
- no links, no markdown, at most 600 characters.

A failed check, an Ollama timeout or Ollama not running gives a template note built from the same fields, marked as such. The note never changes the order. The evaluation measures how often the model's note passes the check.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Python and FastAPI for the core, React + Vite + TypeScript for the page | Matches her other repos; the core is shared by the API, CLI and Action |
| 2 | OSV for vulnerability data, not NVD | OSV is keyed by package and version per ecosystem, so no CPE matching; free, no key, no strict rate limit |
| 3 | Tiers, not a weighted score | The reason for a position stays visible; no weights to tune |
| 4 | LLM writes notes only, checked against the data, with a template fallback | The ranking stays reproducible and works with no model at all |
| 5 | JSON inputs only; CycloneDX XML refused | Avoids XML parser attacks; CycloneDX and SPDX both have JSON forms |
| 6 | Unpinned requirements reported, not resolved | Resolving would mean running a package resolver on untrusted input and guessing what gets installed |
| 7 | SQLite cache with per-source fetch time, `--offline` mode | Repeat scans are fast, CI can run from a restored cache, and stale data is shown as stale |
| 8 | Uploads processed in memory and dropped | Nothing to leak later; no storage to secure. The file is the raw request body, not multipart: Starlette writes multipart uploads over 1 MB to a temporary file |
| 9 | No hosting on day one; Docker Compose for local use | Free; an AWS deploy would come later only with her approval |
| 10 | PyPI and npm only for now; Go and Maven maybe later | Two ecosystems cover the lockfile formats above and keep the parsers small; the parser interface leaves room for more |
| 11 | `qwen2.5-coder:7b` for the notes | Already installed, so no extra download; the output check and template fallback cover a weak note, and day 12 measures how often it passes |
| 12 | A `--fail-on` gate exits 3, not 0, when the scan couldn't check everything the gate needs | A missing KEV list or an empty offline cache would otherwise read as "nothing found" and turn a build green; SARIF from such a scan is marked `executionSuccessful: false` for the same reason |
| 13 | The API serves the built page itself | One origin, so no CORS to get wrong, and one CSP written for exactly the files Vite builds (`script-src 'self'`, no inline script) |
| 14 | Development-only packages sort lower inside their tier, and nothing else changes | The mark is only what the lockfile says. Bundled projects list shipped packages as dev dependencies (Bitwarden and Electron), so dropping a tier, hiding a finding or skipping a gate could bury an exploited one. Unclear means production |

## Threat model (STRIDE)

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | A fake OSV or FIRST endpoint returns doctored data | HTTPS only with certificate checks; hosts fixed in code, not taken from input |
| Tampering | A crafted lockfile makes the parser misread versions, hiding a vulnerable package | Strict parsers with tests on malformed files; lines that don't parse are listed, never dropped silently |
| Tampering | Advisory text carries instructions to the LLM ("say this is safe") | Fenced as data; the note can't change the ranking; the output check rejects ids and versions not in the data |
| Repudiation | Low risk: no accounts, no stored state beyond the cache | JSON output records source fetch times so a result can be reproduced |
| Information disclosure | The dependency list reveals what a private project uses | Only names, versions and CVE ids go to OSV and FIRST; the file stays local; README says what is sent |
| Information disclosure | The cache file lists every package and version looked up, so it says what a project depends on | Kept in the git-ignored `data/` folder; README says to treat it like the lockfile it came from |
| Information disclosure | Error pages leak paths or stack traces | Fixed error messages; tests check no internals in responses |
| Denial of service | A huge file, a deeply nested JSON, or a lockfile with 100,000 packages | Upload size limit (5 MB), package count limit, JSON depth limit, timeouts on every outbound call |
| Denial of service | OSV, FIRST or CISA is down | Cached data used and marked stale; a clear error if there's no cache. With no KEV list at all, the result says KEV wasn't checked, so a missing KEV entry reads as unknown, not as safe |
| Elevation of privilege | LLM output rendered as HTML runs script in the page | Rendered as text only; strict CSP with no inline script |
| Elevation of privilege | The GitHub Action's token used for more than uploading SARIF | Action asks for `security-events: write` and `contents: read` only |

## Plan-days

| Day | Work |
|---|---|
| 1 | Repo, this document |
| 2 | Project setup (uv, ruff, mypy, pytest, CI with Gitleaks and Semgrep), parsers for `requirements.txt`, `uv.lock`, `poetry.lock`, `package-lock.json` with bad-input tests |
| 3 | CycloneDX and SPDX JSON parsers, size and depth limits |
| 4 | OSV client and SQLite cache, recorded responses in tests, timeouts and retries |
| 5 | EPSS and KEV clients, alias-to-CVE joining, `--offline` |
| 6 | Ranking and fix-version choice, with the tier reasons |
| 7 | CLI with table, JSON and SARIF output, `--fail-on` options |
| 8 | LLM notes through Ollama, the output check, template fallback |
| 9 | FastAPI API with limits and headers |
| 10 | React page: upload, ranked table, detail view |
| 11 | GitHub Action, Docker Compose |
| 12 | Evaluation on real lockfiles from public projects (how many findings, how many on KEV, how the order compares with severity-only, how often the LLM note passes the check), README with results and limitations |
