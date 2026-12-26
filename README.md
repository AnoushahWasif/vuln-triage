# vuln-triage

[![CI](https://github.com/AnoushahWasif/vuln-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/AnoushahWasif/vuln-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Upload a lockfile or SBOM and get the vulnerabilities in it ranked by what to fix first: known exploitation (CISA KEV), exploit likelihood (EPSS), severity and whether a fixed version exists, with a plain-language note on each.

A scanner run on an old project easily returns hundreds of findings, and sorting them by severity puts several hundred "high" ones on top. On four old public projects, this order put the 139 findings that are on KEV or likely to be exploited first. A severity sort scatters them as far down as row 570 ([Results](#results)).

## Features

- Reads `requirements.txt`, `uv.lock`, `poetry.lock`, `package-lock.json`, CycloneDX and SPDX JSON
- Looks each package up in OSV, then adds EPSS scores and the CISA KEV list by CVE
- Four tiers: exploited now, likely, possible, no CVE; and the smallest upgrade per package that clears every fixable finding
- Packages the lockfile lists as development only sort after production ones inside each tier, and say so
- A short note per finding, from a template or from a local Ollama model. The model's note is checked for invented ids, versions and links, and replaced by the template if it fails. It never changes the order.
- CLI with table, JSON and SARIF output, build gates (`--fail-on kev`), and an offline mode backed by a SQLite cache
- A web page served by a small FastAPI app, a GitHub Action that uploads SARIF to code scanning, and a locked-down Docker Compose setup

## Stack

Python 3.12, httpx, packaging, FastAPI and uvicorn; React 19, TypeScript and Vite for the page; Ollama (qwen2.5-coder:7b) for the optional notes. pytest (100% coverage), ruff, mypy strict, Vitest, ESLint. CI also runs Gitleaks, Semgrep, Trivy on the image, and a self-test of the Action.

## Architecture

```mermaid
flowchart LR
    U[Lockfile or SBOM] --> P[parsers]
    P -->|packages| O[OSV]
    O -->|advisories, CVE ids| R[rank]
    R -->|CVE ids| E[EPSS]
    R -->|CVE ids| K[CISA KEV]
    O & E & K <--> C[(SQLite cache)]
    R -->|ranked findings| X[notes: template or local Ollama, checked]
    X --> CLI[CLI and Action: table, JSON, SARIF]
    X --> W[API and web page]
```

Only package names, versions and CVE ids leave the machine. The design, decisions and STRIDE threat model are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

Needs Python 3.12 and [uv](https://docs.astral.sh/uv/).

```
git clone https://github.com/AnoushahWasif/vuln-triage
cd vuln-triage
uv sync
uv run vuln-triage scan path/to/requirements.txt
```

It reads `requirements.txt` (pinned lines only), `uv.lock`, `poetry.lock`, `package-lock.json`, and CycloneDX or SPDX JSON. The format comes from the file name, or from the JSON for an SBOM with another name; `--input-format` overrides it, and `-` reads stdin.

A scan of jinja2 2.11.2, requests 2.25.0, urllib3 1.26.4 and Django 3.2.0 gives 64 findings, starting:

```
requirements.txt (requirements): 4 packages, 64 findings

#   Tier      Package          Advisory             EPSS   Severity  Fix
1   Likely    django 3.2.0     GHSA-p64x-8rxx-wf6q  0.74   critical  3.2.14
    EPSS 0.74, top 1%; severity critical, with a fix
    Django `Trunc()` and `Extract()` database functions vulnerable to SQL Injection
...
Upgrades
  django 3.2.0 -> 5.2.19
  jinja2 2.11.2 -> 3.1.6
  urllib3 1.26.4 -> 2.8.0
  requests 2.25.0 -> 2.33.0

Not checked
  line 5: flask is not pinned to one version
```

The first run took 26 s (about 100 OSV records); a repeat with `--offline` took under half a second.

| Option | What it does |
|---|---|
| `--format table\|json\|sarif` | Table for people, JSON for scripts, SARIF 2.1.0 for GitHub code scanning |
| `--output PATH` | Write the report to a file (UTF-8) |
| `--offline` | Use only cached data; nothing is sent |
| `--fail-on kev\|likely\|possible\|any` | Exit 1 if any finding is in that tier or a worse one |
| `--fail-on-epss P` | Exit 1 if any finding has an EPSS score of P (0 to 1) or more |
| `--cache PATH` | Where the cache lives |

Exit codes: 0 fine, 1 a gate tripped, 2 bad arguments or a file that can't be read, 3 a gate was set but the scan couldn't check everything it needs (packages with no data, unreadable advisories, no KEV list for `kev` and `likely`, no EPSS answer for `likely` and `--fail-on-epss`). An incomplete scan never passes a gate, so an offline run with an empty cache can't turn a build green.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write # only for the SARIF upload

jobs:
  vulns:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: AnoushahWasif/vuln-triage@main # pin a commit SHA in real use
        with:
          file: requirements.txt
          fail-on: kev
```

It runs the CLI from the action's own checkout with uv, uploads the SARIF to code scanning, writes the table to the job summary, and only then fails the job if the gate tripped, so a failing build still shows its alerts.

| Input | Default | |
|---|---|---|
| `file` | required | Lockfile or SBOM, relative to the repository root |
| `input-format` | from the name | Same values as `--input-format` |
| `fail-on` | never | `kev`, `likely`, `possible` or `any` |
| `fail-on-epss` | never | An EPSS score from 0 to 1 |
| `upload-sarif` | `true` | Set to `false` if the job has no `security-events: write` |
| `category` | `vuln-triage` | Tells several scans in one repository apart |

Outputs are `exit-code` (the CLI's, above) and `sarif-file`. Inputs reach the shell only as environment variables, so a crafted file name can't run commands.

## Web page

![The ranked table for jinja2 2.11.2, requests 2.19.0 and urllib3 1.24.1, with finding 2 open](docs/web-page.png)

```
cd web && npm ci && npm run build && cd ..
uv sync --extra api
uv run vuln-triage serve --web web/dist
```

Then open http://127.0.0.1:8000 and choose or drop a file. The table has the same order and columns as the CLI; an advisory id opens its details: the note, every advisory and CVE linked to OSV and NVD, EPSS, KEV and the fix.

- `serve` listens on 127.0.0.1 only. `--host` changes that with a warning, since there's no login.
- The page and the API share one origin, so there's no CORS. The page's CSP allows only its own script, styles and requests: no inline script, nothing from another site. Text from files and advisories is only ever rendered as text.
- Uploads are capped at 5 MB, and at most two scans run at once. `--offline` works here too.
- The page shows template notes. A model note takes about 30 s, so use the CLI's `--notes ollama` for those.

Or with Docker, no Python or Node needed:

```
docker compose up -d
```

The page is then at http://127.0.0.1:8000, published on this machine's loopback address only. The container runs as a non-root user with a read-only filesystem, no Linux capabilities and memory and process limits; the cache is kept in a named volume, so `docker compose down -v` removes it.

For development, `npm run dev` in `web/` runs Vite, sending `/scan` and `/health` to `vuln-triage serve` on port 8000.

## What leaves your machine

Only package names, versions and CVE ids, sent to OSV.dev and FIRST.org (EPSS). The CISA KEV list is downloaded whole, so CISA learns nothing about your project. The lockfile or SBOM itself is never sent anywhere. With the web page it goes to the `vuln-triage serve` you started, which keeps it in memory for the scan and then drops it.

Answers are cached for a day in your user cache folder (`%LOCALAPPDATA%\vuln-triage` on Windows, `$XDG_CACHE_HOME/vuln-triage` or `~/.cache/vuln-triage` elsewhere); on Linux and macOS the folder is created readable by you only. The cache lists every package and version that was looked up, so treat it like the lockfile it came from.

Everything printed from a lockfile or an advisory has control characters, line breaks and bidi overrides removed first, so a package name can't send escape sequences to your terminal.

## Results

Six public lockfiles, pinned by commit: four old releases or a training app, and two current projects as a control. Run on 20 Dec 2026; full tables in [evaluation/RESULTS.md](evaluation/RESULTS.md).

| Project | Packages | Findings | On KEV | Likely | Critical or high |
|---|---:|---:|---:|---:|---:|
| Apache Superset 2.0.0 (requirements.txt) | 101 | 156 | 1 | 8 | 53 |
| LangChain v0.0.200 (poetry.lock) | 473 | 599 | 2 | 28 | 248 |
| Bitwarden web v2023.1.0 (package-lock) | 2447 | 442 | 1 | 32 | 233 |
| OWASP NodeGoat (package-lock) | 1091 | 366 | 0 | 67 | 247 |
| OpenAI Agents SDK, current (uv.lock) | 225 | 43 | 0 | 0 | 3 |
| Playwright, current (package-lock) | 644 | 0 | 0 | 0 | 0 |

What changes compared with sorting by severity alone:

- **Fewer things at the top.** Across the four old projects, 781 findings are rated critical or high, and 139 are on KEV or likely to be exploited. Of those 781, 655 are neither, and they go below the 139.
- **Exploited bugs move up.** In LangChain, the libwebp heap overflow behind CVE-2023-4863 (via Pillow 9.5.0) is on KEV but rated high, so a severity sort puts it at row 150. A moderate Starlette bug that is also on KEV lands at row 456. Here both are in the first two rows. In Bitwarden, Electron's CVE-2023-5217 moves from row 91 to row 1.
- **The first ten rows barely overlap.** The two orders share 0 to 5 of their first ten findings.
- **Missing severity hurts a severity sort most.** In Superset, a Werkzeug advisory with no severity but EPSS in the top 6% sorts to the very last row (156) by severity. Here it is in the first nine.
- **Model notes:** qwen2.5-coder:7b on a laptop CPU wrote notes for the first 10 findings of each project with findings. 42 of 50 passed the check (84%). Five named a version that isn't in the advisory data, and three used markdown. Those eight fell back to the template note, so nothing wrong was shown.

### Development-only packages

Added on 26 Dec 2026 and measured on the same lockfiles and saved data. The tables above were made before it; the tiers and counts are the same, but the order inside a tier isn't.

| Project | Findings listed as development only | In the first 10 rows, before | After |
|---|---:|---:|---:|
| LangChain v0.0.200 | 69 of 599 | 2 | 0 |
| Bitwarden web v2023.1.0 | 352 of 442 | 10 | 7 |
| OWASP NodeGoat | 260 of 366 | 7 | 0 |

The other three have none: Superset's `requirements.txt` doesn't say, and the two current projects have no such findings. Bitwarden's first row is still Electron, listed as a dev dependency but part of its desktop app, which is why being on KEV outranks the label.

Run the evaluation again with `uv run python -m evaluation.run --notes 10`. It took 22 minutes, almost all of it the model notes.

## Limitations

- "Urgent" is this tool's own definition (on KEV, EPSS in the top 10%, or critical with a fix), so the comparison shows how different the two orders are, not that one is right. There's no ground truth for which bug an attacker will use next.
- Six projects are a small sample, chosen by me. They lean old, because old lockfiles are where findings are.
- EPSS and KEV only exist for CVEs. Findings with only a GHSA or PYSEC id go in the "No CVE" tier, sorted by severity, whatever their real risk.
- It doesn't know whether the vulnerable code is reachable.
- "Listed as development only" is what the lockfile says, not what ships. Projects that bundle their code often list shipped packages as dev dependencies: Playwright's lockfile marks 630 of 644 that way, and Bitwarden's lists Electron. So the label only changes the order inside a tier, never the tier or a `--fail-on` gate.
- Development packages are recognised in `package-lock.json`, `uv.lock`, `poetry.lock` (not the ones written by Poetry 1.5 to 1.8, which don't record it) and CycloneDX. `requirements.txt` and SPDX files get no label. Anything unclear counts as production, including a group with an unfamiliar name.
- OSV, EPSS and KEV change daily, so the same lockfile gives different numbers next week.
- `requirements.txt` lines that aren't pinned to one version are skipped and listed, not guessed.
- Model notes take about 30 s each on a CPU, so only the first 50 findings of a scan get one. The check catches made-up ids, versions and links, but not a wrong sentence that uses only real facts.

## Project structure

```
src/vuln_triage/    parsers, sources (OSV, EPSS, KEV), cache, rank, notes, CLI, API
web/                React page (Vite); built into web/dist and served by the API
tests/              pytest suite
evaluation/         pinned public lockfiles, metrics, runner and results
action.yml          the GitHub Action
Dockerfile, compose.yaml
docs/               architecture, threat model, screenshot
```

## License

MIT
