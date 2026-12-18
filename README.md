# vuln-triage

Upload a lockfile or SBOM and get the vulnerabilities in it ranked by what to fix first: known exploitation (CISA KEV), exploit likelihood (EPSS), severity and whether a fixed version exists, with a plain-language note on each.

Work in progress. The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## What leaves your machine

Only package names, versions and CVE ids, sent to OSV.dev and FIRST.org (EPSS). The CISA KEV list is downloaded whole, so CISA learns nothing about your project. The lockfile or SBOM itself is never sent anywhere.

Answers are cached in `data/cache.sqlite3`, which git ignores. The cache lists every package and version that was looked up, so treat it like the lockfile it came from.

## License

MIT
