# Evaluation results

Run on 2026-12-20 with vuln-triage 0.1.0. OSV, EPSS and KEV change daily, so a later run gives different numbers.

| Project | Kind | Packages | Findings | KEV | Likely | Critical or high | Urgent, by severity at row |
|---|---|---:|---:|---:|---:|---:|---:|
| Apache Superset 2.0.0 | old release (2022) | 101 | 156 | 1 | 8 | 53 | 9 → 156 |
| LangChain v0.0.200 | old release (2023) | 473 | 599 | 2 | 28 | 248 | 30 → 570 |
| Bitwarden web v2023.1.0 | old release (2023) | 2447 | 442 | 1 | 32 | 233 | 33 → 212 |
| OWASP NodeGoat | training app, vulnerable on purpose | 1091 | 366 | 0 | 67 | 247 | 67 → 329 |
| OpenAI Agents SDK | current (Dec 2026) | 225 | 43 | 0 | 0 | 3 | none urgent |
| Playwright | current (Dec 2026) | 644 | 0 | 0 | 0 | 0 | none urgent |

*Urgent* means on CISA KEV or likely to be exploited (EPSS in the top 10%, or critical with a fix). "3 → 40" means the 3 urgent findings fill the first 3 rows here, and sorting by severity alone shows the last of them at row 40 (ties broken by package name).

| Project | KEV findings at severity row | Shared in first 10 | Critical or high, not urgent | Urgent, not critical or high |
|---|---|---:|---:|---:|
| Apache Superset 2.0.0 | 1 | 5 | 47 | 3 |
| LangChain v0.0.200 | 150, 456 | 1 | 221 | 3 |
| Bitwarden web v2023.1.0 | 91 | 0 | 200 | 0 |
| OWASP NodeGoat | none | 0 | 187 | 7 |
| OpenAI Agents SDK | none | 3 | 3 | 0 |
| Playwright | none | 0 | 0 | 0 |

## Model notes (qwen2.5-coder:7b)

42 of 50 notes passed the check (84%). The rest were replaced by the template note:

- names a version that isn't in the advisory data: 5
- contains markdown or markup: 3
