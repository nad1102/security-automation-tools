# Security Automation Tools

Two small CLI tools used during triage on lab data: IP enrichment and a
rule-aware event timeline builder. The main versions run on Python 3.12 with
only the standard library (`tests/test_tools.py`), and PowerShell fallbacks
are included for Windows hosts without Python.

## Tools

| Tool | Path | What it does |
|---|---|---|
| Enrichment | `tools/enrichment/enrich.py` | Batch IP lookup via `ip-api.com` in chunks of 100. Writes Markdown or RFC-4180 CSV (`csv.writer`). Skips private, loopback, link-local, and RFC 5737 TEST-NET IPs before any HTTP call. |
| Enrichment fallback | `tools/enrichment/enrich-inline.ps1` | PowerShell version with the same local filtering, 100-IP batching, and single-IP `@(...)` array wrapping. |
| Timeline | `tools/timeline/timeline.py` | Rule-aware trigger context (`R1`/`R1b`/`R2`/`R2a`/`R3`/`R4`/`R5`/`R6`/`R6b`/`R7`), total span, and gaps `>= --gap`. |
| Timeline fallback | `tools/timeline/timeline-fallback.ps1` | PowerShell version with matching rule trigger logic. |
| Unit tests | `tests/test_tools.py` | Offline `unittest` suite for IP classification, pre-API filtering, 100-IP batching, CSV quoting, and rule trigger matching. |
| Sample CSV | `tools/timeline/sample-events.csv` | 100-event sample export. |

## Quick usage

```
python tools/enrichment/enrich.py 203.0.113.10 8.8.8.8 --format md
python tools/timeline/timeline.py tools/timeline/sample-events.csv --rule R2 --alert-id R2-sample --gap 60 --stats --out timeline.md
python tests/test_tools.py -v
```

## Why I built them

During triage I kept repeating two steps: checking country/ISP/proxy/hosting
for source IPs without sending internal ranges to a public API, and turning a
CSV export around an alert into a short timeline with gap notes. Both scripts
stick to reproducible local output and flag reserved addresses clearly instead
of guessing geolocation.

## Test runs

**Enrichment (W3-19-01):** 54 unique IPs from `signin-public-2026.12.05` and
`fixture-signin-2026.12.05`, plus `8.8.8.8` as a control:

- 52 IPs are RFC 5737 TEST-NET (`203.0.113.10`, `198.51.100.20-79`).
- 0 private IPs (no 10/172.16/192.168) in these datasets.
- 2 public IPs queried: `35.155.135.6` (Amazon, hosting) and `8.8.8.8` (Google, control).

Both Python tools ran on Python 3.12.8 (embeddable) on 2026-12-04 and matched
the PowerShell fallbacks: 2,000 events / 593.708 s / 75.802 s gap (R3),
1,576 events / 592.386 s / no gap (R2), and 54 IPs with 52 RFC 5737 entries
labeled non-meaningful.

**Timeline (W3-20-01):** two CSV windows from the campaign traces:

| Alert | Events | Span | Gaps >=60s |
|---|---:|---:|---|
| R3 brute force | 2,000 | 593.708 s | **1** (Δ=75.802 s) |
| R2 PowerShell | 1,576 | 592.386 s | 0 (max Δ=23.98 s) |

## Implementation notes

- Both `enrich.py` and `enrich-inline.ps1` filter out private (RFC 1918),
  loopback, link-local (`169.254.0.0/16`), and TEST-NET (RFC 5737) IPs before
  calling `ip-api.com`, so internal addresses never leave the host and
  doc-range IPs do not get bogus geo results.
- CSV output uses `csv.writer` so ISP strings with commas (like
  `"Amazon.com, Inc."`) stay quoted instead of breaking columns.
- `timeline.py` and `timeline-fallback.ps1` pick trigger events per rule
  (`4625` for R1/R1b/R3, `4104` for R2/R2a, `4698` for R6b, Sysmon `10` for R7)
  and emit short English triage summaries.
- In the campaign traces, R3 shows one 75.802 s gap and the expected `4625`
  trigger; R2 triggers on the `4104` download-cradle script block with no gap
  `>= 60 s`.

## Evidence

- `evidence/enrich-signin.md`: 54 IPs with reserved/private status flags.
- `evidence/timeline-r3.md`: 2,000 events, span 593.708 s, 1 gap.
- `evidence/timeline-r2.md`: 1,576 events, span 592.386 s, 0 gaps >=60 s.

## Limitations

- Python here is portable-only (embeddable 3.12.8) with no system install. Both
  canonical tools ran and produced the files under `evidence/`.
- `ip-api.com` free tier is HTTP-only and rate-limited; reserved ranges have
  no meaningful geolocation.
- The R2 window has no gap >=60 s, so only R3 exercises gap reporting.
