# Portfolio summary — security automation tools

Two triage tools built and exercised on lab campaign data.

| Tool | Real run | Result |
|---|---|---|
| IP enrichment | 54 IPs from sign-in indices + 8.8.8.8 control | 52 RFC5737 flagged (geo ignored), 0 private, 2 meaningful (Amazon, Google) |
| Timeline | R3 window | 2,000 events · span 593.708 s · 1 gap Δ=75.802 s |
| Timeline | R2 window | 1,576 events · span 592.386 s · no gap ≥60 s (max 23.98 s) |

- Canonical: `tools/enrichment/enrich.py`, `tools/timeline/timeline.py` — executed with
  portable Python 3.12.8 (embeddable) on 2026-12-04; exit 0 for both.
- PowerShell equivalents were also run earlier and match the Python results.
- Honest limitation: ip-api returns countries for TEST-NET ranges; those rows are
  marked “geo not meaningful”, not treated as real geolocation.
- Evidence: `evidence/enrich-signin.md`, `timeline-r3.md`, `timeline-r2.md`.
