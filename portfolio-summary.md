# Portfolio summary: security automation tools

Two triage tools built and tested on lab campaign data.

| Tool | Real run | Result |
|---|---|---|
| IP enrichment | 54 IPs from sign-in indices + 8.8.8.8 control | 52 RFC 5737 skipped locally before HTTP (geo ignored), 0 private, 2 public queried (Amazon, Google) |
| Timeline | R3 window (`--rule R3 --alert-id R3-2f64eeb9`) | 2,000 events · span 593.708 s · 1 gap Δ=75.802 s · trigger EID 4625 |
| Timeline | R2 window (`--rule R2 --alert-id R2-91b4f913`) | 1,576 events · span 592.386 s · no gap >=60 s (max 23.98 s) · trigger EID 4104 |

- Canonical versions: `tools/enrichment/enrich.py` and `tools/timeline/timeline.py` (Python 3.12 standard library, `tests/test_tools.py` passing 6/6).
- PowerShell fallbacks (`enrich-inline.ps1`, `timeline-fallback.ps1`) mirror the pre-API filtering, 100-IP chunking, single-IP `@(...)` wrapping, and rule-aware trigger matching.
- Limits: non-routable and TEST-NET IPs stay local (`status=skipped`) instead of going to `ip-api.com`. The free `ip-api.com` endpoint is HTTP-only and rate-limited for public lookups.
- Evidence: `evidence/enrich-signin.md`, `evidence/timeline-r3.md`, `evidence/timeline-r2.md`.
