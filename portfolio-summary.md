# Portfolio summary — security automation tools

Two triage tools built and exercised on lab campaign data.

| Tool | Real run | Result |
|---|---|---|
| IP enrichment | 54 IPs from sign-in indices + 8.8.8.8 control | 52 RFC5737 skipped locally before HTTP (geo ignored), 0 private, 2 public queried (Amazon, Google) |
| Timeline | R3 window (`--rule R3 --alert-id R3-2f64eeb9`) | 2,000 events · span 593.708 s · 1 gap Δ=75.802 s · trigger EID 4625 |
| Timeline | R2 window (`--rule R2 --alert-id R2-91b4f913`) | 1,576 events · span 592.386 s · no gap ≥60 s (max 23.98 s) · trigger EID 4104 |

- Canonical: `tools/enrichment/enrich.py`, `tools/timeline/timeline.py` — standard-library Python 3.12 with `tests/test_tools.py` (6/6 unit tests passing).
- PowerShell equivalents (`enrich-inline.ps1`, `timeline-fallback.ps1`) mirror the pre-API filtering, 100-IP chunking, single-IP `@(...)` wrapping, and rule-aware trigger selection.
- Honest limitation: non-routable/TEST-NET IPs are skipped locally (`status=skipped`) rather than sent to `ip-api.com`; free-tier `ip-api.com` remains HTTP and rate-limited for public lookups.
- Evidence: `evidence/enrich-signin.md`, `evidence/timeline-r3.md`, `evidence/timeline-r2.md`.
