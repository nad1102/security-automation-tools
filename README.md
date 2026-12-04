# Security Automation Tools

Two small triage tools used on real lab data: IP enrichment and event timeline.
Canonical implementations are Python; the host has no Python interpreter, so the
recorded runs were executed with the included PowerShell equivalents.

## Problem

Analysts repeatedly need two things during triage:

- enrich a list of source IPs (country/ISP/proxy/hosting) without a paid API;
- turn a CSV export around an alert into a short timeline and gap report.

Both need to be reproducible and honest about private/reserved addresses.

## What I built

| Tool | Path | Purpose |
|---|---|---|
| Enrichment | `tools/enrichment/enrich.py` | batch IP lookup via ip-api.com, md/csv, flags private/TEST-NET |
| Enrichment fallback | `tools/enrichment/enrich-inline.ps1` | PowerShell equivalent actually run on this host |
| Timeline | `tools/timeline/timeline.py` | trigger context, span, gaps ≥ `--gap` |
| Timeline fallback | `tools/timeline/timeline-fallback.ps1` | PowerShell equivalent actually run on this host |
| Sample | `tools/timeline/sample-events.csv` | 100-event CSV sample |

Usage:

```
python tools/enrichment/enrich.py 8.8.8.8 35.155.135.6 --format md
python tools/timeline/timeline.py tools/timeline/sample-events.csv --gap 60 --stats --out timeline.md
```

## How I tested

**Enrichment (W3-19-01)** — 54 unique IPs from `signin-public-2026.12.05` and
`fixture-signin-2026.12.05`, plus `8.8.8.8` as control:

- 52 IPs are RFC 5737 TEST-NET (`203.0.113.10`, `198.51.100.20–79`);
- 0 private (no 10/172.16/192.168) IPs in these datasets;
- 2 meaningful: `35.155.135.6` (Amazon, hosting) and `8.8.8.8` (Google, control).

**Timeline (W3-20-01)** — two CSV windows from the campaign traces:

| Alert | Events | Span | Gaps ≥60s |
|---|---:|---:|---|
| R3 brute force | 2,000 | 593.708 s | **1** (Δ=75.802 s) |
| R2 PowerShell | 1,576 | 592.386 s | 0 (max Δ=23.98 s) |

## What happened

- `ip-api.com` returns a country for TEST-NET ranges (US for `203.0.113.x`,
  Romania for `198.51.100.x`). This is **not a valid geolocation**; the tool
  flags those rows as `RFC5737 TEST-NET - geo not meaningful`.
- R3 timeline shows a clean 75.8 s gap and the expected 5-failure → success
  shape; R2 traffic is dense, so no ≥60 s gap exists in that window.
- The host has no working Python (`python.exe` is the Microsoft Store stub), so
  the evidence files were produced by the PowerShell equivalents. Canonical
  Python tools are included and are the supported path on a machine with Python.

## What I can do for you

- Build small, no-key triage tools (enrichment, timeline) and document their
  limits instead of hiding them.
- Turn alert windows into analyst-ready markdown with trigger context and gaps.
- Flag meaningless enrichment results (private/reserved IPs) so they are not
  used as real geolocation.

## Evidence

- `evidence/enrich-signin.md` — 54 IPs, reserved/private flags.
- `evidence/timeline-r3.md` — 2,000 events, span 593.708 s, 1 gap.
- `evidence/timeline-r2.md` — 1,576 events, span 592.386 s, 0 gap ≥60 s.

### Limitations

- No Python on the build host: recorded runs used the PS fallbacks; the `.py`
  tools were not executed here.
- ip-api is free/HTTP and rate-limited; reserved ranges have no real country.
- R2 window has no ≥60 s gap, so only R3 demonstrates gap marking.
