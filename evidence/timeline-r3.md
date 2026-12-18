alert: R3-2f64eeb9 (R3)
trigger: 2026-12-03T12:15:49.210000+00:00 | id=4625 | user=labuser | ip=- | img=
3 events before:
  - 2026-12-03T12:15:48.913000+00:00 | id=4688 | user=- | ip= | img=
  - 2026-12-03T12:15:49.145000+00:00 | id=4798 | user=labuser | ip= | img=
  - 2026-12-03T12:15:49.194000+00:00 | id=4776 | user=labuser | ip= | img=
2 events after:
  - 2026-12-03T12:15:50.050000+00:00 | id=5058 | user= | ip= | img=
  - 2026-12-03T12:15:50.055000+00:00 | id=5061 | user= | ip= | img=
summary: 2000 events in window; trigger at index 59 (3 before, 2 after shown)
triage note: Brute-force followed by success (4625 -> 4624 LogonType 3/10): confirm logon outcome and post-logon actions.
stats: events=2000 first=2026-12-03T12:15:28.312000+00:00 last=2026-12-03T12:25:22.020000+00:00 span=593.708s gap=60s
gaps >= 60s: 1
GAP delta=75.802s between 2026-12-03T12:22:12.925000+00:00 and 2026-12-03T12:23:28.727000+00:00
