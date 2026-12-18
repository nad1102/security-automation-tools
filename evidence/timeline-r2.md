alert: R2-91b4f913 (R2)
trigger: 2026-12-04T02:22:50.640000+00:00 | id=4104 | user= | ip= | img=
3 events before:
  - 2026-12-04T02:22:48.545000+00:00 | id=1 | user= | ip= | img=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
  - 2026-12-04T02:22:48.547000+00:00 | id=4688 | user=- | ip= | img=
  - 2026-12-04T02:22:48.746000+00:00 | id=11 | user= | ip= | img=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
2 events after:
  - 2026-12-04T02:22:50.708000+00:00 | id=4688 | user=- | ip= | img=
  - 2026-12-04T02:22:50.752000+00:00 | id=1 | user= | ip= | img=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
summary: 1576 events in window; trigger at index 697 (3 before, 2 after shown)
triage note: PowerShell ScriptBlock burst (4104): inspect ScriptBlockText across blocks for download or execution cradles.
stats: events=1576 first=2026-12-04T02:18:31.211000+00:00 last=2026-12-04T02:28:23.597000+00:00 span=592.386s gap=60s
gaps >= 60s: 0
GAP none (all deltas < 60s)
