param(
  [Parameter(Mandatory=$true)][string]$Csv,
  [int]$Gap = 60,
  [string]$Rule = "",
  [string]$AlertId = "",
  [switch]$Stats,
  [string]$Out = ""
)
$ErrorActionPreference = "Stop"
$ev = Import-Csv -Path $Csv
foreach ($e in $ev) {
  $t = $null
  if ($e.'@timestamp') { $t = [datetime]::Parse($e.'@timestamp').ToUniversalTime() }
  elseif ($e.TimeGenerated) { $t = [datetime]::Parse($e.TimeGenerated).ToUniversalTime() }
  elseif ($e.TimeCreated) { $t = [datetime]::Parse($e.TimeCreated).ToUniversalTime() }
  if ($t) {
    Add-Member -InputObject $e -NotePropertyName _ts -NotePropertyValue $t -Force
  }
}
$ev = @($ev | Where-Object { $_._ts } | Sort-Object _ts)
if ($ev.Count -eq 0) { throw "no events in $Csv" }

function Get-Eid($e) {
  if ($e.'winlog.event_id') { return [string]$e.'winlog.event_id' }
  if ($e.'event.code') { return [string]$e.'event.code' }
  return ""
}

$rNorm = $Rule.Trim().ToUpperInvariant()
$trigger = $ev[0]

if ($rNorm -in @('R1', 'R1B', 'R3')) {
  $c = @($ev | Where-Object { (Get-Eid $_) -eq '4625' })
  if ($c.Count -gt 0) { $trigger = $c[0] }
}
elseif ($rNorm -in @('R2', 'R2A')) {
  $ps = @($ev | Where-Object { (Get-Eid $_) -eq '4104' })
  $hit = @($ps | Where-Object { ($_.message -as [string]) -match 'iex|invoke-expression|downloadstring|frombase64string|amsiinitfailed|net\.webclient|bitstransfer|invoke-webrequest' })
  if ($hit.Count -gt 0) { $trigger = $hit[0] }
  elseif ($ps.Count -gt 0) { $trigger = $ps[0] }
}
elseif ($rNorm -eq 'R4') {
  $c = @($ev | Where-Object { $_.UserPrincipalName -or $_.ResultType -or $_.'Location.countryOrRegion' })
  if ($c.Count -gt 0) { $trigger = $c[0] }
}
elseif ($rNorm -eq 'R5') {
  $c = @($ev | Where-Object {
    ((Get-Eid $_) -in @('1', '4688')) -and
    (($_.'winlog.event_data.ParentImage' -as [string]) -match 'winword\.exe|excel\.exe|powerpnt\.exe|outlook\.exe|onenote\.exe')
  })
  if ($c.Count -gt 0) { $trigger = $c[0] }
}
elseif ($rNorm -eq 'R6') {
  $c = @($ev | Where-Object {
    ((Get-Eid $_) -in @('1', '4688')) -and
    ((($_.'winlog.event_data.Image' -as [string]) + ' ' + ($_.message -as [string])) -match 'schtasks')
  })
  if ($c.Count -gt 0) { $trigger = $c[0] }
}
elseif ($rNorm -eq 'R6B') {
  $tasks = @($ev | Where-Object { (Get-Eid $_) -eq '4698' })
  $hit = @($tasks | Where-Object { ($_.message -as [string]) -match 'powershell|cmd\.exe|mshta|wscript|cscript|\\appdata\\|\\temp\\|\\users\\public\\' })
  if ($hit.Count -gt 0) { $trigger = $hit[0] }
  elseif ($tasks.Count -gt 0) { $trigger = $tasks[0] }
}
elseif ($rNorm -eq 'R7') {
  $procAcc = @($ev | Where-Object { (Get-Eid $_) -eq '10' })
  $hit = @($procAcc | Where-Object { ((($_.'winlog.event_data.TargetImage' -as [string]) + ' ' + ($_.message -as [string]))) -match 'lsass\.exe' })
  if ($hit.Count -gt 0) { $trigger = $hit[0] }
  elseif ($procAcc.Count -gt 0) { $trigger = $procAcc[0] }
}

$idx = [array]::IndexOf($ev, $trigger)
$before = @()
$after = @()
for ($i = [Math]::Max(0, $idx - 3); $i -lt $idx; $i++) { $before += $ev[$i] }
for ($i = $idx + 1; $i -lt [Math]::Min($ev.Count, $idx + 3); $i++) { $after += $ev[$i] }

function Row($e) {
  $id = Get-Eid $e
  $u = $e.'winlog.event_data.TargetUserName'
  if (-not $u) { $u = $e.'user.name' }
  if (-not $u) { $u = $e.UserPrincipalName }
  $ip = $e.'winlog.event_data.IpAddress'
  if (-not $ip) { $ip = $e.'source.ip' }
  $img = $e.'winlog.event_data.Image'
  if (-not $img) { $img = $e.'winlog.event_data.SourceImage' }
  "$($e._ts.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffff+00:00')) | id=$id | user=$u | ip=$ip | img=$img"
}

$notes = @{
  'R1'  = 'Brute-force threshold (4625): verify source IP, target accounts, and any subsequent 4624 logon.'
  'R1B' = 'Password spray threshold (4625): verify distinct target usernames from the same source IP.'
  'R2'  = 'PowerShell ScriptBlock burst (4104): inspect ScriptBlockText across blocks for download or execution cradles.'
  'R2A' = 'PowerShell cradle or AMSI tamper (4104): inspect ScriptBlockText and parent process.'
  'R3'  = 'Brute-force followed by success (4625 -> 4624 LogonType 3/10): confirm logon outcome and post-logon actions.'
  'R4'  = 'Anomalous cloud sign-in: verify user, source IP, ISP, and country against expected baseline.'
  'R5'  = 'Office child process: inspect parent-child execution chain and command line.'
  'R6'  = 'Scheduled task created via schtasks (EID 1/4688): inspect command line, trigger, and run-as account.'
  'R6B' = 'Scheduled task registered (Security 4698): inspect TaskContent XML for script hosts or staging paths.'
  'R7'  = 'LSASS process access (Sysmon EID 10): inspect SourceImage, GrantedAccess mask, and CallTrace.'
}

$alertLabel = if ($AlertId.Trim()) { $AlertId.Trim() } else { 'none' }
$ruleLabel = if ($Rule.Trim()) { $Rule.Trim() } else { 'unspecified' }
$triageNote = if ($notes.ContainsKey($rNorm)) { $notes[$rNorm] } else { 'Review trigger event and surrounding telemetry for confirmation.' }

$outLines = @()
$outLines += "alert: $alertLabel ($ruleLabel)"
$outLines += "trigger: $(Row $trigger)"
$outLines += "3 events before:"
if ($before.Count -gt 0) { $outLines += ($before | ForEach-Object { "  - $(Row $_)" }) } else { $outLines += "  - (none)" }
$outLines += "2 events after:"
if ($after.Count -gt 0) { $outLines += ($after | ForEach-Object { "  - $(Row $_)" }) } else { $outLines += "  - (none)" }
$outLines += "summary: $($ev.Count) events in window; trigger at index $idx ($($before.Count) before, $($after.Count) after shown)"
$outLines += "triage note: $triageNote"

if ($Stats) {
  $span = [Math]::Round(($ev[-1]._ts - $ev[0]._ts).TotalSeconds, 3)
  $outLines += "stats: events=$($ev.Count) first=$($ev[0]._ts.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffff+00:00')) last=$($ev[-1]._ts.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffff+00:00')) span=${span}s gap=${Gap}s"
  $gaps = @()
  for ($i = 1; $i -lt $ev.Count; $i++) {
    $d = [Math]::Round(($ev[$i]._ts - $ev[$i-1]._ts).TotalSeconds, 3)
    if ($d -ge $Gap) {
      $gaps += "GAP delta=${d}s between $($ev[$i-1]._ts.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffff+00:00')) and $($ev[$i]._ts.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffff+00:00'))"
    }
  }
  $outLines += "gaps >= ${Gap}s: $($gaps.Count)"
  if ($gaps.Count -gt 0) { $outLines += ($gaps | Select-Object -First 10) } else { $outLines += "GAP none (all deltas < ${Gap}s)" }
}

$text = $outLines -join "`n"
if ($Out) {
  [System.IO.File]::WriteAllText($Out, $text + "`n", [System.Text.UTF8Encoding]::new($false))
}
$text
