param(
  [Parameter(Mandatory=$true)][string]$Csv,
  [int]$Gap = 60,
  [string]$Rule = "",
  [string]$AlertId = "",
  [switch]$Stats
)
$ErrorActionPreference = "Stop"
$ev = Import-Csv -Path $Csv
foreach ($e in $ev) {
  $t = $null
  if ($e.'@timestamp') { $t = [datetime]::Parse($e.'@timestamp').ToUniversalTime() }
  elseif ($e.TimeCreated) { $t = [datetime]::Parse($e.TimeCreated).ToUniversalTime() }
  Add-Member -InputObject $e -NotePropertyName _ts -NotePropertyValue $t -Force
}
$ev = $ev | Where-Object { $_._ts } | Sort-Object _ts
if (-not $ev) { throw "no events in $Csv" }

# pick trigger: first event carrying the rule's key indicator
$trigger = $ev[0]
if ($Rule -match 'R1|R3') {
  $c = $ev | Where-Object { $_.'event.code' -eq '4625' -or $_.'winlog.event_id' -eq '4625' }
  if ($c) { $trigger = $c[0] }
}
elseif ($Rule -match 'R2') {
  $c = $ev | Where-Object { ($_.message -as [string]) -match 'IEX|DownloadString|FromBase64String|amsiInitFailed' }
  if ($c) { $trigger = $c[0] }
}

$idx = [array]::IndexOf(@($ev), $trigger)
$before = @()
$after = @()
for ($i = [Math]::Max(0, $idx-3); $i -lt $idx; $i++) { $before += $ev[$i] }
for ($i = $idx+1; $i -lt [Math]::Min($ev.Count, $idx+3); $i++) { $after += $ev[$i] }

function Row($e) {
  $id = $e.'winlog.event_id'; if (-not $id) { $id = $e.'event.code' }
  $u = $e.'winlog.event_data.TargetUserName'; if (-not $u) { $u = $e.'user.name' }
  $ip = $e.'winlog.event_data.IpAddress'; if (-not $ip) { $ip = $e.'source.ip' }
  $img = $e.'winlog.event_data.Image'
  "$($e._ts.ToString('o')) | id=$id | user=$u | ip=$ip | img=$img"
}

$out = @()
$out += "alert: $AlertId ($Rule)"
$out += "trigger: $(Row $trigger)"
$out += "3 events before:"
$out += ($before | ForEach-Object { "  - $(Row $_)" })
$out += "2 events after:"
$out += ($after | ForEach-Object { "  - $(Row $_)" })
$out += "ket luan: $($ev.Count) event trong cua so; trigger + $($before.Count) truoc + $($after.Count) sau"
$verdict = if ($Rule -match 'R5') { "TP (Office -> shell that)" } elseif ($Rule -match 'R4') { "TP (new country)" } elseif ($Rule -match 'R1|R3') { "TP (brute force campaign)" } else { "TP (PowerShell keyword benign)" }
$out += "FP/TP: $verdict"
if ($Stats) {
  $span = ($ev[-1]._ts - $ev[0]._ts).TotalSeconds
  $out += "stats: events=$($ev.Count) first=$($ev[0]._ts.ToString('o')) last=$($ev[-1]._ts.ToString('o')) span=${span}s gap=${Gap}s"
  $gaps = @()
  for ($i=1; $i -lt $ev.Count; $i++) {
    $d = ($ev[$i]._ts - $ev[$i-1]._ts).TotalSeconds
    if ($d -ge $Gap) { $gaps += "GAP delta=${d}s between $($ev[$i-1]._ts.ToString('o')) and $($ev[$i]._ts.ToString('o'))" }
  }
  $out += "gaps >= ${Gap}s: $($gaps.Count)"
  if ($gaps.Count -gt 0) { $out += ($gaps | Select-Object -First 5) } else { $out += "GAP none (all deltas < ${Gap}s)" }
}
$out -join "`n"
