param(
  [Parameter(Mandatory=$true)][string[]]$IPs,
  [string]$Out = ""
)
$ErrorActionPreference = "Stop"

function Get-IpClassification([string]$ip) {
  $trimmed = $ip.Trim()
  $addr = $null
  if (-not [System.Net.IPAddress]::TryParse($trimmed, [ref]$addr)) {
    return "invalid IP - skipped"
  }
  if ([System.Net.IPAddress]::IsLoopback($addr)) {
    return "loopback - no geolocation"
  }
  if ($trimmed -match '^169\.254\.' -or $trimmed -match '^fe80:') {
    return "link-local - no geolocation"
  }
  if ($trimmed -match '^203\.0\.113\.' -or $trimmed -match '^198\.51\.100\.' -or $trimmed -match '^192\.0\.2\.') {
    return "RFC5737 TEST-NET - geo not meaningful"
  }
  if ($trimmed -match '^10\.' -or $trimmed -match '^192\.168\.' -or $trimmed -match '^172\.(1[6-9]|2[0-9]|3[01])\.' -or $trimmed -match '^fc|^fd') {
    return "private IP - no geolocation"
  }
  if ($trimmed -match '^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.' -or $trimmed -match '^0\.0\.0\.0$') {
    return "reserved/non-global IP - no geolocation"
  }
  return ""
}

$list = @($IPs | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$notes = @{}
$publicList = @()
foreach ($ip in $list) {
  $note = Get-IpClassification $ip
  $notes[$ip] = $note
  if (-not $note) { $publicList += $ip }
}

$remoteByIp = @{}
for ($i = 0; $i -lt $publicList.Count; $i += 100) {
  $end = [Math]::Min($i + 99, $publicList.Count - 1)
  $chunk = @($publicList[$i..$end])
  $payload = ConvertTo-Json -InputObject @($chunk | ForEach-Object { @{ query = $_ } }) -Compress
  $res = @(Invoke-RestMethod -Uri "http://ip-api.com/batch?fields=status,message,country,isp,proxy,hosting,query" -Method Post -ContentType "application/json" -Body $payload -TimeoutSec 30)
  foreach ($r in $res) {
    if ($r.query) { $remoteByIp[$r.query] = $r }
  }
}

$rows = @()
foreach ($ip in $list) {
  $note = $notes[$ip]
  if ($note) {
    $rows += [pscustomobject]@{
      ip=$ip; country=''; isp=''; proxy=''; hosting=''; status='skipped'; note=$note
    }
    continue
  }
  $r = $remoteByIp[$ip]
  $ok = $r -and ($r.status -eq 'success')
  $rows += [pscustomobject]@{
    ip      = $ip
    country = if ($ok -and $r.country) { $r.country } else { '' }
    isp     = if ($ok -and $r.isp) { $r.isp } elseif ($r -and $r.message) { $r.message } else { '' }
    proxy   = if ($ok) { [string]$r.proxy } else { '' }
    hosting = if ($ok) { [string]$r.hosting } else { '' }
    status  = if ($ok) { 'ok' } else { 'fail' }
    note    = ''
  }
}

$outLines = @(
  "# Enrichment - $($rows.Count) IPs",
  "",
  "| ip | country | isp | proxy | hosting | status | note |",
  "|---|---|---|---|---|---|---|"
)
foreach ($r in $rows) {
  $outLines += "| $($r.ip) | $($r.country) | $($r.isp) | $($r.proxy) | $($r.hosting) | $($r.status) | $($r.note) |"
}
$reserved = @($rows | Where-Object { $_.note -like 'RFC5737*' }).Count
$private = @($rows | Where-Object { $_.note -like 'private*' -or $_.note -like 'loopback*' -or $_.note -like 'link-local*' }).Count
$outLines += ""
$outLines += "Enriched: $($rows.Count) IPs ($($publicList.Count) public queried, $($rows.Count - $publicList.Count) non-routable skipped locally). Reserved TEST-NET=$reserved. Private/Loopback/Link-Local=$private."

$text = ($outLines -join "`n") + "`n"
if ($Out) {
  [System.IO.File]::WriteAllText($Out, $text, [System.Text.UTF8Encoding]::new($false))
}
Write-Output "wrote rows=$($rows.Count) queried=$($publicList.Count) reserved=$reserved private=$private"
