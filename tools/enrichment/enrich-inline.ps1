param([string[]]$IPs, [string]$Out)
$list = $IPs | Select-Object -Unique
$payload = $list | ForEach-Object { @{ query = $_ } } | ConvertTo-Json -Compress
$res = Invoke-RestMethod -Uri "http://ip-api.com/batch?fields=status,message,country,isp,proxy,hosting,query" -Method Post -ContentType "application/json" -Body $payload -TimeoutSec 30
$rows = @()
foreach($r in $res){
  $ip = $r.query
  $note = ''
  if($ip -match '^203\.0\.113\.' -or $ip -match '^198\.51\.100\.' -or $ip -match '^192\.0\.2\.'){ $note = 'RFC5737 TEST-NET - geo not meaningful' }
  elseif($ip -match '^127\.' -or $ip -match '^10\.' -or $ip -match '^192\.168\.' -or $ip -match '^172\.(1[6-9]|2[0-9]|3[01])\.'){ $note = 'private IP - no geolocation' }
  $rows += [pscustomobject]@{
    ip=$ip; country=if($r.country){$r.country}else{''}; isp=if($r.isp){$r.isp}else{$r.message}
    proxy=if($r.status -eq 'success'){[string]$r.proxy}else{''}; hosting=if($r.status -eq 'success'){[string]$r.hosting}else{''}
    status=if($r.status -eq 'success'){'ok'}else{'fail'}; note=$note
  }
}
$outLines=@("# Enrichment - sign-in dataset IPs","","| ip | country | isp | proxy | hosting | status | note |","|---|---|---|---|---|---|---|")
foreach($r in $rows){ $outLines += "| $($r.ip) | $($r.country) | $($r.isp) | $($r.proxy) | $($r.hosting) | $($r.status) | $($r.note) |" }
$reserved=($rows|Where-Object {$_.note -like 'RFC5737*'}).Count
$private=($rows|Where-Object {$_.note -like 'private*'}).Count
$outLines += ""
$outLines += "Enriched: $($rows.Count) IPs. Reserved TEST-NET=$reserved (geo ignored). Private=$private. Control 8.8.8.8 included."
$outLines | Set-Content -Path $Out -Encoding UTF8
"wrote $Out rows=$($rows.Count) reserved=$reserved private=$private"
