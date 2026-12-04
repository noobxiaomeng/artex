# 退役（2026-11-15）：三账号轮换已随 FOFA 渠道切换中转站作废，本脚本不再使用、不再维护。
# FOFA 三账号 helper（主号 → backup → backup2，限流切下一个）

# --- 从同目录 .env 读 FOFA Key（2026-09-18 P0-2：脚本内不再存任何密钥字面量） ---
$env_map = @{}

Get-Content "$PSScriptRoot\.env" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_ -match '^\s*([A-Z0-9_]+)\s*=\s*(.+)$') { $env_map[$Matches[1]] = $Matches[2].Trim().Trim('"') }
}

$script:FOFA_PRIMARY_EMAIL = $env_map['FOFA_EMAIL']
$script:FOFA_PRIMARY_KEY   = $env_map['FOFA_KEY']
$script:FOFA_BACKUP_KEY    = $env_map['FOFA_KEY_BACKUP']
$script:FOFA_BACKUP2_EMAIL = $env_map['FOFA_EMAIL_BACKUP2']
$script:FOFA_BACKUP2_KEY   = $env_map['FOFA_KEY_BACKUP2']
$script:FOFA_EXHAUSTED     = @()

if (-not $env_map['FOFA_KEY']) {
    Write-Host "[fofa_dual] .env 缺少主键 FOFA_KEY（应位于 $PSScriptRoot\.env）。" ; exit 1
}
foreach ($k in @('FOFA_KEY_BACKUP', 'FOFA_EMAIL_BACKUP2', 'FOFA_KEY_BACKUP2')) {
    if (-not $env_map[$k]) { Write-Host "[fofa_dual] 提示：$k 未配置（备用号可留空），按单号/降级模式运行。" }
}

function Invoke-FofaSearch {
  param(
    [Parameter(Mandatory=$true)][string]$Query,
    [int]$Size = 100,
    [string]$Fields = "host,ip,port,title,server"
  )
  $q64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Query))
$all = @()
if ($env_map['FOFA_KEY']) { $all += "primary" }
if ($env_map['FOFA_KEY_BACKUP']) { $all += "backup" }
if ($env_map['FOFA_EMAIL_BACKUP2'] -and $env_map['FOFA_KEY_BACKUP2']) { $all += "backup2" }
  $tryOrder = @($all | Where-Object { $script:FOFA_EXHAUSTED -notcontains $_ }) + @($all | Where-Object { $script:FOFA_EXHAUSTED -contains $_ })
  foreach ($acc in $tryOrder) {
    if ($acc -eq "primary") {
      $uri = "https://fofa.info/api/v1/search/all?email=$($script:FOFA_PRIMARY_EMAIL)&key=$($script:FOFA_PRIMARY_KEY)&qbase64=$q64&size=$Size&fields=$Fields"
    } elseif ($acc -eq "backup") {
      $uri = "https://fofa.info/api/v1/search/all?key=$($script:FOFA_BACKUP_KEY)&qbase64=$q64&size=$Size&fields=$Fields"
    } else {
      $uri = "https://fofa.info/api/v1/search/all?email=$($script:FOFA_BACKUP2_EMAIL)&key=$($script:FOFA_BACKUP2_KEY)&qbase64=$q64&size=$Size&fields=$Fields"
    }
    try {
      $r = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 30
      $j = $r.Content | ConvertFrom-Json
      if ($j.error -eq $true) {
        $em = [string]$j.errmsg
        if ($em -match "820041|频繁|上限|F点" -or $r.StatusCode -eq 429) {
          if ($script:FOFA_EXHAUSTED -notcontains $acc) { $script:FOFA_EXHAUSTED += $acc }
          continue
        }
      }
      return [pscustomobject]@{ account=$acc; data=$j; query=$Query }
    } catch {
      $msg = $_.Exception.Message
      if ($msg -match "429|Too Many") {
        if ($script:FOFA_EXHAUSTED -notcontains $acc) { $script:FOFA_EXHAUSTED += $acc }
        continue
      }
      if ($acc -eq "backup2") { throw }
    }
  }
  throw "FOFA all accounts failed/rate-limited"
}
