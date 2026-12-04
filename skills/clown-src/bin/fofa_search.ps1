#Requires -Version 7
<#
.SYNOPSIS
  FOFA 资产搜索 curl 包装：MCP 未热载/子线程时的兜底通道（主通道为用户级注册的 fofa MCP）。
  2026-11-15 起走 FOFA 中转站（协议同官方，只认 key 不需要 email），单 Key 无备用号轮换。
  限速口径（2026-11-15 两轮实测）：突发约 4 发触发 HTTP 429（errmsg [45012] 请求速度过快，无 Retry-After）；
  打空后 ≤2s 恢复；≥1s 间隔连发 6/6 稳定。429 时冷却 3-5s 原样重试，连续 429 判持续限流 → 停 FOFA 挖已入库。
  Key 只从 mcp-servers/fofa_MCP/.env 读，禁止写进脚本/对话/报告。

.EXAMPLE
  pwsh -NoProfile -File scripts/fofa_search.ps1 -Domain "fintech-a.example.com"
  pwsh -NoProfile -File scripts/fofa_search.ps1 -Query 'domain="fintech-b.example.com" && status_code="200"' -Size 20
  pwsh -NoProfile -File scripts/fofa_search.ps1 -Query 'icp="粤ICP备xxx号"' -Raw
#>
[CmdletBinding()]
param(
  [string]$Query = "",          # 完整 FOFA 语法；给了它就忽略下面的单项参数
  [string]$Domain = "",
  [string]$Ip = "",
  [string]$Port = "",
  [string]$HostName = "",
  [string]$Body = "",
  [string]$IconHash = "",
  [string]$Icp = "",
  [string]$StatusCode = "200",  # 传 "" 取消该条件
  [int]$Size = 100,
  [int]$Page = 1,               # FOFA 翻页（1 起）
  [string]$Fields = "host,ip,port",
  [switch]$Raw                  # 输出完整 JSON
)

$ErrorActionPreference = 'Stop'
$Root    = Split-Path $PSScriptRoot -Parent
$EnvFile = Join-Path $Root 'mcp-servers\fofa_MCP\.env'
# 中转站地址：.env 里配了 FOFA_API_BASE 就用中转站，否则默认官方接口。
$ApiBase = $null

# ---------- 读 .env ----------
if (-not (Test-Path $EnvFile)) { Write-Error "缺 $EnvFile"; exit 1 }
$cfg = @{}
Get-Content $EnvFile -Encoding UTF8 | ForEach-Object {
  $line = $_.Trim()
  if ($line -and -not $line.StartsWith('#') -and $line -match '^([A-Z0-9_]+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2].Trim() }
}
$key = $cfg['FOFA_KEY']
$ApiBase = $cfg['FOFA_API_BASE']
if (-not $ApiBase) { $ApiBase = 'https://fofa.info/api/v1/search/all' }
if (-not $key) {
  Write-Output "未配置 FOFA_KEY：请在 mcp-servers\fofa_MCP\.env 填 FOFA_KEY（中转站 Key）；可选 FOFA_API_BASE（中转站地址）、FOFA_SIZE（页大小）"
  exit 2
}

# ---------- 组查询 ----------
if (-not $Query) {
  $parts = @()
  if ($Domain)   { $parts += "domain=`"$Domain`"" }
  if ($Ip)       { $parts += "ip=`"$Ip`"" }
  if ($Port)     { $parts += "port=`"$Port`"" }
  if ($HostName) { $parts += "host=`"$HostName`"" }
  if ($Body)     { $parts += "body=`"$Body`"" }
  if ($IconHash) { $parts += "icon_hash=`"$IconHash`"" }
  if ($Icp)      { $parts += "icp=`"$Icp`"" }
  if ($StatusCode) { $parts += "status_code=`"$StatusCode`"" }
  if (-not $parts) { Write-Error "至少给 -Query 或一个单项条件（-Domain/-Ip/-Port/-HostName/-Body/-IconHash/-Icp）"; exit 1 }
  $Query = $parts -join ' && '
}

$qb64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Query))

function Test-RateLimited([object]$r, [int]$status) {
  if ($status -eq 429) { return $true }
  if (-not $r) { return $false }
  $msg = ''
  foreach ($k in 'message','errmsg','error') { if ($r.$k) { $msg = "$msg $($r.$k)" } }
  $low = $msg.ToLower()
  if ($low -match '429|too many|rate limit') { return $true }
  if ($msg -match '45012|请求速度过快|请求频繁|访问频率') { return $true }
  return $false
}

# 单 Key：429 冷却重试（最多 2 轮），连续限流判持续限流退出。
$maxRetry = 2
$uri = "$($ApiBase)?key=$([uri]::EscapeDataString($key))&qbase64=$([uri]::EscapeDataString($qb64))&size=$Size&page=$Page&fields=$([uri]::EscapeDataString($Fields))"

for ($attempt = 1; $attempt -le (1 + $maxRetry); $attempt++) {
  $status = 0; $r = $null
  try {
    $resp = Invoke-WebRequest -Uri $uri -Headers @{ 'User-Agent'='fofa-mcp/1.0'; 'Accept'='application/json' } `
          -TimeoutSec 30 -SkipHttpErrorCheck
    $status = [int]$resp.StatusCode
    try { $r = $resp.Content | ConvertFrom-Json -AsHashtable } catch { $r = @{ error=$true; message=$resp.Content.Substring(0,[Math]::Min(300,$resp.Content.Length)) } }
  } catch {
    Write-Output "请求异常: $($_.Exception.Message)"; exit 4
  }

  if (Test-RateLimited $r $status) {
    if ($attempt -le $maxRetry) {
      Write-Output "429 限速（attempt $attempt/$maxRetry 冷却）：等待 5 秒后原查询重试"
      Start-Sleep -Seconds 5
      continue
    }
    Write-Output "持续限流（429，已重试 $maxRetry 次）：按 dig-scope §2.1.4 停 FOFA 转挖已入库；限速是短窗的（实测 ≤2s 恢复），稍后再试即可。"
    exit 3
  }
  if ($r -and $r.ContainsKey('results')) {
    if ($Raw) { $r | ConvertTo-Json -Depth 8; exit 0 }
    $rows = @($r['results'])
    Write-Output "query: $Query"
    Write-Output "count: $($rows.Count)  size: $($r['size'])  mode: $($r['mode'])  api: $ApiBase"
    $fieldNames = $Fields -split ','
    foreach ($row in $rows) {
      if ($row -is [System.Array]) { Write-Output (($row | ForEach-Object { "$_" }) -join ' | ') }
      else { Write-Output "$row" }
    }
    exit 0
  }
  $m = ''
  if ($r) { foreach ($k in 'errmsg','message','error') { if ($r.ContainsKey($k) -and $r[$k]) { $m = "$m $($r[$k])" } } }
  Write-Output "无 results：$m（HTTP $status）"
  exit 5
}
