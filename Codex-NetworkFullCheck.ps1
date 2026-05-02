<# 
.SYNOPSIS
  面向 Codex/OpenAI 应用层可用性的网络全链路诊断。

.DESCRIPTION
  这个脚本不负责“修网”，只负责把证据采清楚：
  本机网卡 -> 网关 -> DNS -> 公网连通 -> TCP 443 -> TLS -> HTTPS 应用层。
  最终控制台输出是人能读懂的摘要：测了什么、哪里异常、这些异常对 Codex 应用层意味着什么。
  详细 JSON 和摘要文本会保存到 .\network-check-reports。

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Codex-NetworkFullCheck.ps1

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Codex-NetworkFullCheck.ps1 -DurationSeconds 300 -IntervalSeconds 10

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Codex-NetworkFullCheck.ps1 -Targets api.openai.com,chatgpt.com,github.com
#>

[CmdletBinding()]
param(
  [string[]]$Targets = @(
    "api.openai.com",
    "chatgpt.com",
    "auth.openai.com",
    "cdn.openai.com",
    "github.com",
    "www.baidu.com"
  ),

  [string[]]$DnsServers = @(
    "223.5.5.5",
    "119.29.29.29",
    "1.1.1.1",
    "8.8.8.8"
  ),

  [int]$DurationSeconds = 0,
  [int]$IntervalSeconds = 15,
  [int]$PingCount = 6,
  [int]$TcpTimeoutMs = 5000,
  [int]$HttpTimeoutSeconds = 15,
  [string]$ReportDirectory = ".\network-check-reports"
)

$ErrorActionPreference = "Continue"

function Normalize-StringList {
  param([string[]]$Items)

  return @($Items |
    ForEach-Object { $_ -split "," } |
    ForEach-Object { $_.Trim() } |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

$Targets = Normalize-StringList -Items $Targets
$DnsServers = Normalize-StringList -Items $DnsServers

function New-CheckResult {
  param(
    [string]$Stage,
    [string]$Name,
    [string]$Status,
    [string]$Message,
    [hashtable]$Data = @{},
    [int]$ElapsedMs = -1
  )

  [pscustomobject]@{
    time      = (Get-Date).ToString("o")
    stage     = $Stage
    name      = $Name
    status    = $Status
    message   = $Message
    elapsedMs = $ElapsedMs
    data      = $Data
  }
}

function Measure-Step {
  param(
    [string]$Stage,
    [string]$Name,
    [scriptblock]$Body
  )

  $timer = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    $result = & $Body
    $timer.Stop()

    if ($null -eq $result) {
      return New-CheckResult -Stage $Stage -Name $Name -Status "WARN" -Message "没有返回检测结果。" -ElapsedMs $timer.ElapsedMilliseconds
    }

    $result.elapsedMs = [int]$timer.ElapsedMilliseconds
    return $result
  }
  catch {
    $timer.Stop()
    return New-CheckResult -Stage $Stage -Name $Name -Status "FAIL" -Message $_.Exception.Message -Data @{
      exception = $_.Exception.GetType().FullName
    } -ElapsedMs $timer.ElapsedMilliseconds
  }
}

function Get-StatusRank {
  param([string]$Status)
  switch ($Status) {
    "PASS" { 0 }
    "INFO" { 1 }
    "WARN" { 2 }
    "FAIL" { 3 }
    default { 2 }
  }
}

function Test-TcpPort {
  param(
    [string]$HostName,
    [int]$Port,
    [int]$TimeoutMs
  )

  $client = [System.Net.Sockets.TcpClient]::new()
  $connectTask = $client.ConnectAsync($HostName, $Port)
  try {
    $completed = $connectTask.Wait($TimeoutMs)
  }
  catch {
    $client.Dispose()
    throw $_.Exception.GetBaseException().Message
  }
  if (-not $completed) {
    $client.Dispose()
    throw "TCP 连接超过 ${TimeoutMs}ms 未建立。"
  }

  if ($connectTask.IsFaulted) {
    $client.Dispose()
    $inner = $connectTask.Exception.GetBaseException()
    throw $inner.Message
  }

  $client.Dispose()
}

function Test-TlsHandshake {
  param(
    [string]$HostName,
    [int]$Port,
    [int]$TimeoutMs
  )

  $client = [System.Net.Sockets.TcpClient]::new()
  $connectTask = $client.ConnectAsync($HostName, $Port)
  try {
    $connected = $connectTask.Wait($TimeoutMs)
  }
  catch {
    $client.Dispose()
    throw $_.Exception.GetBaseException().Message
  }

  if (-not $connected) {
    $client.Dispose()
    throw "TLS 握手前 TCP 连接超时。"
  }

  $stream = $client.GetStream()
  $ssl = [System.Net.Security.SslStream]::new($stream, $false)
  $tlsTask = $ssl.AuthenticateAsClientAsync($HostName)
  try {
    $tlsCompleted = $tlsTask.Wait($TimeoutMs)
  }
  catch {
    $ssl.Dispose()
    $client.Dispose()
    throw $_.Exception.GetBaseException().Message
  }

  if (-not $tlsCompleted) {
    $ssl.Dispose()
    $client.Dispose()
    throw "TLS 握手超过 ${TimeoutMs}ms 未完成。"
  }

  if ($tlsTask.IsFaulted) {
    $ssl.Dispose()
    $client.Dispose()
    $inner = $tlsTask.Exception.GetBaseException()
    throw $inner.Message
  }

  $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]$ssl.RemoteCertificate
  $details = @{
    protocol  = $ssl.SslProtocol.ToString()
    issuer    = $cert.Issuer
    subject   = $cert.Subject
    notBefore = $cert.NotBefore.ToString("o")
    notAfter  = $cert.NotAfter.ToString("o")
  }

  $ssl.Dispose()
  $client.Dispose()
  return $details
}

function Test-HttpEndpoint {
  param(
    [string]$HostName,
    [int]$TimeoutSeconds
  )

  $url = "https://$HostName/"
  try {
    $response = Invoke-WebRequest -Uri $url -Method Head -TimeoutSec $TimeoutSeconds -MaximumRedirection 5 -UseBasicParsing
  }
  catch {
    $webResponse = $_.Exception.Response
    if ($null -eq $webResponse) {
      throw
    }

    return @{
      url        = $url
      statusCode = [int]$webResponse.StatusCode
      statusText = $webResponse.StatusDescription
      note       = "HTTP 已经到达服务器；这个状态码对某些端点可能仍然是正常表现。"
    }
  }

  return @{
    url        = $url
    statusCode = [int]$response.StatusCode
    statusText = $response.StatusDescription
  }
}

function Test-PingTarget {
  param(
    [string]$Target,
    [int]$Count
  )

  $pings = Test-Connection -ComputerName $Target -Count $Count -ErrorAction Stop
  $times = @($pings | ForEach-Object { [double]$_.ResponseTime })
  $lost = $Count - $times.Count
  $lossPercent = [math]::Round(($lost / [double]$Count) * 100, 2)
  $avg = if ($times.Count -gt 0) { [math]::Round(($times | Measure-Object -Average).Average, 2) } else { $null }
  $min = if ($times.Count -gt 0) { ($times | Measure-Object -Minimum).Minimum } else { $null }
  $max = if ($times.Count -gt 0) { ($times | Measure-Object -Maximum).Maximum } else { $null }

  return @{
    sent        = $Count
    received    = $times.Count
    lost        = $lost
    lossPercent = $lossPercent
    minMs       = $min
    maxMs       = $max
    avgMs       = $avg
  }
}

function Add-Result {
  param([object]$Result)
  $script:Results.Add($Result) | Out-Null
}

function Get-DefaultGateway {
  try {
    $route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop |
      Sort-Object RouteMetric, InterfaceMetric |
      Select-Object -First 1

    if ($null -ne $route -and $route.NextHop -and $route.NextHop -ne "0.0.0.0") {
      return $route.NextHop
    }
  }
  catch {}

  try {
    $config = Get-NetIPConfiguration -ErrorAction Stop |
      Where-Object { $_.IPv4DefaultGateway.NextHop } |
      Select-Object -First 1

    if ($null -ne $config) {
      return $config.IPv4DefaultGateway.NextHop
    }
  }
  catch {}

  return $null
}

function Invoke-OnePass {
  param([string]$PassName)

  Add-Result (Measure-Step -Stage "local" -Name "${PassName}: adapter-and-route" -Body {
    $configs = @(Get-NetIPConfiguration | Where-Object { $_.IPv4Address -or $_.IPv6Address })
    $routes = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric)
    $active = @($configs | ForEach-Object {
      @{
        interfaceAlias = $_.InterfaceAlias
        interfaceIndex = $_.InterfaceIndex
        ipv4           = @($_.IPv4Address | ForEach-Object { $_.IPAddress })
        ipv6           = @($_.IPv6Address | ForEach-Object { $_.IPAddress })
        dnsServers     = @($_.DNSServer.ServerAddresses)
        gateway        = @($_.IPv4DefaultGateway.NextHop)
      }
    })

    $defaultRoute = if ($routes.Count -gt 0) {
      @{
        interfaceAlias = $routes[0].InterfaceAlias
        nextHop        = $routes[0].NextHop
        routeMetric    = $routes[0].RouteMetric
      }
    } else { @{} }

    if ($active.Count -eq 0) {
      return New-CheckResult -Stage "local" -Name "${PassName}: adapter-and-route" -Status "FAIL" -Message "没有找到有效的本机 IP 配置。" -Data @{
        adapters     = $active
        defaultRoute = $defaultRoute
      }
    }

    if ($routes.Count -eq 0) {
      return New-CheckResult -Stage "local" -Name "${PassName}: adapter-and-route" -Status "FAIL" -Message "没有找到 IPv4 默认路由。" -Data @{
        adapters     = $active
        defaultRoute = $defaultRoute
      }
    }

    return New-CheckResult -Stage "local" -Name "${PassName}: adapter-and-route" -Status "PASS" -Message "已找到有效网卡和默认路由。" -Data @{
      adapters     = $active
      defaultRoute = $defaultRoute
    }
  })

  Add-Result (Measure-Step -Stage "local" -Name "${PassName}: proxy-settings" -Body {
    $proxy = @{
      http_proxy  = [Environment]::GetEnvironmentVariable("HTTP_PROXY")
      https_proxy = [Environment]::GetEnvironmentVariable("HTTPS_PROXY")
      all_proxy   = [Environment]::GetEnvironmentVariable("ALL_PROXY")
      no_proxy    = [Environment]::GetEnvironmentVariable("NO_PROXY")
    }

    $hasProxy = $proxy.Values | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $status = if ($hasProxy) { "INFO" } else { "PASS" }
    $message = if ($hasProxy) { "检测到代理环境变量；应用流量可能依赖代理是否稳定。" } else { "未检测到代理环境变量。" }

    return New-CheckResult -Stage "local" -Name "${PassName}: proxy-settings" -Status $status -Message $message -Data $proxy
  })

  $gateway = Get-DefaultGateway
  if ($gateway) {
    Add-Result (Measure-Step -Stage "gateway" -Name "${PassName}: ping gateway $gateway" -Body {
      $ping = Test-PingTarget -Target $gateway -Count $PingCount
      $status = if ($ping.lossPercent -eq 0 -and $ping.avgMs -lt 20) { "PASS" } elseif ($ping.lossPercent -lt 10) { "WARN" } else { "FAIL" }
      return New-CheckResult -Stage "gateway" -Name "${PassName}: ping gateway $gateway" -Status $status -Message "网关 ping 丢包 $($ping.lossPercent)%，平均延迟 $($ping.avgMs)ms。" -Data $ping
    })
  }
  else {
    Add-Result (New-CheckResult -Stage "gateway" -Name "${PassName}: default gateway" -Status "FAIL" -Message "无法识别默认网关。")
  }

  foreach ($dnsServer in $DnsServers) {
    Add-Result (Measure-Step -Stage "internet" -Name "${PassName}: ping DNS $dnsServer" -Body {
      $ping = Test-PingTarget -Target $dnsServer -Count $PingCount
      $status = if ($ping.lossPercent -eq 0 -and $ping.avgMs -lt 100) { "PASS" } elseif ($ping.lossPercent -lt 20) { "WARN" } else { "FAIL" }
      return New-CheckResult -Stage "internet" -Name "${PassName}: ping DNS $dnsServer" -Status $status -Message "公共 DNS ping 丢包 $($ping.lossPercent)%，平均延迟 $($ping.avgMs)ms。" -Data $ping
    })
  }

  foreach ($target in $Targets) {
    Add-Result (Measure-Step -Stage "dns" -Name "${PassName}: resolve $target" -Body {
      $resolved = @(Resolve-DnsName -Name $target -ErrorAction Stop | Where-Object { $_.IPAddress -or $_.NameHost })
      $ips = @($resolved | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress)
      $cnames = @($resolved | Where-Object { $_.NameHost } | Select-Object -ExpandProperty NameHost)
      if ($ips.Count -eq 0 -and $cnames.Count -eq 0) {
        return New-CheckResult -Stage "dns" -Name "${PassName}: resolve $target" -Status "FAIL" -Message "DNS 没有解析出可用记录。" -Data @{
          records = $resolved
        }
      }

      return New-CheckResult -Stage "dns" -Name "${PassName}: resolve $target" -Status "PASS" -Message "DNS 成功解析 $target。" -Data @{
        addresses = $ips
        cnames    = $cnames
      }
    })

    Add-Result (Measure-Step -Stage "tcp" -Name "${PassName}: tcp 443 $target" -Body {
      Test-TcpPort -HostName $target -Port 443 -TimeoutMs $TcpTimeoutMs
      return New-CheckResult -Stage "tcp" -Name "${PassName}: tcp 443 $target" -Status "PASS" -Message "TCP 443 连接成功。" -Data @{
        host = $target
        port = 443
      }
    })

    Add-Result (Measure-Step -Stage "tls" -Name "${PassName}: tls $target" -Body {
      $tls = Test-TlsHandshake -HostName $target -Port 443 -TimeoutMs $TcpTimeoutMs
      return New-CheckResult -Stage "tls" -Name "${PassName}: tls $target" -Status "PASS" -Message "TLS 握手成功。" -Data $tls
    })

    Add-Result (Measure-Step -Stage "http" -Name "${PassName}: https $target" -Body {
      $http = Test-HttpEndpoint -HostName $target -TimeoutSeconds $HttpTimeoutSeconds
      $code = [int]$http.statusCode
      $status = if ($code -ge 200 -and $code -lt 500) { "PASS" } else { "WARN" }
      return New-CheckResult -Stage "http" -Name "${PassName}: https $target" -Status $status -Message "HTTPS 已到达 $target，状态码 $code。" -Data $http
    })
  }
}

function Get-Summary {
  param([object[]]$Results)

  $byStage = $Results |
    Group-Object stage |
    ForEach-Object {
      $items = @($_.Group)
      $worst = ($items | Sort-Object { Get-StatusRank $_.status } -Descending | Select-Object -First 1).status
      [pscustomobject]@{
        stage = $_.Name
        status = $worst
        pass = @($items | Where-Object status -eq "PASS").Count
        info = @($items | Where-Object status -eq "INFO").Count
        warn = @($items | Where-Object status -eq "WARN").Count
        fail = @($items | Where-Object status -eq "FAIL").Count
      }
    } |
    Sort-Object stage

  $failures = @($Results | Where-Object { $_.status -eq "FAIL" })
  $warnings = @($Results | Where-Object { $_.status -eq "WARN" })
  $infos = @($Results | Where-Object { $_.status -eq "INFO" })
  $targetHealth = @($Targets | ForEach-Object {
    $target = $_
    $dnsResult = $Results | Where-Object { $_.stage -eq "dns" -and $_.name -like "*resolve $target" } | Select-Object -Last 1
    $tcpResult = $Results | Where-Object { $_.stage -eq "tcp" -and $_.name -like "*tcp 443 $target" } | Select-Object -Last 1
    $tlsResult = $Results | Where-Object { $_.stage -eq "tls" -and $_.name -like "*tls $target" } | Select-Object -Last 1
    $httpResult = $Results | Where-Object { $_.stage -eq "http" -and $_.name -like "*https $target" } | Select-Object -Last 1

    [pscustomobject]@{
      target = $target
      dns = if ($dnsResult) { $dnsResult.status } else { "N/A" }
      tcp443 = if ($tcpResult) { $tcpResult.status } else { "N/A" }
      tls = if ($tlsResult) { $tlsResult.status } else { "N/A" }
      https = if ($httpResult) { $httpResult.status } else { "N/A" }
    }
  })

  $diagnosis = @()
  $httpFailures = @($Results | Where-Object { $_.stage -eq "http" -and $_.status -eq "FAIL" })
  $httpWarnings = @($Results | Where-Object { $_.stage -eq "http" -and $_.status -eq "WARN" })
  $lowerSecureFailures = @($Results | Where-Object { ($_.stage -eq "tcp" -or $_.stage -eq "tls") -and $_.status -eq "FAIL" })

  if ($failures.Count -eq 0 -and $warnings.Count -eq 0) {
    $diagnosis += "本次运行没有观察到阻断性问题。Codex/OpenAI 应用层路径在 DNS、TCP、TLS、HTTPS 层面都可达。"
  }
  else {
    if ($failures.stage -contains "local") {
      $diagnosis += "本机网卡或路由检查失败。更像是电脑本地网络配置问题。"
    }
    if ($failures.stage -contains "gateway") {
      $diagnosis += "网关检查失败。更像是局域网、Wi-Fi/网线、路由器侧不稳定。"
    }
    if ($failures.stage -contains "internet") {
      $diagnosis += "公网连通性检查失败。更像是运营商、上游路由，或本地网关之外的丢包/抖动。"
    }
    if ($failures.stage -contains "dns") {
      $diagnosis += "DNS 检查失败。Codex 可能在连接 OpenAI 端点之前就失败。"
    }
    if ($failures.stage -contains "tcp") {
      $diagnosis += "TCP 443 检查失败。HTTPS 应用流量可能被阻断、超时，或连接过程被中断。"
    }
    if ($failures.stage -contains "tls") {
      $diagnosis += "TLS 握手检查失败。代理、流量拦截软件、防火墙、证书问题，或不稳定连接都可能影响安全应用流量。"
    }
    if ($failures.stage -contains "http") {
      $diagnosis += "HTTPS 应用层检查失败。底层可能能通，但至少有一个目标的应用层访问不健康。"
    }
    if ($warnings.Count -gt 0) {
      $diagnosis += "观察到 WARN。它们不一定每次都会阻断 Codex，但很适合作为间歇性失败的候选原因。"
    }
    if ($lowerSecureFailures.Count -gt 0 -and $httpFailures.Count -eq 0 -and $httpWarnings.Count -eq 0) {
      $diagnosis += "虽然直接 TCP/TLS 探针失败，但 HTTPS 应用层检查仍然成功。这通常表示应用层路径是可达的，但直连 socket 握手可能较慢、被中间层接管、走了不同路径，或对超时/路径选择比较敏感。"
    }
  }

  return [pscustomobject]@{
    generatedAt = (Get-Date).ToString("o")
    targetHosts = $Targets
    dnsServers = $DnsServers
    durationSeconds = $DurationSeconds
    intervalSeconds = $IntervalSeconds
    totals = [pscustomobject]@{
      pass = @($Results | Where-Object status -eq "PASS").Count
      info = @($Results | Where-Object status -eq "INFO").Count
      warn = $warnings.Count
      fail = $failures.Count
    }
    byStage = $byStage
    targetHealth = $targetHealth
    likelyProblems = @($failures + $warnings | Select-Object stage, name, status, message, elapsedMs)
    notes = $infos | Select-Object stage, name, status, message
    diagnosis = $diagnosis
  }
}

function Write-HumanSummary {
  param(
    [object]$Summary,
    [string]$JsonPath,
    [string]$TextPath
  )

  $lines = [System.Collections.Generic.List[string]]::new()
  $lines.Add("Codex 网络全链路检查摘要")
  $lines.Add("生成时间：$($Summary.generatedAt)")
  $lines.Add("")
  $lines.Add("测了什么：")
  $lines.Add("- 本机网卡、IP 配置、默认路由、代理环境变量。")
  $lines.Add("- 本地网关是否可达，以及网关延迟。")
  $lines.Add("- 公共 DNS/IP 连通性：$($Summary.dnsServers -join ', ')。")
  $lines.Add("- 以下目标的 DNS 解析、TCP 443、TLS 握手、HTTPS 应用层可达性：$($Summary.targetHosts -join ', ')。")
  if ($Summary.durationSeconds -gt 0) {
    $lines.Add("- 持续采样：总时长 $($Summary.durationSeconds) 秒，每 $($Summary.intervalSeconds) 秒采一次。")
  }
  else {
    $lines.Add("- 单次采样。")
  }
  $lines.Add("")
  $lines.Add("分层健康度：")
  foreach ($stage in $Summary.byStage) {
    $lines.Add("- $($stage.stage): $($stage.status) (PASS $($stage.pass), INFO $($stage.info), WARN $($stage.warn), FAIL $($stage.fail))")
  }
  $lines.Add("")
  $lines.Add("目标访问结果：")
  foreach ($target in $Summary.targetHealth) {
    $lines.Add("- $($target.target): DNS $($target.dns), TCP443 $($target.tcp443), TLS $($target.tls), HTTPS $($target.https)")
  }
  $lines.Add("")
  $lines.Add("哪里有问题：")
  if ($Summary.likelyProblems.Count -eq 0) {
    $lines.Add("- 本次没有观察到 FAIL 或 WARN。")
  }
  else {
    foreach ($item in $Summary.likelyProblems) {
      $lines.Add("- [$($item.status)] $($item.stage) / $($item.name): $($item.message)")
    }
  }
  $lines.Add("")
  $lines.Add("结论：")
  foreach ($note in $Summary.diagnosis) {
    $lines.Add("- $note")
  }
  $lines.Add("")
  $lines.Add("报告位置：")
  $lines.Add("- JSON 明细：$JsonPath")
  $lines.Add("- 文本摘要：$TextPath")

  $text = $lines -join [Environment]::NewLine
  $text | Set-Content -Path $TextPath -Encoding UTF8
  Write-Host $text
}

New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$jsonPath = Join-Path $ReportDirectory "network-fullcheck-$stamp.json"
$textPath = Join-Path $ReportDirectory "network-fullcheck-$stamp-summary.txt"

$script:Results = [System.Collections.Generic.List[object]]::new()

if ($DurationSeconds -gt 0) {
  $started = Get-Date
  $passIndex = 1
  do {
    Invoke-OnePass -PassName "sample-$passIndex"
    $passIndex += 1
    $elapsed = ((Get-Date) - $started).TotalSeconds
    if ($elapsed -lt $DurationSeconds) {
      Start-Sleep -Seconds ([math]::Max(1, $IntervalSeconds))
    }
  } while (((Get-Date) - $started).TotalSeconds -lt $DurationSeconds)
}
else {
  Invoke-OnePass -PassName "single"
}

$summary = Get-Summary -Results @($script:Results)
$fullReport = [pscustomobject]@{
  summary = $summary
  results = @($script:Results)
}

$jsonFullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($jsonPath)
$textFullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($textPath)

$fullReport | ConvertTo-Json -Depth 12 | Set-Content -Path $jsonFullPath -Encoding UTF8
Write-HumanSummary -Summary $summary -JsonPath $jsonFullPath -TextPath $textFullPath
