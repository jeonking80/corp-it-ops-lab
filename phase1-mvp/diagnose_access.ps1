<#
.SYNOPSIS
    Client-side 5-step SMB access diagnostic script for CORP-PC-001 (Phase 1 MVP).

.DESCRIPTION
    Runs under standard (non-administrator) user privileges on CORP-PC-001 to isolate
    the root cause of file-share access failure in strict order:
      Step 0: Collect IP configuration (informational)
      Step 1: Ping default gateway -> Exit 40 on failure (base network fault / escalation)
      Step 2: Resolve ServerName and compare to ExpectedIP -> Exit 10 on mismatch (Cause A: DNS/hosts)
      Step 3: Test TCP 445 against ExpectedIP -> Exit 20 on failure (Cause B: TCP 445 blocked)
      Step 4: Attempt share listing (\\ServerName\ShareName) -> Exit 30 on UnauthorizedAccessException
              (Cause C candidate: inspect SMB Share & NTFS permissions separately on server)
      All OK -> Exit 0

    Saves a structured JSON diagnostic log under LogDir.

.PARAMETER ServerName
    Target file server hostname. Defaults to 'CORP-FS-01'.

.PARAMETER ExpectedIP
    Expected IPv4 address for the file server. Defaults to '10.10.30.20'.

.PARAMETER ShareName
    SMB share name to test. Defaults to 'CAD_Release'.

.PARAMETER GatewayIP
    Optional explicit default gateway IPv4 address. Auto-detected if omitted.

.PARAMETER LogDir
    Directory where diag_<yyyyMMdd-HHmmss>.json is written. Defaults to '.\evidence'.

.EXAMPLE
    .\diagnose_access.ps1 -ServerName CORP-FS-01 -ExpectedIP 10.10.30.20 -ShareName CAD_Release -LogDir .\evidence

.EXAMPLE
    .\diagnose_access.ps1
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$ServerName = 'CORP-FS-01',

    [Parameter()]
    [string]$ExpectedIP = '10.10.30.20',

    [Parameter()]
    [string]$ShareName = 'CAD_Release',

    [Parameter()]
    [string]$GatewayIP = '',

    [Parameter()]
    [string]$LogDir = '.\evidence'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-DiagnosisResult {
    <#
    .SYNOPSIS
        Pure decision function that classifies diagnostic probe results into cause and exit code.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [bool]$GatewayPingOk,

        [Parameter(Mandatory)]
        [bool]$NameResolutionOk,

        [Parameter(Mandatory)]
        [bool]$Tcp445Ok,

        [Parameter(Mandatory)]
        [bool]$ShareAccessOk,

        [Parameter()]
        [string]$ShareErrorType = '',

        [Parameter()]
        [string]$ShareErrorMessage = ''
    )

    if (-not $GatewayPingOk) {
        return [PSCustomObject]@{
            ExitCode   = 40
            CauseCode  = 'NET_BASE'
            Verdict    = '네트워크 기본 장애 (게이트웨이 응답 없음 — 상위 네트워크 에스컬레이션 필요)'
            NextAction = '로컬 NIC 링크, IP/서브넷/게이트웨이 설정 및 하이퍼바이저 NAT 스위치를 점검하세요.'
        }
    }

    if (-not $NameResolutionOk) {
        return [PSCustomObject]@{
            ExitCode   = 10
            CauseCode  = 'CAUSE_A_DNS'
            Verdict    = '원인 A: DNS/이름 해석 오설정 (해석된 IP가 기대 IP와 불일치하거나 해석 실패)'
            NextAction = '클라이언트 hosts 파일(C:\Windows\System32\drivers\etc\hosts) 또는 DNS 레코드와 캐시를 확인하세요.'
        }
    }

    if (-not $Tcp445Ok) {
        return [PSCustomObject]@{
            ExitCode   = 20
            CauseCode  = 'CAUSE_B_TCP445'
            Verdict    = '원인 B: TCP 445 차단 (방화벽 또는 SMB 서비스 수신 불가)'
            NextAction = '파일서버 인바운드 방화벽 규칙(TCP 445)과 Server(LanmanServer) 서비스 상태를 확인하세요.'
        }
    }

    if (-not $ShareAccessOk) {
        $isAccessDenied = (
            ($ShareErrorType -match 'UnauthorizedAccessException') -or
            ($ShareErrorMessage -match '(?i)Access is denied|액세스가 거부|UnauthorizedAccess')
        )
        if ($isAccessDenied) {
            return [PSCustomObject]@{
                ExitCode   = 30
                CauseCode  = 'CAUSE_C_PERMISSION_CANDIDATE'
                Verdict    = '원인 C 후보: 권한 거부 — 서버에서 SMB 공유 권한과 NTFS 파일 권한을 분리 점검 필요'
                NextAction = 'CORP-FS-01에서 check_share_acl.ps1을 실행해 공유 권한과 NTFS 권한을 각각 확인한 뒤 누락된 최소 권한만 복구하고, 클라이언트에서 net use * /delete /y 후 재검증하세요.'
            }
        }

        return [PSCustomObject]@{
            ExitCode   = 1
            CauseCode  = 'SHARE_UNKNOWN_ERROR'
            Verdict    = "예기치 못한 공유 접근 오류 ($ShareErrorType): $ShareErrorMessage"
            NextAction = '공유 이름 존재 여부, SMB 세션 캐시(net use), 서버 이벤트 로그를 확인하세요.'
        }
    }

    return [PSCustomObject]@{
        ExitCode   = 0
        CauseCode  = 'OK'
        Verdict    = '정상 (게이트웨이, 이름 해석, TCP 445, 공유폴더 열람 모두 성공)'
        NextAction = '추가 조치 불필요. 필요 시 CAD_Source 접근 거부(이중 검증)를 함께 확인하세요.'
    }
}

function Invoke-AccessDiagnosis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ServerName,

        [Parameter(Mandatory)]
        [string]$ExpectedIP,

        [Parameter(Mandatory)]
        [string]$ShareName,

        [Parameter()]
        [string]$GatewayIP = '',

        [Parameter(Mandatory)]
        [string]$LogDir
    )

    $totalWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $steps = New-Object System.Collections.Generic.List[PSCustomObject]
    $uncPath = "\\$ServerName\$ShareName"

    # Step 0: Collect IP Configuration
    $step0Watch = [System.Diagnostics.Stopwatch]::StartNew()
    $ipConfigSummary = @()
    $detectedGateway = $GatewayIP
    try {
        $configs = @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4Address })
        foreach ($cfg in $configs) {
            $gw = if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway.NextHop } else { '' }
            if ([string]::IsNullOrWhiteSpace($detectedGateway) -and -not [string]::IsNullOrWhiteSpace($gw)) {
                $detectedGateway = $gw
            }
            $ipConfigSummary += [PSCustomObject]@{
                InterfaceAlias = $cfg.InterfaceAlias
                IPv4Address    = ($cfg.IPv4Address | Select-Object -ExpandProperty IPAddress) -join ', '
                Gateway        = $gw
                DnsServers     = ($cfg.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses) -join ', '
            }
        }
        $steps.Add([PSCustomObject]@{
                Step       = 0
                Name       = 'IPConfig'
                Status     = 'INFO'
                DurationMs = $step0Watch.ElapsedMilliseconds
                Detail     = $ipConfigSummary
            })
    } catch {
        $steps.Add([PSCustomObject]@{
                Step       = 0
                Name       = 'IPConfig'
                Status     = 'WARN'
                DurationMs = $step0Watch.ElapsedMilliseconds
                Detail     = $_.Exception.Message
            })
    }

    if ([string]::IsNullOrWhiteSpace($detectedGateway)) {
        $detectedGateway = '10.10.30.1'
    }

    # Step 1: Gateway Ping
    $step1Watch = [System.Diagnostics.Stopwatch]::StartNew()
    $gatewayOk = $false
    $gatewayDetail = ''
    try {
        $gatewayOk = [bool](Test-Connection -ComputerName $detectedGateway -Count 2 -Quiet -ErrorAction Stop)
        $gatewayDetail = if ($gatewayOk) { "Gateway $detectedGateway responded." } else { "Gateway $detectedGateway did not respond." }
    } catch {
        $gatewayOk = $false
        $gatewayDetail = $_.Exception.Message
    }
    $steps.Add([PSCustomObject]@{
            Step       = 1
            Name       = 'GatewayPing'
            Status     = if ($gatewayOk) { 'OK' } else { 'FAIL' }
            Target     = $detectedGateway
            DurationMs = $step1Watch.ElapsedMilliseconds
            Detail     = $gatewayDetail
        })

    # Step 2: Name Resolution (runs only if Step 1 passed)
    $nameOk = $false
    $resolvedIPs = @()
    if ($gatewayOk) {
        $step2Watch = [System.Diagnostics.Stopwatch]::StartNew()
        $nameDetail = ''
        try {
            $addresses = [System.Net.Dns]::GetHostAddresses($ServerName)
            $resolvedIPs = @($addresses | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object { $_.IPAddressToString })
            $nameOk = ($resolvedIPs -contains $ExpectedIP)
            if ($nameOk) {
                $nameDetail = "Resolved $ServerName -> $($resolvedIPs -join ', ') (matches $ExpectedIP)."
            } else {
                $nameDetail = "Resolved $ServerName -> '$($resolvedIPs -join ', ')' (expected $ExpectedIP)."
            }
        } catch {
            $nameOk = $false
            $nameDetail = $_.Exception.Message
        }
        $steps.Add([PSCustomObject]@{
                Step        = 2
                Name        = 'NameResolution'
                Status      = if ($nameOk) { 'OK' } else { 'FAIL' }
                Target      = $ServerName
                ExpectedIP  = $ExpectedIP
                ResolvedIPs = $resolvedIPs
                DurationMs  = $step2Watch.ElapsedMilliseconds
                Detail      = $nameDetail
            })
    } else {
        $steps.Add([PSCustomObject]@{
                Step       = 2
                Name       = 'NameResolution'
                Status     = 'SKIPPED'
                DurationMs = 0
                Detail     = 'Skipped because GatewayPing failed.'
            })
    }

    # Step 3: TCP 445 test against ExpectedIP (runs only if Step 2 passed)
    $tcpOk = $false
    if ($gatewayOk -and $nameOk) {
        $step3Watch = [System.Diagnostics.Stopwatch]::StartNew()
        $tcpDetail = ''
        try {
            $tnc = Test-NetConnection -ComputerName $ExpectedIP -Port 445 -WarningAction SilentlyContinue
            $tcpOk = [bool]$tnc.TcpTestSucceeded
            $tcpDetail = if ($tcpOk) { "TCP 445 to $ExpectedIP succeeded." } else { "TCP 445 to $ExpectedIP failed." }
        } catch {
            $tcpOk = $false
            $tcpDetail = $_.Exception.Message
        }
        $steps.Add([PSCustomObject]@{
                Step       = 3
                Name       = 'Tcp445Check'
                Status     = if ($tcpOk) { 'OK' } else { 'FAIL' }
                Target     = "${ExpectedIP}:445"
                DurationMs = $step3Watch.ElapsedMilliseconds
                Detail     = $tcpDetail
            })
    } else {
        $steps.Add([PSCustomObject]@{
                Step       = 3
                Name       = 'Tcp445Check'
                Status     = 'SKIPPED'
                DurationMs = 0
                Detail     = 'Skipped due to earlier failure.'
            })
    }

    # Step 4: Share access check (runs only if Step 3 passed)
    $shareOk = $false
    $shareErrType = ''
    $shareErrMsg = ''
    if ($gatewayOk -and $nameOk -and $tcpOk) {
        $step4Watch = [System.Diagnostics.Stopwatch]::StartNew()
        $shareDetail = ''
        try {
            $items = @(Get-ChildItem -LiteralPath $uncPath -ErrorAction Stop)
            $shareOk = $true
            $shareDetail = "Listed $uncPath successfully ($($items.Count) item(s))."
        } catch {
            $shareOk = $false
            $shareErrType = $_.Exception.GetType().FullName
            $shareErrMsg = $_.Exception.Message
            $shareDetail = "$($shareErrType): $shareErrMsg"
        }
        $steps.Add([PSCustomObject]@{
                Step       = 4
                Name       = 'ShareAccess'
                Status     = if ($shareOk) { 'OK' } else { 'FAIL' }
                Target     = $uncPath
                DurationMs = $step4Watch.ElapsedMilliseconds
                Detail     = $shareDetail
            })
    } else {
        $steps.Add([PSCustomObject]@{
                Step       = 4
                Name       = 'ShareAccess'
                Status     = 'SKIPPED'
                DurationMs = 0
                Detail     = 'Skipped due to earlier failure.'
            })
    }

    $totalWatch.Stop()
    $decision = Resolve-DiagnosisResult `
        -GatewayPingOk $gatewayOk `
        -NameResolutionOk $nameOk `
        -Tcp445Ok $tcpOk `
        -ShareAccessOk $shareOk `
        -ShareErrorType $shareErrType `
        -ShareErrorMessage $shareErrMsg

    $timestamp = Get-Date
    $report = [PSCustomObject]@{
        Timestamp       = $timestamp.ToString('o')
        HostName        = [System.Environment]::MachineName
        UserName        = [System.Environment]::UserName
        ServerName      = $ServerName
        ExpectedIP      = $ExpectedIP
        ShareName       = $ShareName
        UncPath         = $uncPath
        TotalDurationMs = $totalWatch.ElapsedMilliseconds
        CauseCode       = $decision.CauseCode
        Verdict         = $decision.Verdict
        NextAction      = $decision.NextAction
        ExitCode        = $decision.ExitCode
        Steps           = @($steps)
    }

    if (-not (Test-Path -LiteralPath $LogDir)) {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    }
    $logFileName = "diag_$($timestamp.ToString('yyyyMMdd-HHmmss')).json"
    $logFilePath = Join-Path -Path $LogDir -ChildPath $logFileName
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $logFilePath -Encoding UTF8

    Write-Information -MessageData "=== Access Diagnosis Summary ($uncPath) ===" -InformationAction Continue
    foreach ($s in $steps) {
        $line = "[{0}] Step {1} ({2}) - {3}ms : {4}" -f $s.Status, $s.Step, $s.Name, $s.DurationMs, ($s.Detail | Out-String).Trim()
        Write-Information -MessageData $line -InformationAction Continue
    }
    Write-Information -MessageData "Verdict    : $($decision.Verdict)" -InformationAction Continue
    Write-Information -MessageData "NextAction : $($decision.NextAction)" -InformationAction Continue
    Write-Information -MessageData "ExitCode   : $($decision.ExitCode)" -InformationAction Continue
    Write-Information -MessageData "LogFile    : $logFilePath" -InformationAction Continue

    return $report
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $result = Invoke-AccessDiagnosis `
            -ServerName $ServerName `
            -ExpectedIP $ExpectedIP `
            -ShareName $ShareName `
            -GatewayIP $GatewayIP `
            -LogDir $LogDir
        exit $result.ExitCode
    } catch {
        Write-Error "Unexpected diagnostic error: $($_.Exception.Message)"
        exit 1
    }
}
