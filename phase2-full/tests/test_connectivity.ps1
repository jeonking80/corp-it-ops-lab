<#
.SYNOPSIS
    Phase 2 VLAN 방화벽 정책 매트릭스(fw_test_matrix.csv) 기반 연결성 검증 스크립트

.DESCRIPTION
    현재 호스트가 속한 VLAN(-SourceVlan), 출발지 IP(-SourceHost), 스테이지(-Stage: ALL|M2_BASE|M3_SVC)에
    해당하는 방화벽 테스트 케이스를 선택해 TCP / UDP(DNS 53, NTP 123) / ICMP 프로브를 수행하고
    expected(ALLOW/DENY)와 비교합니다.
    TCP ConnectionRefused는 방화벽 드롭(DENY)이 아닌 REFUSED로 분리 기록하여 FAIL 판정하며,
    결과는 CSV 및 JSON 증적 파일로 저장하고 실패 시 종료 코드 2를 반환합니다.

.PARAMETER MatrixPath
    방화벽 테스트 매트릭스 CSV 파일 경로입니다. 기본값은 스크립트와 같은 폴더의 fw_test_matrix.csv입니다.

.PARAMETER SourceVlan
    실행할 출발지 VLAN 필터(예: HQ_CORP, SRV, MGMT, WG_VPN). 생략 시 모든 행을 대상으로 합니다.

.PARAMETER SourceHost
    동일 VLAN 내 다중 호스트(예: WG_VPN 10.10.99.10 vs .2, MGMT 10.10.10.15 vs .20)를 구분하는 출발지 호스트/IP 필터입니다.

.PARAMETER Stage
    테스트 단계 필터(ALL, M2_BASE, M3_SVC)입니다. WO-04에서는 M2_BASE, WO-05 완료 후에는 ALL을 지정합니다.

.PARAMETER SkipHostIpCheck
    지정 시 선택한 src_host IP가 현재 호스트의 활성 IPv4 인터페이스에 있는지 검증을 생략합니다.

.PARAMETER OutCsvPath
    결과가 반영된 CSV 출력 경로입니다. 생략 시 LogDir 아래에 타임스탬프 파일로 저장됩니다.

.PARAMETER LogDir
    JSON/CSV 증적 로그 저장 디렉터리입니다. 기본값은 phase2-full/evidence/fw_matrix입니다.

.PARAMETER TimeoutMs
    단일 프로브 타임아웃(밀리초)입니다. 기본값은 2000ms입니다.

.EXAMPLE
    .\test_connectivity.ps1 -SourceVlan HQ_CORP -Stage M2_BASE

.EXAMPLE
    .\test_connectivity.ps1 -SourceVlan WG_VPN -SourceHost 10.10.99.10 -Stage ALL
#>
[CmdletBinding()]
param(
    [string]$MatrixPath,
    [string]$SourceVlan,
    [string]$SourceHost,
    [ValidateSet('ALL', 'M2_BASE', 'M3_SVC')]
    [string]$Stage = 'ALL',
    [switch]$SkipHostIpCheck,
    [string]$OutCsvPath,
    [string]$LogDir,
    [ValidateRange(200, 30000)]
    [int]$TimeoutMs = 2000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Compare-MatrixRowResult {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('ALLOW', 'DENY')]
        [string]$Expected,

        [Parameter(Mandatory)]
        [string]$Actual
    )

    $normExpected = $Expected.Trim().ToUpperInvariant()
    $normActual = $Actual.Trim().ToUpperInvariant()
    $passed = ($normExpected -eq $normActual)

    [PSCustomObject]@{
        Expected = $normExpected
        Actual   = $normActual
        Passed   = $passed
        Status   = $(if ($passed) { 'PASS' } else { 'FAIL' })
    }
}

function Get-LocalActiveIpv4Address {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $addrs = New-Object System.Collections.Generic.List[string]
    $nics = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    foreach ($nic in $nics) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) {
            continue
        }
        $props = $nic.GetIPProperties()
        foreach ($uni in $props.UnicastAddresses) {
            if ($uni.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                $addrs.Add($uni.Address.IPAddressToString)
            }
        }
    }
    return ,$addrs.ToArray()
}

function Select-MatrixRow {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object[]]$Rows,

        [string]$SourceVlan,

        [string]$SourceHost,

        [ValidateSet('ALL', 'M2_BASE', 'M3_SVC')]
        [string]$Stage = 'ALL',

        [AllowEmptyCollection()]
        [string[]]$LocalIpAddresses,

        [switch]$SkipHostIpCheck
    )

    $filtered = @($Rows)
    if (-not [string]::IsNullOrWhiteSpace($SourceVlan)) {
        $targetVlan = $SourceVlan.Trim().ToUpperInvariant()
        $filtered = @($filtered | Where-Object { $_.src_vlan.Trim().ToUpperInvariant() -eq $targetVlan })
    }

    if ($Stage -ne 'ALL') {
        $normStage = $Stage.Trim().ToUpperInvariant()
        $filtered = @($filtered | Where-Object {
            $rowStageProp = $_.PSObject.Properties['stage']
            $rowStageVal = if ($null -ne $rowStageProp -and -not [string]::IsNullOrWhiteSpace([string]$rowStageProp.Value)) {
                ([string]$rowStageProp.Value).Trim().ToUpperInvariant()
            } else { 'M2_BASE' }
            $rowStageVal -eq $normStage
        })
    }

    if (-not [string]::IsNullOrWhiteSpace($SourceHost)) {
        $targetHost = $SourceHost.Trim().ToLowerInvariant()
        $filtered = @($filtered | Where-Object { $_.src_host.Trim().ToLowerInvariant() -eq $targetHost })
    }

    if ($filtered.Count -eq 0) {
        throw "No matching rows found in matrix for SourceVlan='$SourceVlan', SourceHost='$SourceHost', Stage='$Stage'."
    }

    $distinctHosts = @($filtered | ForEach-Object { $_.src_host.Trim() } | Select-Object -Unique)
    if ($distinctHosts.Count -gt 1) {
        throw "Multiple src_host entries matched ($($distinctHosts -join ', ')). Specify -SourceHost to ensure probes originate from the matching host."
    }

    $selectedHost = $distinctHosts[0]
    if (-not $SkipHostIpCheck -and $selectedHost -match '^\d{1,3}(?:\.\d{1,3}){3}$') {
        if (-not $PSBoundParameters.ContainsKey('LocalIpAddresses')) {
            $LocalIpAddresses = Get-LocalActiveIpv4Address
        }
        if ($null -eq $LocalIpAddresses -or ($LocalIpAddresses -notcontains $selectedHost)) {
            $activeList = if ($null -eq $LocalIpAddresses -or $LocalIpAddresses.Count -eq 0) { '<none>' } else { $LocalIpAddresses -join ', ' }
            throw "Source host mismatch: matrix src_host '$selectedHost' is not assigned to any active local IPv4 address ($activeList). Run on '$selectedHost' or pass -SkipHostIpCheck."
        }
    }

    return ,$filtered
}

function Test-DnsUdpProbe {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$TargetHost,

        [int]$TimeoutMs = 2000
    )

    $client = New-Object System.Net.Sockets.UdpClient
    try {
        $client.Client.ReceiveTimeout = $TimeoutMs
        $client.Client.SendTimeout = $TimeoutMs
        $client.Connect($TargetHost, 53)

        # Minimal DNS query header + question for "corp.internal" IN A
        [byte[]]$query = @(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x04, 0x63, 0x6F, 0x72, 0x70, 0x08, 0x69, 0x6E, 0x74, 0x65, 0x72, 0x6E, 0x61, 0x6C, 0x00,
            0x00, 0x01, 0x00, 0x01
        )
        [void]$client.Send($query, $query.Length)
        $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $response = $client.Receive([ref]$remoteEp)
        return ($null -ne $response -and $response.Length -ge 12)
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Test-NtpUdpProbe {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$TargetHost,

        [int]$TimeoutMs = 2000
    )

    $client = New-Object System.Net.Sockets.UdpClient
    try {
        $client.Client.ReceiveTimeout = $TimeoutMs
        $client.Client.SendTimeout = $TimeoutMs
        $client.Connect($TargetHost, 123)

        $ntpPacket = New-Object byte[] 48
        $ntpPacket[0] = 0x1B
        [void]$client.Send($ntpPacket, $ntpPacket.Length)
        $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $response = $client.Receive([ref]$remoteEp)
        return ($null -ne $response -and $response.Length -ge 48)
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Test-SingleConnectivityProbe {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$Destination,

        [Parameter(Mandatory)]
        [string]$Protocol,

        [Parameter(Mandatory)]
        [string]$Port,

        [int]$TimeoutMs = 2000
    )

    $normProto = $Protocol.Trim().ToUpperInvariant()
    $detail = ''
    $actual = 'DENY'

    switch ($normProto) {
        'TCP' {
            $portNum = [int]$Port
            $tcpClient = New-Object System.Net.Sockets.TcpClient
            try {
                $iar = $tcpClient.BeginConnect($Destination, $portNum, $null, $null)
                $waitOk = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
                if ($waitOk) {
                    $tcpClient.EndConnect($iar)
                    $actual = 'ALLOW'
                    $detail = "TCP ${Destination}:${portNum} connected"
                }
                else {
                    $actual = 'DENY'
                    $detail = "TCP ${Destination}:${portNum} dropped or timed out"
                }
            }
            catch {
                $ex = $_.Exception
                if ($null -ne $ex.InnerException -and $ex.InnerException -is [System.Net.Sockets.SocketException]) {
                    $ex = $ex.InnerException
                }
                if ($ex -is [System.Net.Sockets.SocketException] -and $ex.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
                    $actual = 'REFUSED'
                    $detail = "TCP ${Destination}:${portNum} actively refused (listener down; not dropped by firewall)"
                }
                elseif ($ex -is [System.Net.Sockets.SocketException]) {
                    $actual = 'DENY'
                    $detail = "TCP ${Destination}:${portNum} unreachable ($($ex.SocketErrorCode)): $($ex.Message)"
                }
                else {
                    $actual = 'DENY'
                    $detail = "TCP ${Destination}:${portNum} error: $($_.Exception.Message)"
                }
            }
            finally {
                $tcpClient.Close()
            }
        }
        'UDP' {
            $portNum = [int]$Port
            if ($portNum -eq 53) {
                $ok = Test-DnsUdpProbe -TargetHost $Destination -TimeoutMs $TimeoutMs
                $actual = $(if ($ok) { 'ALLOW' } else { 'DENY' })
                $detail = "UDP/53 DNS probe to ${Destination}: reachable=$ok"
            }
            elseif ($portNum -eq 123) {
                $ok = Test-NtpUdpProbe -TargetHost $Destination -TimeoutMs $TimeoutMs
                $actual = $(if ($ok) { 'ALLOW' } else { 'DENY' })
                $detail = "UDP/123 NTP probe to ${Destination}: reachable=$ok"
            }
            else {
                throw "Unsupported UDP test port '$Port'. Supported UDP probe ports: 53, 123."
            }
        }
        'ICMP' {
            $ping = New-Object System.Net.NetworkInformation.Ping
            try {
                $reply = $ping.Send($Destination, $TimeoutMs)
                $ok = ($null -ne $reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
                $actual = $(if ($ok) { 'ALLOW' } else { 'DENY' })
                $detail = "ICMP Echo to ${Destination}: status=$($reply.Status)"
            }
            catch {
                $actual = 'DENY'
                $detail = "ICMP Echo to ${Destination} error: $($_.Exception.Message)"
            }
            finally {
                $ping.Dispose()
            }
        }
        default {
            throw "Unsupported protocol '$Protocol' in firewall matrix."
        }
    }

    [PSCustomObject]@{
        Actual = $actual
        Detail = $detail
    }
}

function Invoke-ConnectivityMatrix {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$MatrixFile,

        [string]$FilterVlan,

        [string]$FilterHost,

        [ValidateSet('ALL', 'M2_BASE', 'M3_SVC')]
        [string]$FilterStage = 'ALL',

        [switch]$NoHostIpCheck,

        [string]$CsvOutFile,

        [Parameter(Mandatory)]
        [string]$EvidenceDir,

        [int]$ProbeTimeoutMs = 2000
    )

    if (-not (Test-Path -LiteralPath $MatrixFile)) {
        throw "Matrix CSV not found: $MatrixFile"
    }

    $allRows = @(Import-Csv -LiteralPath $MatrixFile)
    $rows = Select-MatrixRow `
        -Rows $allRows `
        -SourceVlan $FilterVlan `
        -SourceHost $FilterHost `
        -Stage $FilterStage `
        -SkipHostIpCheck:$NoHostIpCheck

    if (-not (Test-Path -LiteralPath $EvidenceDir)) {
        New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
    }

    $timestamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $vlanLabel = $(if ([string]::IsNullOrWhiteSpace($FilterVlan)) { 'ALL' } else { $FilterVlan.Trim().ToUpperInvariant() })
    $stageLabel = $FilterStage.Trim().ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($CsvOutFile)) {
        $CsvOutFile = Join-Path $EvidenceDir "fw_result_${vlanLabel}_${stageLabel}_${timestamp}.csv"
    }
    $jsonOutFile = Join-Path $EvidenceDir "fw_result_${vlanLabel}_${stageLabel}_${timestamp}.json"

    $results = New-Object System.Collections.Generic.List[object]
    $failCount = 0

    foreach ($row in $rows) {
        $rowStage = if ($row.PSObject.Properties['stage']) { [string]$row.stage } else { 'M2_BASE' }
        $probe = Test-SingleConnectivityProbe -Destination $row.dst -Protocol $row.proto -Port $row.port -TimeoutMs $ProbeTimeoutMs
        $cmp = Compare-MatrixRowResult -Expected $row.expected -Actual $probe.Actual
        if (-not $cmp.Passed) {
            $failCount++
        }

        $row.actual = $cmp.Actual
        $row.evidence = "$($cmp.Status): $($probe.Detail)"
        $results.Add([PSCustomObject]@{
            case_id  = $row.case_id
            src_vlan = $row.src_vlan
            src_host = $row.src_host
            dst      = $row.dst
            proto    = $row.proto
            port     = $row.port
            expected = $cmp.Expected
            actual   = $cmp.Actual
            status   = $cmp.Status
            evidence = $row.evidence
            stage    = $rowStage
        })

        Write-Information -MessageData ("[{0}] {1} ({2}/{3} -> {4}:{5}/{6}) Expected={7} Actual={8}" -f $cmp.Status, $row.case_id, $row.src_vlan, $row.src_host, $row.dst, $row.proto, $row.port, $cmp.Expected, $cmp.Actual) -InformationAction Continue
    }

    $results | Select-Object case_id, src_vlan, src_host, dst, proto, port, expected, actual, evidence, stage |
        Export-Csv -LiteralPath $CsvOutFile -NoTypeInformation -Encoding UTF8

    $summary = [PSCustomObject]@{
        timestamp  = (Get-Date).ToString('o')
        hostName   = $env:COMPUTERNAME
        sourceVlan = $vlanLabel
        sourceHost = $rows[0].src_host
        stage      = $stageLabel
        totalCases = $results.Count
        passed     = ($results.Count - $failCount)
        failed     = $failCount
        csvPath    = $CsvOutFile
        results    = $results.ToArray()
    }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $jsonOutFile -Encoding UTF8

    [PSCustomObject]@{
        Summary  = $summary
        JsonPath = $jsonOutFile
        CsvPath  = $CsvOutFile
        ExitCode = $(if ($failCount -gt 0) { 2 } else { 0 })
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($MatrixPath)) {
            $MatrixPath = Join-Path $PSScriptRoot 'fw_test_matrix.csv'
        }
        if ([string]::IsNullOrWhiteSpace($LogDir)) {
            $LogDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence/fw_matrix'
        }

        $outcome = Invoke-ConnectivityMatrix `
            -MatrixFile $MatrixPath `
            -FilterVlan $SourceVlan `
            -FilterHost $SourceHost `
            -FilterStage $Stage `
            -NoHostIpCheck:$SkipHostIpCheck `
            -CsvOutFile $OutCsvPath `
            -EvidenceDir $LogDir `
            -ProbeTimeoutMs $TimeoutMs
        Write-Information -MessageData ("Summary: Total={0}, Passed={1}, Failed={2}, JSON={3}" -f $outcome.Summary.totalCases, $outcome.Summary.passed, $outcome.Summary.failed, $outcome.JsonPath) -InformationAction Continue
        exit $outcome.ExitCode
    }
    catch {
        Write-Error -Message "Connectivity verification failed: $($_.Exception.Message)"
        exit 1
    }
}
