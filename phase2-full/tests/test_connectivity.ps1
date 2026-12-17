<#
.SYNOPSIS
    Phase 2 VLAN 방화벽 정책 매트릭스(fw_test_matrix.csv) 기반 연결성 검증 스크립트

.DESCRIPTION
    현재 호스트가 속한 VLAN(또는 지정한 -SourceVlan)에 해당하는 방화벽 테스트 케이스를 읽어
    TCP / UDP(DNS 53, NTP 123) / ICMP 연결성 프로브를 수행하고 expected(ALLOW/DENY)와 비교합니다.
    결과는 CSV 및 JSON 증적 파일로 저장하며, 테스트 케이스 실패 시 종료 코드 2를 반환합니다.

.PARAMETER MatrixPath
    방화벽 테스트 매트릭스 CSV 파일 경로입니다. 기본값은 스크립트와 같은 폴더의 fw_test_matrix.csv입니다.

.PARAMETER SourceVlan
    실행할 출발지 VLAN 필터(예: HQ_CORP, SRV, MGMT, WG_VPN). 생략 시 모든 행을 대상으로 합니다.

.PARAMETER OutCsvPath
    결과가 반영된 CSV 출력 경로입니다. 생략 시 LogDir 아래에 타임스탬프 파일로 저장됩니다.

.PARAMETER LogDir
    JSON/CSV 증적 로그 저장 디렉터리입니다. 기본값은 phase2-full/evidence/fw_matrix입니다.

.PARAMETER TimeoutMs
    단일 프로브 타임아웃(밀리초)입니다. 기본값은 2000ms입니다.

.EXAMPLE
    .\test_connectivity.ps1 -SourceVlan HQ_CORP

.EXAMPLE
    .\test_connectivity.ps1 -SourceVlan SRV -TimeoutMs 1500
#>
[CmdletBinding()]
param(
    [string]$MatrixPath,
    [string]$SourceVlan,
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
    $reachable = $false

    switch ($normProto) {
        'TCP' {
            $portNum = [int]$Port
            $tcpClient = New-Object System.Net.Sockets.TcpClient
            try {
                $iar = $tcpClient.BeginConnect($Destination, $portNum, $null, $null)
                $waitOk = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
                if ($waitOk -and $tcpClient.Connected) {
                    $tcpClient.EndConnect($iar)
                    $reachable = $true
                    $detail = "TCP ${Destination}:${portNum} connected"
                }
                else {
                    $detail = "TCP ${Destination}:${portNum} blocked or timed out"
                }
            }
            catch {
                $detail = "TCP ${Destination}:${portNum} error: $($_.Exception.Message)"
            }
            finally {
                $tcpClient.Close()
            }
        }
        'UDP' {
            $portNum = [int]$Port
            if ($portNum -eq 53) {
                $reachable = Test-DnsUdpProbe -TargetHost $Destination -TimeoutMs $TimeoutMs
                $detail = "UDP/53 DNS probe to ${Destination}: reachable=$reachable"
            }
            elseif ($portNum -eq 123) {
                $reachable = Test-NtpUdpProbe -TargetHost $Destination -TimeoutMs $TimeoutMs
                $detail = "UDP/123 NTP probe to ${Destination}: reachable=$reachable"
            }
            else {
                throw "Unsupported UDP test port '$Port'. Supported UDP probe ports: 53, 123."
            }
        }
        'ICMP' {
            $ping = New-Object System.Net.NetworkInformation.Ping
            try {
                $reply = $ping.Send($Destination, $TimeoutMs)
                $reachable = ($null -ne $reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
                $detail = "ICMP Echo to ${Destination}: status=$($reply.Status)"
            }
            catch {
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
        Actual = $(if ($reachable) { 'ALLOW' } else { 'DENY' })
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

        [string]$CsvOutFile,

        [Parameter(Mandatory)]
        [string]$EvidenceDir,

        [int]$ProbeTimeoutMs = 2000
    )

    if (-not (Test-Path -LiteralPath $MatrixFile)) {
        throw "Matrix CSV not found: $MatrixFile"
    }

    $rows = @(Import-Csv -LiteralPath $MatrixFile)
    if (-not [string]::IsNullOrWhiteSpace($FilterVlan)) {
        $targetVlan = $FilterVlan.Trim().ToUpperInvariant()
        $rows = @($rows | Where-Object { $_.src_vlan.Trim().ToUpperInvariant() -eq $targetVlan })
    }

    if ($rows.Count -eq 0) {
        throw "No matching rows found in '$MatrixFile' for SourceVlan='$FilterVlan'."
    }

    if (-not (Test-Path -LiteralPath $EvidenceDir)) {
        New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
    }

    $timestamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $vlanLabel = $(if ([string]::IsNullOrWhiteSpace($FilterVlan)) { 'ALL' } else { $FilterVlan.Trim().ToUpperInvariant() })
    if ([string]::IsNullOrWhiteSpace($CsvOutFile)) {
        $CsvOutFile = Join-Path $EvidenceDir "fw_result_${vlanLabel}_${timestamp}.csv"
    }
    $jsonOutFile = Join-Path $EvidenceDir "fw_result_${vlanLabel}_${timestamp}.json"

    $results = New-Object System.Collections.Generic.List[object]
    $failCount = 0

    foreach ($row in $rows) {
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
        })

        Write-Information -MessageData ("[{0}] {1} ({2} -> {3}:{4}/{5}) Expected={6} Actual={7}" -f $cmp.Status, $row.case_id, $row.src_vlan, $row.dst, $row.proto, $row.port, $cmp.Expected, $cmp.Actual) -InformationAction Continue
    }

    $results | Select-Object case_id, src_vlan, src_host, dst, proto, port, expected, actual, evidence |
        Export-Csv -LiteralPath $CsvOutFile -NoTypeInformation -Encoding UTF8

    $summary = [PSCustomObject]@{
        timestamp  = (Get-Date).ToString('o')
        hostName   = $env:COMPUTERNAME
        sourceVlan = $vlanLabel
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

        $outcome = Invoke-ConnectivityMatrix -MatrixFile $MatrixPath -FilterVlan $SourceVlan -CsvOutFile $OutCsvPath -EvidenceDir $LogDir -ProbeTimeoutMs $TimeoutMs
        Write-Information -MessageData ("Summary: Total={0}, Passed={1}, Failed={2}, JSON={3}" -f $outcome.Summary.totalCases, $outcome.Summary.passed, $outcome.Summary.failed, $outcome.JsonPath) -InformationAction Continue
        exit $outcome.ExitCode
    }
    catch {
        Write-Error -Message "Connectivity verification failed: $($_.Exception.Message)"
        exit 1
    }
}
