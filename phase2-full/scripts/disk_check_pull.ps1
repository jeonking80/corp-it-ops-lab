<#
.SYNOPSIS
    관리망(MGMT) Pull 방식 서버 디스크 사용량 점검 및 임계치 판정 스크립트

.DESCRIPTION
    SRV -> MGMT 역방향 차단 정책을 유지하면서 MGMT 또는 백업 서버(CORP-BK-01)가
    대상 호스트로 WinRM(5985) 또는 SSH(22) 접속해 디스크 사용률을 수집하고
    WARN(80%) / CRIT(90%) 임계치를 판정합니다.
    결과는 JSON 리포트로 저장되며, CRIT 또는 수집 실패 발생 시 선택적으로 Webhook 알림을 전송합니다.

.PARAMETER Targets
    점검 대상 호스트 배열(Host, Address, OsType: Windows|Linux|Local|LocalLinux). 생략 시 CollectorHost 기준 기본 Phase 2 서버 목록을 사용합니다.

.PARAMETER CollectorHost
    스크립트 실행 주체 호스트입니다(CORP-BK-01 또는 CORP-MGMT-DOCKER). 기본값은 CORP-BK-01(10.10.10.20)입니다.

.PARAMETER WindowsCredential
    원격 Windows 호스트 WinRM(5985) 조회에 사용할 자격 증명입니다.

.PARAMETER SshUser
    원격 Linux 호스트 SSH(22) 조회에 사용할 사용자 이름입니다.

.PARAMETER SshKeyPath
    원격 Linux 호스트 SSH 개인키 파일 경로입니다(선택).

.PARAMETER WarnPercent
    경고(WARN) 임계치(%)입니다. 기본값은 80입니다.

.PARAMETER CritPercent
    심각(CRIT) 임계치(%)입니다. 기본값은 90입니다.

.PARAMETER WebhookUrl
    CRIT 또는 실패 발생 시 알림을 보낼 Webhook URL(Discord/Slack 호환)입니다(선택).

.PARAMETER LogDir
    JSON 점검 결과를 저장할 디렉터리입니다. 기본값은 phase2-full/evidence/disk_check입니다.

.EXAMPLE
    .\disk_check_pull.ps1 -CollectorHost CORP-BK-01 -WarnPercent 80 -CritPercent 90

.EXAMPLE
    .\disk_check_pull.ps1 -CollectorHost CORP-MGMT-DOCKER -WindowsCredential (Get-Credential)
#>
[CmdletBinding()]
param(
    [object[]]$Targets,
    [ValidateSet('CORP-BK-01', 'CORP-MGMT-DOCKER')]
    [string]$CollectorHost = 'CORP-BK-01',
    [PSCredential]$WindowsCredential,
    [string]$SshUser = 'opsadmin',
    [string]$SshKeyPath,
    [ValidateRange(1, 99)]
    [double]$WarnPercent = 80,
    [ValidateRange(2, 100)]
    [double]$CritPercent = 90,
    [string]$WebhookUrl,
    [string]$LogDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-DiskAlertStatus {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [double]$UsedPercent,

        [double]$WarnPercent = 80,

        [double]$CritPercent = 90
    )

    if ($UsedPercent -ge $CritPercent) {
        return 'CRIT'
    }
    if ($UsedPercent -ge $WarnPercent) {
        return 'WARN'
    }
    return 'OK'
}

function Get-DefaultDiskTarget {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [ValidateSet('CORP-BK-01', 'CORP-MGMT-DOCKER')]
        [string]$CollectorHost = 'CORP-BK-01'
    )

    if ($CollectorHost -eq 'CORP-MGMT-DOCKER') {
        return @(
            [PSCustomObject]@{ Host = 'CORP-DC-01'; Address = '10.10.20.10'; OsType = 'Windows' },
            [PSCustomObject]@{ Host = 'CORP-FS-01'; Address = '10.10.20.20'; OsType = 'Windows' },
            [PSCustomObject]@{ Host = 'CORP-DB-01'; Address = '10.10.25.10'; OsType = 'Windows' },
            [PSCustomObject]@{ Host = 'CORP-BK-01'; Address = '10.10.10.20'; OsType = 'Windows' },
            [PSCustomObject]@{ Host = 'CORP-MGMT-DOCKER'; Address = '127.0.0.1'; OsType = 'LocalLinux' }
        )
    }

    return @(
        [PSCustomObject]@{ Host = 'CORP-DC-01'; Address = '10.10.20.10'; OsType = 'Windows' },
        [PSCustomObject]@{ Host = 'CORP-FS-01'; Address = '10.10.20.20'; OsType = 'Windows' },
        [PSCustomObject]@{ Host = 'CORP-DB-01'; Address = '10.10.25.10'; OsType = 'Windows' },
        [PSCustomObject]@{ Host = 'CORP-MGMT-DOCKER'; Address = '10.10.10.15'; OsType = 'Linux' },
        [PSCustomObject]@{ Host = 'CORP-BK-01'; Address = '127.0.0.1'; OsType = 'Local' }
    )
}

function Get-WindowsVolumeSample {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string]$Address,

        [PSCredential]$Credential,

        [switch]$LocalOnly
    )

    $scriptBlock = {
        [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object {
            $sizeGb = [math]::Round(($_.TotalSize / 1GB), 2)
            $freeGb = [math]::Round(($_.AvailableFreeSpace / 1GB), 2)
            $usedPct = if ($_.TotalSize -gt 0) {
                [math]::Round((($_.TotalSize - $_.AvailableFreeSpace) / $_.TotalSize) * 100.0, 2)
            }
            else { 0.0 }
            [PSCustomObject]@{
                Volume      = $_.Name.TrimEnd('\')
                SizeGB      = $sizeGb
                FreeGB      = $freeGb
                UsedPercent = $usedPct
            }
        }
    }

    if ($LocalOnly) {
        return @(& $scriptBlock)
    }

    $invokeParams = @{
        ComputerName = $Address
        ScriptBlock  = $scriptBlock
        ErrorAction  = 'Stop'
    }
    if ($null -ne $Credential) {
        $invokeParams.Credential = $Credential
        $invokeParams.Authentication = 'Negotiate'
    }
    return @(Invoke-Command @invokeParams)
}

function ConvertFrom-DfOutput {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$RawLines
    )

    $volumes = New-Object System.Collections.Generic.List[object]
    foreach ($line in $RawLines) {
        $trimmed = "$line".Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed -match '^Filesystem\s+') { continue }
        $cols = $trimmed -split '\s+'
        if ($cols.Count -ge 6 -and $cols[1] -match '^(\d+(?:\.\d+)?)G?$' -and $cols[3] -match '^(\d+(?:\.\d+)?)G?$' -and $cols[4] -match '^(\d+(?:\.\d+)?)%?$') {
            $sizeGb = [double]($cols[1] -replace '[^0-9.]', '')
            $freeGb = [double]($cols[3] -replace '[^0-9.]', '')
            $usedPct = [double]($cols[4] -replace '[^0-9.]', '')
            $mountPoint = ($cols[5..($cols.Count - 1)] -join ' ')
            $volumes.Add([PSCustomObject]@{
                Volume      = $mountPoint
                SizeGB      = $sizeGb
                FreeGB      = $freeGb
                UsedPercent = $usedPct
            })
        }
    }
    return ,$volumes.ToArray()
}

function Get-LocalLinuxVolumeSample {
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $prevEap = $ErrorActionPreference
    $rawOutput = @()
    try {
        $ErrorActionPreference = 'Continue'
        $rawOutput = @(& df -P -BG -x tmpfs -x devtmpfs -x efivarfs 2>&1)
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($LASTEXITCODE -ne 0) {
        $errMsg = ($rawOutput | ForEach-Object { "$_" }) -join ' '
        throw "Local df probe failed (exit=$LASTEXITCODE): $errMsg"
    }

    $stdoutLines = @($rawOutput | Where-Object { $_ -is [string] })
    if ($stdoutLines.Count -eq 0) {
        $stdoutLines = @($rawOutput | ForEach-Object { "$_" })
    }
    return ,(ConvertFrom-DfOutput -RawLines $stdoutLines)
}

function Get-LinuxVolumeSample {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string]$Address,

        [Parameter(Mandatory)]
        [string]$User,

        [string]$KeyPath
    )

    $sshArgs = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', '-o', 'StrictHostKeyChecking=accept-new')
    if (-not [string]::IsNullOrWhiteSpace($KeyPath)) {
        $sshArgs += @('-i', $KeyPath)
    }
    $sshArgs += @("${User}@${Address}", 'df -P -BG -x tmpfs -x devtmpfs -x efivarfs')

    $prevEap = $ErrorActionPreference
    $rawOutput = @()
    try {
        $ErrorActionPreference = 'Continue'
        $rawOutput = @(& ssh @sshArgs 2>&1)
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($LASTEXITCODE -ne 0) {
        $errMsg = ($rawOutput | ForEach-Object { "$_" }) -join ' '
        throw "SSH disk probe failed for ${Address}: $errMsg"
    }

    $stdoutLines = @($rawOutput | Where-Object { $_ -is [string] })
    if ($stdoutLines.Count -eq 0) {
        $stdoutLines = @($rawOutput | ForEach-Object { "$_" })
    }
    return ,(ConvertFrom-DfOutput -RawLines $stdoutLines)
}

function Send-DiskAlertWebhook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Url,

        [Parameter(Mandatory)]
        [string]$MessageText
    )

    $payload = @{ content = $MessageText } | ConvertTo-Json -Compress
    Invoke-RestMethod -Uri $Url -Method Post -ContentType 'application/json' -Body $payload -TimeoutSec 10 | Out-Null
}

function Invoke-PullDiskCheck {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [object[]]$TargetList,

        [PSCredential]$WinCredential,

        [string]$LinuxUser = 'opsadmin',

        [string]$LinuxKeyPath,

        [double]$WarnThreshold = 80,

        [double]$CritThreshold = 90,

        [string]$AlertWebhookUrl,

        [Parameter(Mandatory)]
        [string]$EvidenceDir
    )

    $results = New-Object System.Collections.Generic.List[object]
    $hasCriticalOrError = $false

    foreach ($target in $TargetList) {
        try {
            $volumes = switch ($target.OsType) {
                'Local'      { Get-WindowsVolumeSample -Address $target.Address -LocalOnly }
                'LocalLinux' { Get-LocalLinuxVolumeSample }
                'Windows'    { Get-WindowsVolumeSample -Address $target.Address -Credential $WinCredential }
                'Linux'      { Get-LinuxVolumeSample -Address $target.Address -User $LinuxUser -KeyPath $LinuxKeyPath }
                default      { throw "Unsupported OsType '$($target.OsType)' for host '$($target.Host)'." }
            }

            foreach ($vol in $volumes) {
                $status = Get-DiskAlertStatus -UsedPercent $vol.UsedPercent -WarnPercent $WarnThreshold -CritPercent $CritThreshold
                if ($status -eq 'CRIT') {
                    $hasCriticalOrError = $true
                }
                $results.Add([PSCustomObject]@{
                    host        = $target.Host
                    address     = $target.Address
                    volume      = $vol.Volume
                    sizeGB      = $vol.SizeGB
                    freeGB      = $vol.FreeGB
                    usedPercent = $vol.UsedPercent
                    status      = $status
                    error       = $null
                })
                Write-Information -MessageData ("[{0}] {1} ({2}) {3}: {4}% used ({5}GB free)" -f $status, $target.Host, $target.Address, $vol.Volume, $vol.UsedPercent, $vol.FreeGB) -InformationAction Continue
            }
        }
        catch {
            $hasCriticalOrError = $true
            $results.Add([PSCustomObject]@{
                host        = $target.Host
                address     = $target.Address
                volume      = '-'
                sizeGB      = 0
                freeGB      = 0
                usedPercent = 0
                status      = 'ERROR'
                error       = $_.Exception.Message
            })
            Write-Warning ("{0} ({1}) check failed: {2}" -f $target.Host, $target.Address, $_.Exception.Message)
        }
    }

    if (-not (Test-Path -LiteralPath $EvidenceDir)) {
        New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
    }
    $logFile = Join-Path $EvidenceDir ("disk_check_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
    $report = [PSCustomObject]@{
        timestamp   = (Get-Date).ToString('o')
        collector   = $env:COMPUTERNAME
        warnPercent = $WarnThreshold
        critPercent = $CritThreshold
        results     = $results.ToArray()
    }
    $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $logFile -Encoding UTF8

    if ($hasCriticalOrError -and -not [string]::IsNullOrWhiteSpace($AlertWebhookUrl)) {
        $alertRows = @($results | Where-Object { $_.status -in @('CRIT', 'ERROR') } | ForEach-Object { "$($_.host) $($_.volume) [$($_.status): $($_.usedPercent)% $($_.error)]" })
        Send-DiskAlertWebhook -Url $AlertWebhookUrl -MessageText ("CORP Disk Alert: " + ($alertRows -join '; '))
    }

    [PSCustomObject]@{
        Report   = $report
        LogPath  = $logFile
        ExitCode = $(if ($hasCriticalOrError) { 2 } else { 0 })
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($CritPercent -le $WarnPercent) {
            throw 'CritPercent must be greater than WarnPercent.'
        }
        if ($null -eq $Targets -or $Targets.Count -eq 0) {
            $Targets = Get-DefaultDiskTarget -CollectorHost $CollectorHost
        }
        if ([string]::IsNullOrWhiteSpace($LogDir)) {
            $LogDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence/disk_check'
        }

        $outcome = Invoke-PullDiskCheck `
            -TargetList $Targets `
            -WinCredential $WindowsCredential `
            -LinuxUser $SshUser `
            -LinuxKeyPath $SshKeyPath `
            -WarnThreshold $WarnPercent `
            -CritThreshold $CritPercent `
            -AlertWebhookUrl $WebhookUrl `
            -EvidenceDir $LogDir

        Write-Information -MessageData "Disk pull check complete. Log: $($outcome.LogPath)" -InformationAction Continue
        exit $outcome.ExitCode
    }
    catch {
        Write-Error -Message "Pull disk check failed: $($_.Exception.Message)"
        exit 1
    }
}
