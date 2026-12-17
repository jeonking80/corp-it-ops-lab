<#
.SYNOPSIS
    비도메인 백업 서버(CORP-BK-01) Pull 방식 공유 폴더 및 ACL 동반 백업 스크립트

.DESCRIPTION
    도메인 비가입 백업 서버(CORP-BK-01, 10.10.10.20)에서 WinRM(5985)을 통해 CORP-FS-01에
    icacls /save 스냅샷 생성을 요청하고, SMB(445)로 7개 공유 폴더를 Pull 방식(robocopy /MIR)으로 복제합니다.
    홈랩 DR-01 단일 폴더 복원 단순성과 무결성을 위해 실행당 독립 타임스탬프 전체 스냅샷을 저장하며,
    완료 마커(.backup_complete.json)가 확인된 스냅샷만 retention_helper.ps1 기반 Daily 7 / Weekly 4 보존 대상에 포함합니다.

.PARAMETER SourceHost
    백업 원본 파일 서버 IP 또는 호스트명입니다. 기본값은 10.10.20.20(CORP-FS-01)입니다.

.PARAMETER BackupRoot
    백업 저장소 루트 경로입니다. 기본값은 D:\Backups\Files입니다.

.PARAMETER Tier
    백업 주기 계층(Daily 또는 Weekly)입니다.

.PARAMETER ShareNames
    백업할 공유 폴더 목록입니다. 기본값은 Phase 2 7개 공유 폴더 전체입니다.

.PARAMETER RemoteShareBasePath
    원본 파일 서버의 공유 폴더 상위 로컬 경로입니다(icacls /save 대상). 기본값은 D:\Shares입니다.

.PARAMETER Credential
    CORP\svc_backup 계정의 PSCredential입니다. 생략 시 대화형으로 입력받습니다.

.PARAMETER UseBackupMode
    지정 시 robocopy /B(SeBackupPrivilege) 모드를 사용합니다. 기본값은 비활성입니다.

.PARAMETER KeepDaily
    유지할 일일 백업 본수입니다. 기본값은 7입니다.

.PARAMETER KeepWeekly
    유지할 주간 백업 본수입니다. 기본값은 4입니다.

.PARAMETER WebhookUrl
    백업 실패 시 알림을 전송할 Webhook URL입니다(선택).

.PARAMETER LogDir
    백업 실행 JSON 로그 저장 디렉터리입니다. 기본값은 phase2-full/evidence/backup_pull입니다.

.EXAMPLE
    .\backup_pull.ps1 -Tier Daily -Credential (Get-Credential)
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$SourceHost = '10.10.20.20',
    [string]$BackupRoot = 'D:\Backups\Files',
    [ValidateSet('Daily', 'Weekly')]
    [string]$Tier = 'Daily',
    [string[]]$ShareNames = @('Common_Notice', 'Sales_Quotes', 'CAD_Source', 'CAD_Release', 'QC_Reports', 'WH_Bonded', 'HR_Finance'),
    [string]$RemoteShareBasePath = 'D:\Shares',
    [PSCredential]$Credential,
    [switch]$UseBackupMode,
    [ValidateRange(1, 365)]
    [int]$KeepDaily = 7,
    [ValidateRange(1, 365)]
    [int]$KeepWeekly = 4,
    [string]$WebhookUrl,
    [string]$LogDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$retentionHelperPath = Join-Path $PSScriptRoot 'retention_helper.ps1'
if (Test-Path -LiteralPath $retentionHelperPath) {
    . $retentionHelperPath
}

function Export-RemoteShareAclSnapshot {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [Parameter(Mandatory)]
        [string]$RemoteFolderPath,

        [Parameter(Mandatory)]
        [string]$LocalAclFile,

        [Parameter(Mandatory)]
        [PSCredential]$WinRmCredential
    )

    $aclContent = Invoke-Command -ComputerName $ComputerName -Credential $WinRmCredential -Authentication Negotiate -ScriptBlock {
        $targetDir = $args[0]
        if (-not (Test-Path -LiteralPath $targetDir)) {
            throw "Remote folder missing for icacls export: $targetDir"
        }
        $tempAcl = Join-Path $env:TEMP ("acl_export_{0}.txt" -f ([System.Guid]::NewGuid().ToString('N')))
        try {
            $null = & icacls.exe $targetDir /save $tempAcl /T /C /Q 2>&1
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $tempAcl)) {
                throw "icacls /save failed (exit=$LASTEXITCODE) on $targetDir"
            }
            Get-Content -LiteralPath $tempAcl -Raw -Encoding Unicode
        }
        finally {
            if (Test-Path -LiteralPath $tempAcl) {
                Remove-Item -LiteralPath $tempAcl -Force -ErrorAction SilentlyContinue
            }
        }
    } -ArgumentList $RemoteFolderPath

    $aclParent = Split-Path -Parent $LocalAclFile
    if (-not (Test-Path -LiteralPath $aclParent)) {
        New-Item -ItemType Directory -Path $aclParent -Force | Out-Null
    }
    Set-Content -LiteralPath $LocalAclFile -Value $aclContent -Encoding Unicode
    return $LocalAclFile
}

function Get-ExistingSnapshotItem {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string]$RootPath,

        [string[]]$ShareNames
    )

    $items = New-Object System.Collections.Generic.List[object]
    $targetShareKey = $null
    if ($null -ne $ShareNames -and $ShareNames.Count -gt 0) {
        $normalizedTarget = @(
            $ShareNames |
                ForEach-Object { "$_".Trim().ToLowerInvariant() } |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                Sort-Object -Unique
        )
        if ($normalizedTarget.Count -gt 0) {
            $targetShareKey = ($normalizedTarget -join '|')
        }
    }

    foreach ($tierName in @('Daily', 'Weekly')) {
        $tierDir = Join-Path $RootPath $tierName
        if (-not (Test-Path -LiteralPath $tierDir)) {
            continue
        }
        foreach ($dir in (Get-ChildItem -LiteralPath $tierDir -Directory)) {
            $markerPath = Join-Path $dir.FullName '.backup_complete.json'
            if (-not (Test-Path -LiteralPath $markerPath)) {
                continue
            }
            try {
                $marker = Get-Content -LiteralPath $markerPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($marker.status -ne 'COMPLETE') {
                    continue
                }
                if ($null -ne $targetShareKey) {
                    $markerSharesProp = $marker.PSObject.Properties['shares']
                    if ($null -eq $markerSharesProp -or $null -eq $markerSharesProp.Value) {
                        continue
                    }
                    $normalizedMarker = @(
                        @($markerSharesProp.Value) |
                            ForEach-Object { "$_".Trim().ToLowerInvariant() } |
                            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                            Sort-Object -Unique
                    )
                    if (($normalizedMarker -join '|') -ne $targetShareKey) {
                        continue
                    }
                }
            }
            catch {
                continue
            }

            $parsedDate = $dir.CreationTime
            if ($dir.Name -match '^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})$') {
                $parsedDate = [datetime]::ParseExact($dir.Name, 'yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            $items.Add([PSCustomObject]@{
                Tier      = $tierName
                Timestamp = $parsedDate
                Name      = $dir.Name
                Path      = $dir.FullName
            })
        }
    }
    return ,$items.ToArray()
}

function Invoke-SharePullBackup {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$RemoteHost,

        [Parameter(Mandatory)]
        [string]$DestinationRoot,

        [Parameter(Mandatory)]
        [string]$BackupTier,

        [Parameter(Mandatory)]
        [string[]]$Shares,

        [Parameter(Mandatory)]
        [string]$RemoteBaseDir,

        [Parameter(Mandatory)]
        [PSCredential]$AccessCredential,

        [switch]$EnableBackupMode,

        [int]$DailyRetention = 7,

        [int]$WeeklyRetention = 4,

        [string]$AlertWebhookUrl,

        [Parameter(Mandatory)]
        [string]$EvidenceDir
    )

    $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $snapshotDir = Join-Path (Join-Path $DestinationRoot $BackupTier) $ts
    $aclOutDir = Join-Path $snapshotDir '_acl'
    $robocopyLogDir = Join-Path $snapshotDir '_logs'

    if ($PSCmdlet.ShouldProcess($snapshotDir, 'Create Pull backup snapshot directories')) {
        New-Item -ItemType Directory -Path $aclOutDir, $robocopyLogDir -Force | Out-Null
    }

    $shareResults = New-Object System.Collections.Generic.List[object]
    $hasError = $false

    foreach ($share in $Shares) {
        $remoteUnc = "\\$RemoteHost\$share"
        $localShareDir = Join-Path $snapshotDir $share
        $localAclPath = Join-Path $aclOutDir "acl_${share}.txt"
        $roboLog = Join-Path $robocopyLogDir "${share}.log"
        $remotePhysicalPath = "$RemoteBaseDir\$share"
        $driveName = 'CorpPullBk'
        $driveMounted = $false

        try {
            if ($PSCmdlet.ShouldProcess($remotePhysicalPath, "Mount SMB + export ACL + pull share '$share'")) {
                if (Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue) {
                    Remove-PSDrive -Name $driveName -Force
                }
                New-PSDrive -Name $driveName -PSProvider FileSystem -Root $remoteUnc -Credential $AccessCredential -ErrorAction Stop | Out-Null
                $driveMounted = $true

                [void](Export-RemoteShareAclSnapshot `
                    -ComputerName $RemoteHost `
                    -RemoteFolderPath $remotePhysicalPath `
                    -LocalAclFile $localAclPath `
                    -WinRmCredential $AccessCredential)

                $roboArgs = @(
                    $remoteUnc, $localShareDir,
                    '/MIR', '/COPY:DAT', '/R:2', '/W:3', '/FFT', '/NP', '/NFL', '/NDL', "/LOG:$roboLog"
                )
                if ($EnableBackupMode) {
                    $roboArgs += '/B'
                }

                $null = & robocopy.exe @roboArgs
                $roboExit = $LASTEXITCODE
                if ($roboExit -ge 8) {
                    throw "robocopy failed for $remoteUnc (exit=$roboExit)"
                }

                $shareResults.Add([PSCustomObject]@{
                    shareName        = $share
                    robocopyExitCode = $roboExit
                    aclSnapshotPath  = $localAclPath
                    status           = 'OK'
                    error            = $null
                })
                Write-Information -MessageData "[OK] Pulled $remoteUnc (robocopy exit=$roboExit) + ACL snapshot" -InformationAction Continue
            }
        }
        catch {
            $hasError = $true
            $shareResults.Add([PSCustomObject]@{
                shareName        = $share
                robocopyExitCode = -1
                aclSnapshotPath  = $localAclPath
                status           = 'ERROR'
                error            = $_.Exception.Message
            })
            Write-Warning "Share pull failed for '$share': $($_.Exception.Message)"
        }
        finally {
            if ($driveMounted) {
                Remove-PSDrive -Name $driveName -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if (-not $hasError) {
        $completeMarker = Join-Path $snapshotDir '.backup_complete.json'
        $markerObj = [PSCustomObject]@{
            status     = 'COMPLETE'
            tier       = $BackupTier
            timestamp  = (Get-Date).ToString('o')
            shareCount = $Shares.Count
            shares     = @($Shares)
        }
        if ($PSCmdlet.ShouldProcess($completeMarker, 'Mark pull backup snapshot COMPLETE')) {
            $markerObj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $completeMarker -Encoding UTF8
        }
    }
    else {
        $incompleteMarker = Join-Path $snapshotDir '.backup_incomplete.json'
        $markerObj = [PSCustomObject]@{
            status    = 'INCOMPLETE'
            tier      = $BackupTier
            timestamp = (Get-Date).ToString('o')
        }
        if ($PSCmdlet.ShouldProcess($incompleteMarker, 'Mark pull backup snapshot INCOMPLETE')) {
            $markerObj | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $incompleteMarker -Encoding UTF8
        }
    }

    $allSnapshots = Get-ExistingSnapshotItem -RootPath $DestinationRoot -ShareNames $Shares
    $plan = Get-BackupRetentionPlan -BackupItems $allSnapshots -KeepDaily $DailyRetention -KeepWeekly $WeeklyRetention
    $prunedPaths = New-Object System.Collections.Generic.List[string]

    if (-not $hasError) {
        foreach ($oldItem in $plan.Remove) {
            if ($PSCmdlet.ShouldProcess($oldItem.Path, "Prune expired $($oldItem.Tier) backup snapshot")) {
                Remove-Item -LiteralPath $oldItem.Path -Recurse -Force
                $prunedPaths.Add($oldItem.Path)
            }
        }
    }

    if (-not (Test-Path -LiteralPath $EvidenceDir)) {
        New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
    }
    $logFile = Join-Path $EvidenceDir ("backup_pull_{0}_{1}.json" -f $BackupTier.ToLowerInvariant(), $ts)
    $report = [PSCustomObject]@{
        timestamp     = (Get-Date).ToString('o')
        backupHost    = $env:COMPUTERNAME
        sourceHost    = $RemoteHost
        tier          = $BackupTier
        snapshotDir   = $snapshotDir
        keptCount     = $plan.Keep.Count
        prunedPaths   = $prunedPaths.ToArray()
        shareResults  = $shareResults.ToArray()
        overallStatus = $(if ($hasError) { 'FAILED' } else { 'SUCCESS' })
    }
    if ($PSCmdlet.ShouldProcess($logFile, 'Write Pull backup JSON summary')) {
        $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $logFile -Encoding UTF8
    }

    if ($hasError -and -not [string]::IsNullOrWhiteSpace($AlertWebhookUrl)) {
        $payload = @{ content = "CORP-BK-01 Pull Backup FAILED ($BackupTier): see $logFile" } | ConvertTo-Json -Compress
        Invoke-RestMethod -Uri $AlertWebhookUrl -Method Post -ContentType 'application/json' -Body $payload -TimeoutSec 10 | Out-Null
    }

    [PSCustomObject]@{
        Report   = $report
        LogPath  = $logFile
        ExitCode = $(if ($hasError) { 2 } else { 0 })
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($null -eq $Credential) {
            $Credential = Get-Credential -UserName 'CORP\svc_backup' -Message 'Enter credentials for non-domain Pull backup (WinRM/SMB)'
        }
        if ([string]::IsNullOrWhiteSpace($LogDir)) {
            $LogDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence/backup_pull'
        }

        $outcome = Invoke-SharePullBackup `
            -RemoteHost $SourceHost `
            -DestinationRoot $BackupRoot `
            -BackupTier $Tier `
            -Shares $ShareNames `
            -RemoteBaseDir $RemoteShareBasePath `
            -AccessCredential $Credential `
            -EnableBackupMode:$UseBackupMode `
            -DailyRetention $KeepDaily `
            -WeeklyRetention $KeepWeekly `
            -AlertWebhookUrl $WebhookUrl `
            -EvidenceDir $LogDir

        Write-Information -MessageData "Pull backup finished ($($outcome.Report.overallStatus)). Log: $($outcome.LogPath)" -InformationAction Continue
        exit $outcome.ExitCode
    }
    catch {
        Write-Error -Message "Pull backup aborted: $($_.Exception.Message)"
        exit 1
    }
}
