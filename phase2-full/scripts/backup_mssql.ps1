<#
.SYNOPSIS
    SQL Server 2022 데이터베이스 로컬 백업(CORP-DB-01) 및 Pull 인출(CORP-BK-01) 스크립트

.DESCRIPTION
    두 가지 실행 모드를 지원합니다:
    - LocalBackup: CORP-DB-01에서 sqlcmd를 호출해 COMPRESSION/CHECKSUM 풀 백업(.bak) 생성 후 RESTORE VERIFYONLY로 검증합니다.
    - Pull: CORP-BK-01(10.10.10.20)에서 WinRM(5985)으로 DB 백업을 트리거하고 SMB(445)로 .bak 파일을 인출한 뒤
      retention_helper.ps1 기반 Daily 7 / Weekly 4 보존 정책을 적용합니다.

.PARAMETER Mode
    실행 모드(LocalBackup 또는 Pull)입니다.

.PARAMETER SqlInstance
    대상 SQL Server 인스턴스 이름입니다. 기본값은 localhost입니다.

.PARAMETER DatabaseName
    백업할 데이터베이스 이름입니다. 기본값은 QC_Trace_Lab입니다.

.PARAMETER LocalStagingDir
    CORP-DB-01 내부 스테이징 폴더 경로입니다. 기본값은 D:\SQLBackups입니다.

.PARAMETER SourceHost
    Pull 모드에서 접근할 DB 서버 IP/호스트입니다. 기본값은 10.10.25.10(CORP-DB-01)입니다.

.PARAMETER RemoteShareName
    Pull 모드에서 마운트할 CORP-DB-01 백업 스테이징 공유 이름입니다. 기본값은 SQLBackups입니다.

.PARAMETER PullRoot
    CORP-BK-01 로컬 저장 루트입니다. 기본값은 D:\Backups\MSSQL입니다.

.PARAMETER Tier
    보존 주기 계층(Daily 또는 Weekly)입니다. 기본값은 Daily입니다.

.PARAMETER Credential
    Pull 모드 WinRM/SMB 인증용 PSCredential입니다(생략 시 Get-Credential 프롬프트).

.PARAMETER KeepDaily
    유지할 일일 DB 백업 본수입니다. 기본값은 7입니다.

.PARAMETER KeepWeekly
    유지할 주간 DB 백업 본수입니다. 기본값은 4입니다.

.PARAMETER KeepRemoteStaging
    Pull 모드에서 SHA-256 검증 완료 후 CORP-DB-01 원격 스테이징 .bak 파일을 삭제하지 않고 유지합니다(기본값: 검증 후 자동 삭제).

.PARAMETER KeepLocalStaging
    LocalBackup 모드 실행 시 D:\SQLBackups 스테이징 폴더에 유지할 최근 백업 파일 최대 개수입니다. 기본값은 3입니다.

.PARAMETER WebhookUrl
    백업 실패 시 알림을 보낼 Webhook URL입니다(선택).

.PARAMETER LogDir
    백업 실행 JSON 로그 저장 디렉터리입니다. 기본값은 phase2-full/evidence/backup_mssql입니다.

.EXAMPLE
    .\backup_mssql.ps1 -Mode LocalBackup -DatabaseName QC_Trace_Lab

.EXAMPLE
    .\backup_mssql.ps1 -Mode Pull -Tier Daily -Credential (Get-Credential)
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('LocalBackup', 'Pull')]
    [string]$Mode = 'LocalBackup',
    [string]$SqlInstance = 'localhost',
    [string]$DatabaseName = 'QC_Trace_Lab',
    [string]$LocalStagingDir = 'D:\SQLBackups',
    [string]$SourceHost = '10.10.25.10',
    [string]$RemoteShareName = 'SQLBackups',
    [string]$PullRoot = 'D:\Backups\MSSQL',
    [ValidateSet('Daily', 'Weekly')]
    [string]$Tier = 'Daily',
    [PSCredential]$Credential,
    [ValidateRange(1, 365)]
    [int]$KeepDaily = 7,
    [ValidateRange(1, 365)]
    [int]$KeepWeekly = 4,
    [switch]$KeepRemoteStaging,
    [ValidateRange(1, 30)]
    [int]$KeepLocalStaging = 3,
    [string]$WebhookUrl,
    [string]$LogDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$retentionHelperPath = Join-Path $PSScriptRoot 'retention_helper.ps1'
if (Test-Path -LiteralPath $retentionHelperPath) {
    . $retentionHelperPath
}

function Invoke-LocalSqlBackup {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$InstanceName,

        [Parameter(Mandatory)]
        [string]$DbName,

        [Parameter(Mandatory)]
        [string]$StagingPath,

        [ValidateRange(1, 30)]
        [int]$StagingRetention = 3
    )

    if (-not (Test-Path -LiteralPath $StagingPath)) {
        if ($PSCmdlet.ShouldProcess($StagingPath, 'Create SQL backup staging folder')) {
            New-Item -ItemType Directory -Path $StagingPath -Force | Out-Null
        }
    }

    $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $bakFileName = "${DbName}_full_${ts}.bak"
    $bakFullPath = Join-Path $StagingPath $bakFileName

    $escapedDb = $DbName.Replace(']', ']]')
    $escapedPath = $bakFullPath.Replace("'", "''")
    $tsqlBackup = "BACKUP DATABASE [${escapedDb}] TO DISK = N'${escapedPath}' WITH FORMAT, INIT, COMPRESSION, CHECKSUM, STATS = 25;"
    $tsqlVerify = "RESTORE VERIFYONLY FROM DISK = N'${escapedPath}' WITH CHECKSUM;"

    if ($PSCmdlet.ShouldProcess($bakFullPath, "Execute SQL Server FULL backup and VERIFYONLY for '$DbName'")) {
        $backupOut = & sqlcmd.exe -S $InstanceName -E -b -Q $tsqlBackup 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "sqlcmd BACKUP DATABASE failed (exit=$LASTEXITCODE): $($backupOut -join ' ')"
        }

        $verifyOut = & sqlcmd.exe -S $InstanceName -E -b -Q $tsqlVerify 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "sqlcmd RESTORE VERIFYONLY failed (exit=$LASTEXITCODE): $($verifyOut -join ' ')"
        }

        $existingLocalBaks = @(
            Get-ChildItem -LiteralPath $StagingPath -Filter "${DbName}_full_*.bak" -File |
                Sort-Object -Property LastWriteTime -Descending
        )
        for ($i = $StagingRetention; $i -lt $existingLocalBaks.Count; $i++) {
            Remove-Item -LiteralPath $existingLocalBaks[$i].FullName -Force -ErrorAction SilentlyContinue
        }
    }

    $sizeBytes = if (Test-Path -LiteralPath $bakFullPath) { (Get-Item -LiteralPath $bakFullPath).Length } else { 0 }
    [PSCustomObject]@{
        databaseName = $DbName
        bakFileName  = $bakFileName
        bakFullPath  = $bakFullPath
        sizeBytes    = $sizeBytes
        verified     = $true
    }
}

function Get-ExistingSqlSnapshot {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string]$RootPath,

        [string]$DatabaseName
    )

    $items = New-Object System.Collections.Generic.List[object]
    $hasDbFilter = -not [string]::IsNullOrWhiteSpace($DatabaseName)
    $dbPattern = if ($hasDbFilter) { '^' + [regex]::Escape($DatabaseName) + '_full_\d{8}-\d{6}\.bak$' } else { $null }

    foreach ($tierName in @('Daily', 'Weekly')) {
        $tierDir = Join-Path $RootPath $tierName
        if (-not (Test-Path -LiteralPath $tierDir)) {
            continue
        }
        foreach ($file in (Get-ChildItem -LiteralPath $tierDir -Filter '*.bak' -File)) {
            $sidecarPath = "$($file.FullName).complete.json"
            if (-not (Test-Path -LiteralPath $sidecarPath)) {
                continue
            }
            try {
                $sidecar = Get-Content -LiteralPath $sidecarPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($sidecar.status -ne 'COMPLETE') {
                    continue
                }
                if ($hasDbFilter) {
                    $sidecarDbProp = $sidecar.PSObject.Properties['databaseName']
                    if ($null -ne $sidecarDbProp -and -not [string]::IsNullOrWhiteSpace([string]$sidecarDbProp.Value)) {
                        if ([string]$sidecarDbProp.Value -ne $DatabaseName) {
                            continue
                        }
                    }
                    elseif ($file.Name -notmatch $dbPattern) {
                        continue
                    }
                }
            }
            catch {
                continue
            }

            $parsedDate = $file.CreationTime
            if ($file.Name -match '_(\d{8}-\d{6})\.bak$') {
                $parsedDate = [datetime]::ParseExact($Matches[1], 'yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            $items.Add([PSCustomObject]@{
                Tier      = $tierName
                Timestamp = $parsedDate
                Name      = $file.Name
                Path      = $file.FullName
            })
        }
    }
    return ,$items.ToArray()
}

function Invoke-PullSqlBackup {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$RemoteDbHost,

        [Parameter(Mandatory)]
        [string]$RemoteInstance,

        [Parameter(Mandatory)]
        [string]$DbName,

        [Parameter(Mandatory)]
        [string]$StagingPath,

        [Parameter(Mandatory)]
        [string]$ShareName,

        [Parameter(Mandatory)]
        [string]$DestinationRoot,

        [Parameter(Mandatory)]
        [string]$BackupTier,

        [Parameter(Mandatory)]
        [PSCredential]$AccessCredential,

        [int]$DailyRetention = 7,

        [int]$WeeklyRetention = 4,

        [switch]$PreserveRemoteStaging
    )

    if (-not $PSCmdlet.ShouldProcess($RemoteDbHost, "Trigger remote SQL FULL backup for '$DbName' over WinRM")) {
        return [PSCustomObject]@{
            databaseName         = $DbName
            bakFileName          = $null
            localBakPath         = $null
            sha256               = $null
            sizeBytes            = 0
            keptCount            = 0
            prunedFiles          = @()
            remoteStagingCleaned = $false
            verified             = $false
        }
    }

    $remoteResult = Invoke-Command -ComputerName $RemoteDbHost -Credential $AccessCredential -Authentication Negotiate -ScriptBlock {
        $inst = $args[0]
        $database = $args[1]
        $stage = $args[2]
        if (-not (Test-Path -LiteralPath $stage)) {
            New-Item -ItemType Directory -Path $stage -Force | Out-Null
        }
        $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $fileName = "${database}_full_${ts}.bak"
        $fullPath = Join-Path $stage $fileName
        $escDb = $database.Replace(']', ']]')
        $escPath = $fullPath.Replace("'", "''")
        $qBak = "BACKUP DATABASE [${escDb}] TO DISK = N'${escPath}' WITH FORMAT, INIT, COMPRESSION, CHECKSUM, STATS = 25;"
        $qVer = "RESTORE VERIFYONLY FROM DISK = N'${escPath}' WITH CHECKSUM;"

        $out1 = & sqlcmd.exe -S $inst -E -b -Q $qBak 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Remote sqlcmd BACKUP failed: $($out1 -join ' ')" }
        $out2 = & sqlcmd.exe -S $inst -E -b -Q $qVer 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Remote sqlcmd VERIFYONLY failed: $($out2 -join ' ')" }

        $hashObj = Get-FileHash -LiteralPath $fullPath -Algorithm SHA256
        [PSCustomObject]@{
            fileName  = $fileName
            fullPath  = $fullPath
            sha256    = $hashObj.Hash
            sizeBytes = (Get-Item -LiteralPath $fullPath).Length
        }
    } -ArgumentList $RemoteInstance, $DbName, $StagingPath

    $tierDir = Join-Path $DestinationRoot $BackupTier
    if ($PSCmdlet.ShouldProcess($tierDir, 'Prepare MSSQL Pull destination directory')) {
        New-Item -ItemType Directory -Path $tierDir -Force | Out-Null
    }
    $localBakPath = Join-Path $tierDir $remoteResult.fileName
    $localPartialPath = "${localBakPath}.partial"
    $localSidecarPath = "${localBakPath}.complete.json"
    $remoteUncShare = "\\$RemoteDbHost\$ShareName"
    $driveName = 'CorpSqlBk'
    $shareMounted = $false

    try {
        if ($PSCmdlet.ShouldProcess($remoteUncShare, "Mount SQL backup staging SMB share and pull '$($remoteResult.fileName)'")) {
            if (Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue) {
                Remove-PSDrive -Name $driveName -Force
            }
            New-PSDrive -Name $driveName -PSProvider FileSystem -Root $remoteUncShare -Credential $AccessCredential -ErrorAction Stop | Out-Null
            $shareMounted = $true

            Copy-Item -LiteralPath (Join-Path "${driveName}:" $remoteResult.fileName) -Destination $localPartialPath -Force
            $localHash = (Get-FileHash -LiteralPath $localPartialPath -Algorithm SHA256).Hash
            if ($localHash -ne $remoteResult.sha256) {
                throw "SHA256 mismatch after SMB copy! Expected=$($remoteResult.sha256), Actual=$localHash"
            }

            Move-Item -LiteralPath $localPartialPath -Destination $localBakPath -Force
            $sidecarObj = [PSCustomObject]@{
                status       = 'COMPLETE'
                databaseName = $DbName
                sha256       = $remoteResult.sha256
                timestamp    = (Get-Date).ToString('o')
            }
            $sidecarObj | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $localSidecarPath -Encoding UTF8
        }
    }
    catch {
        if (Test-Path -LiteralPath $localPartialPath) {
            Remove-Item -LiteralPath $localPartialPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    finally {
        if ($shareMounted) {
            Remove-PSDrive -Name $driveName -Force -ErrorAction SilentlyContinue
        }
    }

    $remoteCleaned = $false
    if (-not $PreserveRemoteStaging) {
        if ($PSCmdlet.ShouldProcess($remoteResult.fullPath, "Remove verified remote SQL staging file on '$RemoteDbHost'")) {
            Invoke-Command -ComputerName $RemoteDbHost -Credential $AccessCredential -Authentication Negotiate -ScriptBlock {
                $remoteFile = $args[0]
                if (Test-Path -LiteralPath $remoteFile) {
                    Remove-Item -LiteralPath $remoteFile -Force -ErrorAction Stop
                }
            } -ArgumentList $remoteResult.fullPath
            $remoteCleaned = $true
        }
    }

    $snapshots = Get-ExistingSqlSnapshot -RootPath $DestinationRoot -DatabaseName $DbName
    $plan = Get-BackupRetentionPlan -BackupItems $snapshots -KeepDaily $DailyRetention -KeepWeekly $WeeklyRetention
    $pruned = New-Object System.Collections.Generic.List[string]
    foreach ($oldItem in $plan.Remove) {
        if ($PSCmdlet.ShouldProcess($oldItem.Path, "Prune expired $($oldItem.Tier) MSSQL backup")) {
            Remove-Item -LiteralPath $oldItem.Path -Force
            $oldSidecar = "$($oldItem.Path).complete.json"
            if (Test-Path -LiteralPath $oldSidecar) {
                Remove-Item -LiteralPath $oldSidecar -Force -ErrorAction SilentlyContinue
            }
            $pruned.Add($oldItem.Path)
        }
    }

    [PSCustomObject]@{
        databaseName         = $DbName
        bakFileName          = $remoteResult.fileName
        localBakPath         = $localBakPath
        sha256               = $remoteResult.sha256
        sizeBytes            = $remoteResult.sizeBytes
        keptCount            = $plan.Keep.Count
        prunedFiles          = $pruned.ToArray()
        remoteStagingCleaned = $remoteCleaned
        verified             = $true
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($LogDir)) {
            $LogDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence/backup_mssql'
        }
        if (-not (Test-Path -LiteralPath $LogDir)) {
            New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        }

        $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $detail = $null

        if ($Mode -eq 'LocalBackup') {
            $detail = Invoke-LocalSqlBackup -InstanceName $SqlInstance -DbName $DatabaseName -StagingPath $LocalStagingDir -StagingRetention $KeepLocalStaging
        }
        else {
            if ($null -eq $Credential) {
                $Credential = Get-Credential -UserName 'CORP\svc_backup' -Message 'Enter credentials for CORP-DB-01 WinRM/SMB Pull backup'
            }
            $detail = Invoke-PullSqlBackup `
                -RemoteDbHost $SourceHost `
                -RemoteInstance $SqlInstance `
                -DbName $DatabaseName `
                -StagingPath $LocalStagingDir `
                -ShareName $RemoteShareName `
                -DestinationRoot $PullRoot `
                -BackupTier $Tier `
                -AccessCredential $Credential `
                -DailyRetention $KeepDaily `
                -WeeklyRetention $KeepWeekly `
                -PreserveRemoteStaging:$KeepRemoteStaging
        }

        $logFile = Join-Path $LogDir ("backup_mssql_{0}_{1}.json" -f $Mode.ToLowerInvariant(), $ts)
        $report = [PSCustomObject]@{
            timestamp = (Get-Date).ToString('o')
            hostName  = $env:COMPUTERNAME
            mode      = $Mode
            status    = 'SUCCESS'
            detail    = $detail
        }
        $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $logFile -Encoding UTF8
        Write-Information -MessageData "MSSQL $Mode backup completed and verified. Log: $logFile" -InformationAction Continue
        exit 0
    }
    catch {
        if (-not [string]::IsNullOrWhiteSpace($WebhookUrl)) {
            try {
                $payload = @{ content = "MSSQL Backup ($Mode) FAILED on $($env:COMPUTERNAME): $($_.Exception.Message)" } | ConvertTo-Json -Compress
                Invoke-RestMethod -Uri $WebhookUrl -Method Post -ContentType 'application/json' -Body $payload -TimeoutSec 10 | Out-Null
            }
            catch {
                Write-Warning "Webhook notification also failed: $($_.Exception.Message)"
            }
        }
        Write-Error -Message "MSSQL backup failed: $($_.Exception.Message)"
        exit 1
    }
}
