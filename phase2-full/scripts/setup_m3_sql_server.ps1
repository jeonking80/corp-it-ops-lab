<#
.SYNOPSIS
    Idempotent Phase 2 M3 (WO-05) SQL Server 2022 Developer and QC_Trace_Lab setup script for CORP-DB-01.

.DESCRIPTION
    Performs unattended SQL Server 2022 Database Engine installation on CORP-DB-01 (10.10.25.10, VLAN 25),
    configures TCP 1433, firewall, Remote Management Users, D:\SQLBackups NTFS/SMB staging,
    creates the QC_Trace_Lab sample database and InspectionLots table, grants WO-06 backup permissions
    to CORP\svc_backup, verifies sqlcmd/TCP 1433, and saves JSON setup evidence.

.PARAMETER SetupExePath
    Optional explicit path to SQL Server 2022 setup.exe. When omitted, scans CD/DVD volumes (DriveType=5).

.PARAMETER DataDir
    SQL Server data directory on CORP-DB-01. Defaults to D:\SQLData.

.PARAMETER BackupDir
    SQL Server backup staging directory on CORP-DB-01. Defaults to D:\SQLBackups.

.PARAMETER DatabaseName
    Target lab database name. Defaults to QC_Trace_Lab.

.PARAMETER ServiceAccount
    Domain backup service account granted WinRM, SMB Read, NTFS Modify, and SQL backup permissions. Defaults to CORP\svc_backup.

.PARAMETER DomainAdminsGroup
    Domain administrators group granted SQL sysadmin. Defaults to CORP\Domain Admins.

.PARAMETER LogDir
    Directory to store JSON verification evidence. Defaults to phase2-full\evidence\sql_setup.

.EXAMPLE
    .\setup_m3_sql_server.ps1 -Verbose
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [string]$SetupExePath = '',

    [Parameter()]
    [string]$DataDir = 'D:\SQLData',

    [Parameter()]
    [string]$BackupDir = 'D:\SQLBackups',

    [Parameter()]
    [string]$DatabaseName = 'QC_Trace_Lab',

    [Parameter()]
    [string]$ServiceAccount = 'CORP\svc_backup',

    [Parameter()]
    [string]$DomainAdminsGroup = 'CORP\Domain Admins',

    [Parameter()]
    [string]$LogDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($LogDir)) {
    $LogDir = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence') 'sql_setup'
}

function Find-SqlSetupExecutable {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [string]$ExplicitPath = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath)) {
            throw "Specified SQL setup.exe was not found: $ExplicitPath"
        }
        return $ExplicitPath
    }

    $opticalVolumes = @(
        Get-CimInstance -ClassName Win32_Volume -Filter 'DriveType=5' -ErrorAction SilentlyContinue |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_.DriveLetter) } |
            Sort-Object -Property DriveLetter
    )
    foreach ($vol in $opticalVolumes) {
        $root = $vol.DriveLetter.TrimEnd('\') + '\'
        $candidate = Join-Path -Path $root -ChildPath 'setup.exe'
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }

    throw 'Could not locate SQL Server 2022 setup.exe on any mounted CD/DVD drive.'
}

function Install-SqlServer2022Engine {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter()]
        [string]$ExplicitSetupPath = '',

        [Parameter(Mandatory)]
        [string]$SqlDataPath,

        [Parameter(Mandatory)]
        [string]$SqlBackupPath
    )

    foreach ($dir in @($SqlDataPath, $SqlBackupPath)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            if ($PSCmdlet.ShouldProcess($dir, 'Create SQL directory')) {
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
            }
        }
    }

    $svc = Get-Service -Name 'MSSQLSERVER' -ErrorAction SilentlyContinue
    $installedNow = $false
    $setupExitCode = 0
    $resolvedSetupExe = ''

    if ($null -eq $svc) {
        $resolvedSetupExe = Find-SqlSetupExecutable -ExplicitPath $ExplicitSetupPath
        $argList = @(
            '/Q',
            '/ACTION=Install',
            '/FEATURES=SQLENGINE',
            '/INSTANCENAME=MSSQLSERVER',
            '/SQLSVCACCOUNT="NT Service\MSSQLSERVER"',
            '/SQLSVCSTARTUPTYPE=Automatic',
            '/SQLSYSADMINACCOUNTS="BUILTIN\Administrators"',
            "/INSTALLSQLDATADIR=`"$SqlDataPath`"",
            "/SQLBACKUPDIR=`"$SqlBackupPath`"",
            '/TCPENABLED=1',
            '/NPENABLED=0',
            '/UPDATEENABLED=False',
            '/IACCEPTSQLSERVERLICENSETERMS'
        )
        $argString = $argList -join ' '

        if ($PSCmdlet.ShouldProcess($resolvedSetupExe, 'Run unattended SQL Server 2022 Engine setup')) {
            Write-Information -MessageData "[STEP] Installing SQL Server 2022 Database Engine from $resolvedSetupExe ..." -InformationAction Continue
            $proc = Start-Process -FilePath $resolvedSetupExe -ArgumentList $argString -Wait -PassThru
            $setupExitCode = [int]$proc.ExitCode
            if ($setupExitCode -notin @(0, 3010)) {
                $summaryTail = ''
                $summaryPath = 'C:\Program Files\Microsoft SQL Server\160\Setup Bootstrap\Log\Summary.txt'
                if (Test-Path -LiteralPath $summaryPath) {
                    $summaryTail = (Get-Content -LiteralPath $summaryPath -Tail 40 -ErrorAction SilentlyContinue) -join "`n"
                }
                throw "SQL Server setup.exe failed with exit code $setupExitCode.`n$summaryTail"
            }
            $installedNow = $true
        }
    }
    else {
        Write-Information -MessageData "[OK] SQL Server service MSSQLSERVER is already installed (Status=$($svc.Status))." -InformationAction Continue
    }

    $svc = Get-Service -Name 'MSSQLSERVER' -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        if ($svc.StartType -ne 'Automatic') {
            if ($PSCmdlet.ShouldProcess('MSSQLSERVER', 'Set service StartupType to Automatic')) {
                Set-Service -Name 'MSSQLSERVER' -StartupType Automatic
            }
        }
        if ($svc.Status -ne 'Running') {
            if ($PSCmdlet.ShouldProcess('MSSQLSERVER', 'Start MSSQLSERVER service')) {
                Start-Service -Name 'MSSQLSERVER'
            }
        }
        $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    }

    [PSCustomObject]@{
        installedNow  = $installedNow
        setupExePath  = $resolvedSetupExe
        setupExitCode = $setupExitCode
        serviceStatus = if ($null -ne $svc) { [string]$svc.Status } else { 'Missing' }
    }
}

function Set-SqlHostPrerequisite {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$BackupDirectory,

        [Parameter(Mandatory)]
        [string]$BackupAccount
    )

    $rmuGroup = 'Remote Management Users'
    $shortAccount = if ($BackupAccount -match '\\([^\\]+)$') { $Matches[1] } else { $BackupAccount }
    $currentMembers = @(Get-LocalGroupMember -Group $rmuGroup -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $hasMember = $false
    foreach ($m in $currentMembers) {
        if ($m -eq $BackupAccount -or $m -like "*\$shortAccount") {
            $hasMember = $true
            break
        }
    }
    if (-not $hasMember) {
        if ($PSCmdlet.ShouldProcess("$rmuGroup ($BackupAccount)", 'Add backup account to Remote Management Users')) {
            Add-LocalGroupMember -Group $rmuGroup -Member $BackupAccount
            Write-Information -MessageData "[ADDED] $BackupAccount -> $rmuGroup" -InformationAction Continue
        }
    }
    else {
        Write-Information -MessageData "[OK] $BackupAccount already in $rmuGroup" -InformationAction Continue
    }

    $fwRuleName = 'CORP-LAB-MSSQL-1433-In'
    $fwRule = Get-NetFirewallRule -Name $fwRuleName -ErrorAction SilentlyContinue
    if ($null -eq $fwRule) {
        if ($PSCmdlet.ShouldProcess($fwRuleName, 'Create Windows Firewall inbound rule for TCP 1433')) {
            New-NetFirewallRule `
                -Name $fwRuleName `
                -DisplayName 'CORP-LAB SQL Server TCP 1433' `
                -Direction Inbound `
                -Protocol TCP `
                -LocalPort 1433 `
                -Action Allow `
                -Profile Any | Out-Null
            Write-Information -MessageData "[CREATED] Firewall rule: $fwRuleName (TCP 1433)" -InformationAction Continue
        }
    }
    else {
        Write-Information -MessageData "[OK] Firewall rule exists: $fwRuleName" -InformationAction Continue
    }

    if (-not (Test-Path -LiteralPath $BackupDirectory)) {
        if ($PSCmdlet.ShouldProcess($BackupDirectory, 'Create SQL backup directory')) {
            New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
        }
    }

    if ($PSCmdlet.ShouldProcess($BackupDirectory, "Grant NTFS Modify to $BackupAccount and NT SERVICE\MSSQLSERVER")) {
        $prevErrorAction = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $icaclsOut = & icacls.exe $BackupDirectory /grant "${BackupAccount}:(OI)(CI)M" "NT SERVICE\MSSQLSERVER:(OI)(CI)M" 2>&1
            $icaclsExit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevErrorAction
        }
        if ($icaclsExit -ne 0) {
            throw "icacls failed on '$BackupDirectory' (exit=$icaclsExit): $($icaclsOut -join ' ')"
        }
        Write-Information -MessageData "[OK] Applied NTFS Modify permissions on $BackupDirectory" -InformationAction Continue
    }

    $shareName = 'SQLBackups'
    $existingShare = Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue
    if ($null -ne $existingShare -and $existingShare.Path.TrimEnd('\') -ne $BackupDirectory.TrimEnd('\')) {
        if ($PSCmdlet.ShouldProcess($shareName, "Recreate SMB share -> $BackupDirectory")) {
            Remove-SmbShare -Name $shareName -Force
            $existingShare = $null
        }
    }
    if ($null -eq $existingShare) {
        if ($PSCmdlet.ShouldProcess($shareName, "Create SMB share -> $BackupDirectory")) {
            New-SmbShare -Name $shareName -Path $BackupDirectory -FullAccess 'BUILTIN\Administrators' -ReadAccess $BackupAccount | Out-Null
            Write-Information -MessageData "[CREATED] SMB share: \\$env:COMPUTERNAME\$shareName" -InformationAction Continue
        }
    }
    else {
        if ($PSCmdlet.ShouldProcess($shareName, "Ensure SMB permissions on $shareName")) {
            Grant-SmbShareAccess -Name $shareName -AccountName 'BUILTIN\Administrators' -AccessRight Full -Force | Out-Null
            Grant-SmbShareAccess -Name $shareName -AccountName $BackupAccount -AccessRight Read -Force | Out-Null
            Write-Information -MessageData "[OK] SMB share exists: \\$env:COMPUTERNAME\$shareName" -InformationAction Continue
        }
    }

    [PSCustomObject]@{
        remoteManagementUsers = $true
        firewallRule1433      = $fwRuleName
        smbShare              = $shareName
        backupDirectory       = $BackupDirectory
    }
}

function Invoke-SqlNonQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Data.SqlClient.SqlConnection]$Connection,

        [Parameter(Mandatory)]
        [string]$SqlText
    )

    $cmd = $Connection.CreateCommand()
    $cmd.CommandTimeout = 60
    $cmd.CommandText = $SqlText
    try {
        [void]$cmd.ExecuteNonQuery()
    }
    finally {
        $cmd.Dispose()
    }
}

function Initialize-QcTraceDatabase {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$TargetDatabase,

        [Parameter(Mandatory)]
        [string]$BackupAccount,

        [Parameter(Mandatory)]
        [string]$AdminsGroup
    )

    if (-not $PSCmdlet.ShouldProcess($TargetDatabase, 'Initialize database, InspectionLots table, and backup permissions')) {
        return [PSCustomObject]@{
            databaseName = $TargetDatabase
            lotCount     = 0
            sqlVersion   = 'WhatIf'
        }
    }

    $connStr = 'Server=localhost;Integrated Security=True;TrustServerCertificate=True;Connection Timeout=30;'
    $conn = New-Object System.Data.SqlClient.SqlConnection($connStr)
    $connected = $false
    for ($attempt = 1; $attempt -le 6; $attempt++) {
        try {
            $conn.Open()
            $connected = $true
            break
        }
        catch {
            if ($attempt -eq 6) {
                throw "Failed to connect to local SQL Server instance after 6 attempts: $($_.Exception.Message)"
            }
            Start-Sleep -Seconds 5
        }
    }

    if (-not $connected) {
        throw 'Unable to open SQL Server connection.'
    }

    try {
        $dbBracket = $TargetDatabase.Replace(']', ']]')
        $dbQuoted = $TargetDatabase.Replace("'", "''")
        $adminsBracket = $AdminsGroup.Replace(']', ']]')
        $adminsQuoted = $AdminsGroup.Replace("'", "''")
        $svcBracket = $BackupAccount.Replace(']', ']]')
        $svcQuoted = $BackupAccount.Replace("'", "''")

        $sqlAdmins = @"
IF SUSER_ID(N'$adminsQuoted') IS NULL
    CREATE LOGIN [$adminsBracket] FROM WINDOWS;
ALTER SERVER ROLE [sysadmin] ADD MEMBER [$adminsBracket];
"@
        Invoke-SqlNonQuery -Connection $conn -SqlText $sqlAdmins

        $sqlDb = @"
IF DB_ID(N'$dbQuoted') IS NULL
    CREATE DATABASE [$dbBracket];
ALTER DATABASE [$dbBracket] SET RECOVERY FULL;
"@
        Invoke-SqlNonQuery -Connection $conn -SqlText $sqlDb

        $sqlSchemaAndSeed = @"
USE [$dbBracket];
IF OBJECT_ID(N'dbo.InspectionLots', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.InspectionLots (
        LotId INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
        BlockCode NVARCHAR(32) NOT NULL,
        HullSection NVARCHAR(32) NOT NULL,
        WeldStatus NVARCHAR(16) NOT NULL,
        Inspector NVARCHAR(32) NOT NULL,
        InspectedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );
END
IF NOT EXISTS (SELECT 1 FROM dbo.InspectionLots)
BEGIN
    INSERT INTO dbo.InspectionLots (BlockCode, HullSection, WeldStatus, Inspector)
    VALUES
        (N'BLK-A101', N'Forward Bow',  N'PASS',    N'prod01'),
        (N'BLK-A102', N'Forward Bow',  N'PASS',    N'prod01'),
        (N'BLK-B201', N'Midship Hold', N'PASS',    N'prod01'),
        (N'BLK-B202', N'Midship Hold', N'RECHECK', N'prod01'),
        (N'BLK-C301', N'Stern Engine', N'PASS',    N'prod01');
END
"@
        Invoke-SqlNonQuery -Connection $conn -SqlText $sqlSchemaAndSeed

        $conn.ChangeDatabase('master')
        $sqlBackupLogin = @"
IF SUSER_ID(N'$svcQuoted') IS NULL
    CREATE LOGIN [$svcBracket] FROM WINDOWS;
GRANT CREATE ANY DATABASE TO [$svcBracket];
"@
        Invoke-SqlNonQuery -Connection $conn -SqlText $sqlBackupLogin

        $conn.ChangeDatabase($TargetDatabase)
        $sqlBackupDbRole = @"
IF USER_ID(N'$svcQuoted') IS NULL
    CREATE USER [$svcBracket] FOR LOGIN [$svcBracket];
ALTER ROLE [db_backupoperator] ADD MEMBER [$svcBracket];
"@
        Invoke-SqlNonQuery -Connection $conn -SqlText $sqlBackupDbRole

        $verifyCmd = $conn.CreateCommand()
        $verifyCmd.CommandTimeout = 30
        $verifyCmd.CommandText = "SELECT @@VERSION AS SqlVersion, (SELECT COUNT(*) FROM [$dbBracket].[dbo].[InspectionLots]) AS LotCount;"
        $reader = $verifyCmd.ExecuteReader()
        $sqlVersion = ''
        $lotCount = 0
        try {
            if ($reader.Read()) {
                $sqlVersion = [string]$reader['SqlVersion']
                $lotCount = [int]$reader['LotCount']
            }
        }
        finally {
            $reader.Close()
            $verifyCmd.Dispose()
        }

        Write-Information -MessageData "[OK] Database '$TargetDatabase' initialized (InspectionLots rows=$lotCount) and '$BackupAccount' granted backup permissions." -InformationAction Continue
        [PSCustomObject]@{
            databaseName = $TargetDatabase
            lotCount     = $lotCount
            sqlVersion   = ($sqlVersion -split "`r?`n")[0]
        }
    }
    finally {
        $conn.Close()
        $conn.Dispose()
    }
}

function Find-SqlcmdPath {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$TargetDatabase
    )

    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = ($machinePath, $userPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ';'

    $cmd = Get-Command -Name 'sqlcmd.exe' -ErrorAction SilentlyContinue
    $resolvedPath = if ($null -ne $cmd) { $cmd.Source } else { $null }

    if ([string]::IsNullOrWhiteSpace($resolvedPath) -and (Test-Path -LiteralPath 'C:\Program Files\Microsoft SQL Server')) {
        $found = Get-ChildItem -Path 'C:\Program Files\Microsoft SQL Server' -Filter 'SQLCMD.EXE' -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object -Property FullName -Descending |
            Select-Object -First 1
        if ($null -ne $found) {
            $resolvedPath = $found.FullName
        }
    }

    $querySucceeded = $false
    if (-not [string]::IsNullOrWhiteSpace($resolvedPath)) {
        $dbBracket = $TargetDatabase.Replace(']', ']]')
        $prevErrorAction = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $out = & $resolvedPath -S localhost -E -b -Q "SET NOCOUNT ON; SELECT COUNT(*) FROM [$dbBracket].[dbo].[InspectionLots];" 2>&1
            $exitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevErrorAction
        }
        if ($exitCode -eq 0) {
            $querySucceeded = $true
            Write-Information -MessageData "[OK] Verified sqlcmd.exe at '$resolvedPath' (query result=$($out -join ' '))." -InformationAction Continue
        }
        else {
            Write-Warning "sqlcmd.exe verification returned exit=${exitCode}: $($out -join ' ')"
        }
    }
    else {
        Write-Warning 'sqlcmd.exe was not found on PATH or under C:\Program Files\Microsoft SQL Server.'
    }

    [PSCustomObject]@{
        sqlcmdPath     = $resolvedPath
        querySucceeded = $querySucceeded
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $engineState = Install-SqlServer2022Engine `
            -ExplicitSetupPath $SetupExePath `
            -SqlDataPath $DataDir `
            -SqlBackupPath $BackupDir

        $prereqState = Set-SqlHostPrerequisite `
            -BackupDirectory $BackupDir `
            -BackupAccount $ServiceAccount

        $dbState = Initialize-QcTraceDatabase `
            -TargetDatabase $DatabaseName `
            -BackupAccount $ServiceAccount `
            -AdminsGroup $DomainAdminsGroup

        $sqlcmdState = Find-SqlcmdPath -TargetDatabase $DatabaseName

        $tcp1433Listening = $false
        $listen1433 = @(Get-NetTCPConnection -LocalPort 1433 -State Listen -ErrorAction SilentlyContinue)
        if ($listen1433.Count -gt 0) {
            $tcp1433Listening = $true
        }

        if (-not (Test-Path -LiteralPath $LogDir)) {
            New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        }
        $logFile = Join-Path $LogDir ("sql_setup_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
        $report = [PSCustomObject]@{
            timestamp        = (Get-Date).ToString('o')
            computerName     = $env:COMPUTERNAME
            dataDir          = $DataDir
            backupDir        = $BackupDir
            engine           = $engineState
            prerequisites    = $prereqState
            database         = $dbState
            sqlcmd           = $sqlcmdState
            tcp1433Listening = $tcp1433Listening
        }
        if ($PSCmdlet.ShouldProcess($logFile, 'Write SQL Server setup verification JSON')) {
            $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $logFile -Encoding UTF8
        }

        Write-Output "[OK] SQL Server 2022 setup complete (Service=$($engineState.serviceStatus), TCP1433=$tcp1433Listening, Lots=$($dbState.lotCount), Sqlcmd=$($sqlcmdState.querySucceeded)). Log=$logFile"
        exit 0
    }
    catch {
        Write-Error -Message "SQL Server 2022 setup failed: $($_.Exception.Message)"
        exit 1
    }
}
