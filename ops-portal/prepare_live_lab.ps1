<#
.SYNOPSIS
    Boots Hyper-V lab VMs in dependency order and syncs latest Ops scripts before Live Portal launch.

.DESCRIPTION
    Prepares the local Windows 11 Hyper-V host for CORP IT Ops Portal (-Mode Live):
      1. Starts CORP-FW-01 (OPNsense) and waits for SSH readiness.
      2. Starts CORP-DC-01 (AD DS / DNS) and waits for NTDS + DNS + PowerShell Direct readiness.
      3. Starts CORP-FS-01, CORP-DB-01, CORP-BK-01, CORP-MGMT-DOCKER, and CORP-PC-001
         (leaving CORP-TEST-LNX Off by default for live power-control demos unless -IncludeTestLnx is specified).
      4. Syncs the latest host repository scripts into C:\Lab on DC-01, FS-01, PC-001, and BK-01 and unblocks them.
      5. Prints a live readiness table across all 8 VMs and SSH endpoints.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [PSCredential]$DomCred,

    [Parameter()]
    [PSCredential]$SrvCred,

    [Parameter()]
    [switch]$IncludeTestLnx,

    [Parameter()]
    [switch]$SkipSync,

    [Parameter()]
    [ValidateRange(30, 600)]
    [int]$TimeoutSeconds = 180,

    [Parameter()]
    [string]$OpnsenseHost = '192.168.1.1',

    [Parameter()]
    [string]$MgmtHost = '10.10.10.15'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-LabSshReady {
    param(
        [Parameter(Mandatory)]
        [string]$User,

        [Parameter(Mandatory)]
        [string]$TargetHost,

        [Parameter()]
        [string]$Command = 'echo OK'
    )

    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 "${User}@${TargetHost}" $Command 2>&1 | ForEach-Object { "$_" }) -join ' '
        return [PSCustomObject]@{
            Ready  = ($LASTEXITCODE -eq 0)
            Output = $out.Trim()
        }
    }
    catch {
        return [PSCustomObject]@{
            Ready  = $false
            Output = $_.Exception.Message
        }
    }
    finally {
        $ErrorActionPreference = $prevPref
    }
}

function Wait-LabSshReady {
    param(
        [Parameter(Mandatory)]
        [string]$Label,

        [Parameter(Mandatory)]
        [string]$User,

        [Parameter(Mandatory)]
        [string]$TargetHost,

        [Parameter()]
        [string]$Command = 'echo OK',

        [Parameter()]
        [int]$MaxWaitSec = 180
    )

    $deadline = (Get-Date).AddSeconds($MaxWaitSec)
    $lastOut = ''
    while ((Get-Date) -lt $deadline) {
        $probe = Test-LabSshReady -User $User -TargetHost $TargetHost -Command $Command
        if ($probe.Ready) {
            Write-Information -MessageData "[READY] $Label SSH (${User}@${TargetHost}): $($probe.Output)" -InformationAction Continue
            return [PSCustomObject]@{ Ready = $true; Detail = $probe.Output }
        }
        $lastOut = $probe.Output
        Start-Sleep -Seconds 3
    }
    Write-Warning "[TIMEOUT] $Label SSH (${User}@${TargetHost}) did not respond within ${MaxWaitSec}s: $lastOut"
    return [PSCustomObject]@{ Ready = $false; Detail = $lastOut }
}

function Wait-LabVmReady {
    param(
        [Parameter(Mandatory)]
        [string]$VmName,

        [Parameter(Mandatory)]
        [PSCredential]$Credential,

        [Parameter()]
        [string[]]$RequiredServices = @(),

        [Parameter()]
        [int]$MaxWaitSec = 180
    )

    $deadline = (Get-Date).AddSeconds($MaxWaitSec)
    $lastErr = ''
    while ((Get-Date) -lt $deadline) {
        try {
            $probe = Invoke-Command -VMName $VmName -Credential $Credential -ArgumentList (, $RequiredServices) -ErrorAction Stop -ScriptBlock {
                param($svcs)
                $missing = @()
                foreach ($s in @($svcs)) {
                    $obj = Get-Service -Name $s -ErrorAction SilentlyContinue
                    if ($null -eq $obj -or $obj.Status -ne 'Running') {
                        $missing += $s
                    }
                }
                [PSCustomObject]@{
                    HostName = $env:COMPUTERNAME
                    Missing  = @($missing)
                }
            }
            if (@($probe.Missing).Count -eq 0) {
                Write-Information -MessageData "[READY] $VmName PowerShell Direct ($($probe.HostName))" -InformationAction Continue
                return [PSCustomObject]@{ Ready = $true; Detail = "Host=$($probe.HostName)" }
            }
            $lastErr = "Waiting for services: $($probe.Missing -join ', ')"
        }
        catch {
            $lastErr = $_.Exception.Message
        }
        Start-Sleep -Seconds 3
    }
    Write-Warning "[TIMEOUT] $VmName PowerShell Direct not ready within ${MaxWaitSec}s: $lastErr"
    return [PSCustomObject]@{ Ready = $false; Detail = $lastErr }
}

function Copy-LabFilesToVm {
    param(
        [Parameter(Mandatory)]
        [string]$VmName,

        [Parameter(Mandatory)]
        [PSCredential]$Credential,

        [Parameter(Mandatory)]
        [hashtable[]]$Files
    )

    $session = New-PSSession -VMName $VmName -Credential $Credential
    try {
        $destDirs = @($Files | ForEach-Object { Split-Path -Parent $_.Dest } | Select-Object -Unique)
        Invoke-Command -Session $session -ScriptBlock {
            @($using:destDirs) | ForEach-Object {
                New-Item -ItemType Directory -Path $_ -Force | Out-Null
            }
        } | Out-Null

        foreach ($f in $Files) {
            if (-not (Test-Path -LiteralPath $f.Src)) {
                throw "Local source file missing: $($f.Src)"
            }
            Copy-Item -Path $f.Src -Destination $f.Dest -ToSession $session -Force
        }

        $destPaths = @($Files | ForEach-Object { $_.Dest })
        Invoke-Command -Session $session -ScriptBlock {
            @($using:destPaths) | ForEach-Object {
                Unblock-File -LiteralPath $_ -ErrorAction SilentlyContinue
            }
        } | Out-Null
        Write-Output "[SYNC] $VmName updated $($Files.Count) file(s)"
    }
    finally {
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot

if ($null -eq $SrvCred) {
    $SrvCred = Get-Credential -UserName 'Administrator' -Message 'CORP-BK-01 / Server Local Administrator'
}
if ($null -eq $DomCred) {
    $DomCred = Get-Credential -UserName 'CORP\Administrator' -Message 'CORP\Administrator Domain Admin'
}

Write-Output '=== [1/4] Starting CORP-FW-01 (OPNsense Firewall) ==='
$fwVm = Get-VM -Name 'CORP-FW-01' -ErrorAction Stop
if ($fwVm.State -ne 'Running') {
    Start-VM -Name 'CORP-FW-01' | Out-Null
}
$fwProbe = Wait-LabSshReady -Label 'CORP-FW-01' -User 'root' -TargetHost $OpnsenseHost -Command 'echo OPNSENSE_OK' -MaxWaitSec $TimeoutSeconds

Write-Output '=== [2/4] Starting CORP-DC-01 (AD DS / DNS / NTP) ==='
$dcVm = Get-VM -Name 'CORP-DC-01' -ErrorAction Stop
if ($dcVm.State -ne 'Running') {
    Start-VM -Name 'CORP-DC-01' | Out-Null
}
$dcProbe = Wait-LabVmReady -VmName 'CORP-DC-01' -Credential $DomCred -RequiredServices @('NTDS', 'DNS') -MaxWaitSec $TimeoutSeconds

Write-Output '=== [3/4] Starting Tier-2 Servers & Workstation ==='
$tier2Vms = @('CORP-FS-01', 'CORP-DB-01', 'CORP-BK-01', 'CORP-MGMT-DOCKER', 'CORP-PC-001')
if ($IncludeTestLnx) {
    $tier2Vms += 'CORP-TEST-LNX'
}
foreach ($vmName in $tier2Vms) {
    $vmObj = Get-VM -Name $vmName -ErrorAction Stop
    if ($vmObj.State -ne 'Running') {
        Start-VM -Name $vmName | Out-Null
        Write-Output "[BOOT] Started $vmName"
    }
    else {
        Write-Output "[OK] $vmName already Running"
    }
}

$fsProbe = Wait-LabVmReady -VmName 'CORP-FS-01' -Credential $DomCred -RequiredServices @('LanmanServer') -MaxWaitSec $TimeoutSeconds
$dbProbe = Wait-LabVmReady -VmName 'CORP-DB-01' -Credential $DomCred -RequiredServices @('MSSQLSERVER') -MaxWaitSec $TimeoutSeconds
$bkProbe = Wait-LabVmReady -VmName 'CORP-BK-01' -Credential $SrvCred -MaxWaitSec $TimeoutSeconds
$pcProbe = Wait-LabVmReady -VmName 'CORP-PC-001' -Credential $DomCred -RequiredServices @('LanmanWorkstation') -MaxWaitSec $TimeoutSeconds
$mgmtProbe = Wait-LabSshReady -Label 'CORP-MGMT-DOCKER' -User 'opsadmin' -TargetHost $MgmtHost -Command "docker ps --filter name=corp-uptime-kuma --format '{{.Names}} {{.Status}}'" -MaxWaitSec $TimeoutSeconds

if (-not $SkipSync) {
    Write-Output '=== [4/4] Syncing latest repository scripts into C:\Lab on VMs ==='
    if ($dcProbe.Ready) {
        Copy-LabFilesToVm -VmName 'CORP-DC-01' -Credential $DomCred -Files @(
            @{ Src = (Join-Path $repoRoot 'phase2-full\scripts\onboard_user.ps1'); Dest = 'C:\Lab\phase2-full\scripts\onboard_user.ps1' },
            @{ Src = (Join-Path $repoRoot 'phase2-full\expected_acl.json');          Dest = 'C:\Lab\phase2-full\expected_acl.json' }
        )
    }
    if ($fsProbe.Ready) {
        Copy-LabFilesToVm -VmName 'CORP-FS-01' -Credential $DomCred -Files @(
            @{ Src = (Join-Path $repoRoot 'phase1-mvp\scripts\check_share_acl.ps1'); Dest = 'C:\Lab\phase1-mvp\scripts\check_share_acl.ps1' },
            @{ Src = (Join-Path $repoRoot 'phase2-full\expected_acl.json');          Dest = 'C:\Lab\phase2-full\expected_acl.json' }
        )
    }
    if ($pcProbe.Ready) {
        Copy-LabFilesToVm -VmName 'CORP-PC-001' -Credential $DomCred -Files @(
            @{ Src = (Join-Path $repoRoot 'phase1-mvp\diagnose_access.ps1'); Dest = 'C:\Lab\phase1-mvp\diagnose_access.ps1' }
        )
    }
    if ($bkProbe.Ready) {
        Copy-LabFilesToVm -VmName 'CORP-BK-01' -Credential $SrvCred -Files @(
            @{ Src = (Join-Path $repoRoot 'phase2-full\scripts\disk_check_pull.ps1'); Dest = 'C:\Lab\phase2-full\scripts\disk_check_pull.ps1' },
            @{ Src = (Join-Path $repoRoot 'phase2-full\scripts\backup_pull.ps1');     Dest = 'C:\Lab\phase2-full\scripts\backup_pull.ps1' },
            @{ Src = (Join-Path $repoRoot 'phase2-full\scripts\backup_mssql.ps1');    Dest = 'C:\Lab\phase2-full\scripts\backup_mssql.ps1' }
        )
    }
}

Write-Output ''
Write-Output '=== LIVE LAB READINESS SUMMARY ==='
$vmSummary = @(Get-VM -Name 'CORP-*' | Sort-Object Name | ForEach-Object {
    $probeText = switch ($_.Name) {
        'CORP-FW-01'       { if ($fwProbe.Ready) { 'SSH OK' } else { "SSH WARN: $($fwProbe.Detail)" } }
        'CORP-DC-01'       { if ($dcProbe.Ready) { 'PSDirect + AD/DNS OK' } else { 'NOT READY' } }
        'CORP-FS-01'       { if ($fsProbe.Ready) { 'PSDirect + SMB OK' } else { 'NOT READY' } }
        'CORP-DB-01'       { if ($dbProbe.Ready) { 'PSDirect + MSSQL OK' } else { 'NOT READY' } }
        'CORP-BK-01'       { if ($bkProbe.Ready) { 'PSDirect OK' } else { 'NOT READY' } }
        'CORP-PC-001'      { if ($pcProbe.Ready) { 'PSDirect OK' } else { 'NOT READY' } }
        'CORP-MGMT-DOCKER' { if ($mgmtProbe.Ready) { $mgmtProbe.Detail } else { 'SSH NOT READY' } }
        default            { 'On-Demand (Start/Stop Demo)' }
    }
    [PSCustomObject]@{
        VM    = $_.Name
        State = $_.State
        Probe = $probeText
    }
})
$vmSummary | Format-Table -AutoSize | Out-String | ForEach-Object { $_.TrimEnd() }
Write-Output 'Next step: .\ops-portal\start_backend.ps1 -Mode Live -DomCred $domCred -SrvCred $srvCred'
