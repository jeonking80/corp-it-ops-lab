<#
.SYNOPSIS
    Idempotent Phase 1 MVP setup script for CORP-FS-01 (server) and CORP-PC-001 (client).

.DESCRIPTION
    Configures the Phase 1 local-account lab environment per D-03, D-04, and D-05:
      - Creates/updates local test accounts 'prod01' and 'design01' using SecureString passwords
      - When -ClientOnly is specified (run on CORP-PC-001), only creates local accounts for pass-through auth
      - On CORP-FS-01 (default), creates share directories, optional sample CAD files, disables NTFS
        inheritance, removes BUILTIN\Users and Everyone, applies explicit NTFS ACEs, and creates/reconciles
        SMB shares with explicit Share Permissions from expected_acl.json.

    Safe to re-run (idempotent). Must be executed in an elevated (Administrator) PowerShell session.

.PARAMETER ClientOnly
    When set, only configures local accounts (prod01, design01) on CORP-PC-001 without touching folders/shares.

.PARAMETER ExpectedAclPath
    Path to expected_acl.json. Defaults to '..\expected_acl.json' relative to this script.

.PARAMETER ProdPassword
    SecureString password for local account 'prod01'. Prompted interactively if omitted.

.PARAMETER DesignPassword
    SecureString password for local account 'design01'. Prompted interactively if omitted.

.PARAMETER CreateSampleFiles
    Creates harmless placeholder CAD files in CAD_Release and CAD_Source if not already present.

.EXAMPLE
    # On CORP-FS-01 (Administrator PowerShell)
    .\lab_setup.ps1 -CreateSampleFiles

.EXAMPLE
    # On CORP-PC-001 (Administrator PowerShell) - enter the exact same passwords as on CORP-FS-01
    .\lab_setup.ps1 -ClientOnly
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [switch]$ClientOnly,

    [Parameter()]
    [string]$ExpectedAclPath = '',

    [Parameter()]
    [SecureString]$ProdPassword,

    [Parameter()]
    [SecureString]$DesignPassword,

    [Parameter()]
    [switch]$CreateSampleFiles
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Set-LabLocalAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$UserName,

        [Parameter(Mandatory)]
        [string]$Description,

        [Parameter(Mandatory)]
        [SecureString]$Password
    )

    $existing = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($PSCmdlet.ShouldProcess($UserName, 'Update local user password and flags')) {
            Set-LocalUser -Name $UserName -Password $Password -Description $Description -PasswordNeverExpires $true -UserMayChangePassword $false
            Enable-LocalUser -Name $UserName
            Write-Output "[OK] Updated local user: $UserName"
        }
    } else {
        if ($PSCmdlet.ShouldProcess($UserName, 'Create local user')) {
            New-LocalUser -Name $UserName -Password $Password -Description $Description -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
            Add-LocalGroupMember -Group 'Users' -Member $UserName -ErrorAction SilentlyContinue
            Write-Output "[OK] Created local user: $UserName"
        }
    }
}

function Set-LabSmbShare {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ShareSpec
    )

    $shareName = $ShareSpec.shareName
    $folderPath = $ShareSpec.path

    if ($PSCmdlet.ShouldProcess($shareName, 'Configure SMB share and explicit share permissions')) {
        $existingShare = Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue
        if ($existingShare -and ($existingShare.Path.TrimEnd('\', '/') -ine $folderPath.TrimEnd('\', '/'))) {
            Remove-SmbShare -Name $shareName -Force
            $existingShare = $null
        }

        if (-not $existingShare) {
            New-SmbShare -Name $shareName -Path $folderPath -Description $ShareSpec.purpose -FullAccess 'Administrators' | Out-Null
        }

        $currentAccess = @(Get-SmbShareAccess -Name $shareName)
        foreach ($acc in $currentAccess) {
            if ([string]$acc.AccessControlType -eq 'Deny') {
                Unblock-SmbShareAccess -Name $shareName -AccountName $acc.AccountName -Force | Out-Null
            } else {
                Revoke-SmbShareAccess -Name $shareName -AccountName $acc.AccountName -Force | Out-Null
            }
        }

        foreach ($perm in $ShareSpec.sharePermissions) {
            Grant-SmbShareAccess -Name $shareName -AccountName $perm.principal -AccessRight $perm.accessRight -Force | Out-Null
        }
        Write-Information -MessageData "[OK] Applied explicit SMB Share permissions on \\$env:COMPUTERNAME\$shareName" -InformationAction Continue
    }
}

function Set-LabShareAndNtfsAcl {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ShareSpec
    )

    $folderPath = $ShareSpec.path

    if (-not (Test-Path -LiteralPath $folderPath)) {
        if ($PSCmdlet.ShouldProcess($folderPath, 'Create share directory')) {
            New-Item -ItemType Directory -Path $folderPath -Force | Out-Null
            Write-Output "[OK] Created directory: $folderPath"
        }
    }

    # Apply explicit NTFS ACL with inheritance disabled (D-04)
    if ($PSCmdlet.ShouldProcess($folderPath, 'Configure explicit NTFS ACL (inheritance disabled)')) {
        $acl = Get-Acl -LiteralPath $folderPath
        $acl.SetAccessRuleProtection($true, $false)

        foreach ($existingRule in @($acl.Access)) {
            [void]$acl.RemoveAccessRuleSpecific($existingRule)
        }

        $inheritFlags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $propFlags = [System.Security.AccessControl.PropagationFlags]::None

        foreach ($entry in $ShareSpec.ntfsPermissions) {
            $rights = [System.Security.AccessControl.FileSystemRights]$entry.rights
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $entry.principal,
                $rights,
                $inheritFlags,
                $propFlags,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $acl.AddAccessRule($rule)
        }

        Set-Acl -LiteralPath $folderPath -AclObject $acl
        Write-Output "[OK] Applied explicit NTFS ACL on $folderPath"
    }

    # Reconcile SMB Share and explicit Share Permissions (D-05, Items C & D)
    Set-LabSmbShare -ShareSpec $ShareSpec
}

function Initialize-SampleCadFileSet {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ExpectedSpec
    )

    $samples = @{
        'CAD_Release' = @{
            FileName = 'hull_block_A101_rev3_RELEASE.pdf.txt'
            Content  = "CORP-IT-OPS-LAB Phase 1 Sample Released Drawing (Read-Only for prod01)`r`nRevision: Rev.3"
        }
        'CAD_Source'  = @{
            FileName = 'hull_block_A101_MASTER_SOURCE.dwg.txt'
            Content  = "CORP-IT-OPS-LAB Phase 1 Sample Master CAD Source (Design Team Only)`r`nConfidentiality: Restricted"
        }
    }

    foreach ($share in $ExpectedSpec.shares) {
        if ($samples.ContainsKey($share.shareName)) {
            $sampleInfo = $samples[$share.shareName]
            $targetFile = Join-Path -Path $share.path -ChildPath $sampleInfo.FileName
            if (-not (Test-Path -LiteralPath $targetFile)) {
                if ($PSCmdlet.ShouldProcess($targetFile, 'Create sample CAD file')) {
                    Set-Content -LiteralPath $targetFile -Value $sampleInfo.Content -Encoding UTF8
                    Write-Output "[OK] Created sample file: $targetFile"
                }
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if (-not $ProdPassword) {
            $ProdPassword = Read-Host -Prompt 'Enter password for local account prod01 (must match on both PC and FS)' -AsSecureString
        }
        if (-not $DesignPassword) {
            $DesignPassword = Read-Host -Prompt 'Enter password for local account design01 (must match on both PC and FS)' -AsSecureString
        }

        Set-LabLocalAccount -UserName 'prod01' -Description 'Phase 1 Production Team Test Account' -Password $ProdPassword
        Set-LabLocalAccount -UserName 'design01' -Description 'Phase 1 Design Team Test Account' -Password $DesignPassword

        if ($ClientOnly) {
            Write-Output 'Phase 1 client-only setup complete (CORP-PC-001 local accounts ready).'
            exit 0
        }

        if ([string]::IsNullOrWhiteSpace($ExpectedAclPath)) {
            $ExpectedAclPath = Join-Path -Path $PSScriptRoot -ChildPath '..\expected_acl.json'
        }
        if (-not (Test-Path -LiteralPath $ExpectedAclPath)) {
            throw "Expected ACL specification not found: $ExpectedAclPath"
        }
        $expectedSpec = Get-Content -LiteralPath $ExpectedAclPath -Raw -Encoding UTF8 | ConvertFrom-Json

        foreach ($shareSpec in $expectedSpec.shares) {
            Set-LabShareAndNtfsAcl -ShareSpec $shareSpec
        }

        if ($CreateSampleFiles) {
            Initialize-SampleCadFileSet -ExpectedSpec $expectedSpec
        }

        Write-Output 'Phase 1 server setup complete (CORP-FS-01 accounts, folders, NTFS ACL, and SMB shares ready).'
        exit 0
    } catch {
        Write-Error "lab_setup.ps1 failed: $($_.Exception.Message)"
        exit 1
    }
}
