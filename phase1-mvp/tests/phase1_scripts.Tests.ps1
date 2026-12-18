BeforeAll {
    $script:Phase1Root = Split-Path -Path $PSScriptRoot -Parent
    $script:ExpectedAclFile = Join-Path -Path $script:Phase1Root -ChildPath 'expected_acl.json'
    $script:ScriptsDir = Join-Path -Path $script:Phase1Root -ChildPath 'scripts'
    $script:DiagnoseScript = Join-Path -Path $script:Phase1Root -ChildPath 'diagnose_access.ps1'
    $script:CheckAclScript = Join-Path -Path $script:ScriptsDir -ChildPath 'check_share_acl.ps1'
    $script:HostsHelperScript = Join-Path -Path $script:ScriptsDir -ChildPath 'hosts_helper.ps1'
    $script:LabSetupScript = Join-Path -Path $script:ScriptsDir -ChildPath 'lab_setup.ps1'
    $script:ResetLabScript = Join-Path -Path $script:ScriptsDir -ChildPath 'reset_lab.ps1'
    $script:PwshExe = (Get-Process -Id $PID).Path

    . $script:DiagnoseScript
    . $script:CheckAclScript
    . $script:HostsHelperScript
    . $script:LabSetupScript
    . $script:ResetLabScript

    # Define cross-platform SMB command stubs only when running on non-Windows runners so Pester Mock works on both Ubuntu and Windows
    $smbStubs = @{
        'Get-SmbShare'           = { param([string]$Name) $null = $Name }
        'Remove-SmbShare'        = { param([string]$Name, [switch]$Force) $null = $Name, $Force }
        'New-SmbShare'           = { param([string]$Name, [string]$Path, [string]$Description, [string[]]$FullAccess) $null = $Name, $Path, $Description, $FullAccess }
        'Get-SmbShareAccess'     = { param([string]$Name) $null = $Name }
        'Unblock-SmbShareAccess' = { param([string]$Name, [string]$AccountName, [switch]$Force) $null = $Name, $AccountName, $Force }
        'Revoke-SmbShareAccess'  = { param([string]$Name, [string]$AccountName, [switch]$Force) $null = $Name, $AccountName, $Force }
        'Grant-SmbShareAccess'   = { param([string]$Name, [string]$AccountName, [string]$AccessRight, [switch]$Force) $null = $Name, $AccountName, $AccessRight, $Force }
    }
    foreach ($cmd in $smbStubs.Keys) {
        if (-not (Get-Command -Name $cmd -ErrorAction SilentlyContinue)) {
            Set-Item -Path ("Function:global:$cmd") -Value $smbStubs[$cmd]
        }
    }
}

Describe 'expected_acl.json specification' {
    It 'parses cleanly and defines CAD_Release and CAD_Source with inheritance disabled' {
        $spec = Get-Content -LiteralPath $script:ExpectedAclFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $shareNames = $spec.shares | Select-Object -ExpandProperty shareName
        $shareNames | Should -Contain 'CAD_Release'
        $shareNames | Should -Contain 'CAD_Source'

        foreach ($s in $spec.shares) {
            $s.disableInheritance | Should -BeTrue
            $s.disallowedPrincipals | Should -Contain 'BUILTIN\Users'
            $s.disallowedPrincipals | Should -Contain 'Everyone'
        }

        $source = $spec.shares | Where-Object { $_.shareName -eq 'CAD_Source' }
        $source.disallowedPrincipals | Should -Contain 'prod01'
    }
}

Describe 'diagnose_access.ps1 - Resolve-DiagnosisResult' {
    It 'returns exit code 40 when gateway ping fails' {
        $res = Resolve-DiagnosisResult -GatewayPingOk $false -NameResolutionOk $false -Tcp445Ok $false -ShareAccessOk $false
        $res.ExitCode | Should -Be 40
        $res.CauseCode | Should -Be 'NET_BASE'
    }

    It 'returns exit code 10 for Cause A (DNS / hosts mismatch)' {
        $res = Resolve-DiagnosisResult -GatewayPingOk $true -NameResolutionOk $false -Tcp445Ok $false -ShareAccessOk $false
        $res.ExitCode | Should -Be 10
        $res.CauseCode | Should -Be 'CAUSE_A_DNS'
    }

    It 'returns exit code 20 for Cause B (TCP 445 blocked)' {
        $res = Resolve-DiagnosisResult -GatewayPingOk $true -NameResolutionOk $true -Tcp445Ok $false -ShareAccessOk $false
        $res.ExitCode | Should -Be 20
        $res.CauseCode | Should -Be 'CAUSE_B_TCP445'
    }

    It 'returns exit code 30 and frames Cause C as a candidate requiring server Share vs NTFS inspection' {
        $res = Resolve-DiagnosisResult `
            -GatewayPingOk $true `
            -NameResolutionOk $true `
            -Tcp445Ok $true `
            -ShareAccessOk $false `
            -ShareErrorType 'System.UnauthorizedAccessException' `
            -ShareErrorMessage 'Access to the path is denied.'

        $res.ExitCode | Should -Be 30
        $res.CauseCode | Should -Be 'CAUSE_C_PERMISSION_CANDIDATE'
        $res.Verdict | Should -Match '후보'
        $res.NextAction | Should -Match 'check_share_acl\.ps1'
    }

    It 'returns exit code 1 for non-permission share errors' {
        $res = Resolve-DiagnosisResult `
            -GatewayPingOk $true `
            -NameResolutionOk $true `
            -Tcp445Ok $true `
            -ShareAccessOk $false `
            -ShareErrorType 'System.IO.IOException' `
            -ShareErrorMessage 'The network name cannot be found.'

        $res.ExitCode | Should -Be 1
        $res.CauseCode | Should -Be 'SHARE_UNKNOWN_ERROR'
    }

    It 'returns exit code 0 when all checks succeed' {
        $res = Resolve-DiagnosisResult -GatewayPingOk $true -NameResolutionOk $true -Tcp445Ok $true -ShareAccessOk $true
        $res.ExitCode | Should -Be 0
        $res.CauseCode | Should -Be 'OK'
    }
}

Describe 'check_share_acl.ps1 - Compare-ShareAclState' {
    BeforeAll {
        $spec = Get-Content -LiteralPath $script:ExpectedAclFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $script:ReleaseSpec = $spec.shares | Where-Object { $_.shareName -eq 'CAD_Release' }
    }

    It 'reports 0 mismatches when SMB Share, NTFS permissions, and actual path match expected_acl.json' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs `
            -ActualSharePath 'd:\shares\cad_release\'

        @($mismatches).Count | Should -Be 0
    }

    It 'detects Cause C (missing prod01 NTFS ReadAndExecute while SMB Share remains intact)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'NTFS'
        $mismatches[0].Message | Should -Match 'prod01'
    }

    It 'flags inheritance enabled and disallowed BUILTIN\Users entry (R-01 guard)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Users'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $true `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        $types = $mismatches | Select-Object -ExpandProperty Type
        $types | Should -Contain 'InheritanceEnabled'
        $types | Should -Contain 'DisallowedPrincipal'
    }

    It 'detects explicit Deny entries on SMB and NTFS even when Allow entries remain' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Deny'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Deny'; FileSystemRights = 'ReadAndExecute' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        $denyItems = @($mismatches | Where-Object { $_.Type -eq 'ExplicitDeny' })
        $denyItems.Count | Should -Be 2
        ($denyItems | Select-Object -ExpandProperty Layer) | Should -Contain 'SMB'
        ($denyItems | Select-Object -ExpandProperty Layer) | Should -Contain 'NTFS'
    }

    It 'detects unexpected extra Allow principals not listed in expected_acl.json' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\contractor01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\contractor01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        $extraItems = @($mismatches | Where-Object { $_.Type -eq 'UnexpectedPrincipal' })
        $extraItems.Count | Should -Be 2
        ($extraItems | Select-Object -ExpandProperty Layer) | Should -Contain 'SMB'
        ($extraItems | Select-Object -ExpandProperty Layer) | Should -Contain 'NTFS'
    }

    It 'detects excess NTFS rights on a single ACE (Item A: ReadAndExecute, Write, Synchronize)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Write, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'NTFS'
        $mismatches[0].Type | Should -Be 'ExcessPermissions'
    }

    It 'detects excess NTFS rights split across two Allow ACEs for the same principal (Item A)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'WriteData, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Type | Should -Be 'ExcessPermissions'
    }

    It 'detects insufficient NTFS rights such as Read instead of ReadAndExecute (Item A)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'Read, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'NTFS'
        $mismatches[0].Type | Should -Be 'MissingOrMismatch'
    }

    It 'detects excess SMB share rights such as Change instead of Read for prod01 (Item A)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'SMB'
        $mismatches[0].Type | Should -Be 'ExcessPermissions'
    }

    It 'detects actual SMB share path mismatch against expected_acl.json (Item D)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs `
            -ActualSharePath 'D:\Shares\Other'

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'SMB'
        $mismatches[0].Type | Should -Be 'SharePathMismatch'
    }

    It 'flags InheritOnly ACE that does not apply to the shared folder itself (Item G)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize'; PropagationFlags = 'InheritOnly' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'NTFS'
        $mismatches[0].Type | Should -Be 'MissingOrMismatch'
        $mismatches[0].Message | Should -Match 'InheritOnly'
    }

    It 'allows paired Windows generic InheritOnly ACEs only when mapped rights do not exceed expected permissions (R-04)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = '268435456'; PropagationFlags = 'InheritOnly' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = '-536805376'; PropagationFlags = 'InheritOnly' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = '-1610612736'; PropagationFlags = 'InheritOnly' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 0
    }

    It 'flags excessive generic GENERIC_ALL InheritOnly ACE granted to ReadAndExecute principal (R-04)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = '268435456'; PropagationFlags = 'InheritOnly' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'NTFS'
        $mismatches[0].Type | Should -Be 'ExcessPermissions'
    }

    It 'flags generic Modify (-536805376) InheritOnly ACE granted to ReadAndExecute principal (R-04)' {
        $actualShare = @(
            [PSCustomObject]@{ AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; AccessRight = 'Change' }
            [PSCustomObject]@{ AccountName = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        )
        $actualNtfs = @(
            [PSCustomObject]@{ IdentityReference = 'NT AUTHORITY\SYSTEM'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\design01'; AccessControlType = 'Allow'; FileSystemRights = 'Modify, Synchronize'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute, Synchronize'; PropagationFlags = 'None' }
            [PSCustomObject]@{ IdentityReference = 'CORP-FS-01\prod01'; AccessControlType = 'Allow'; FileSystemRights = '-536805376'; PropagationFlags = 'InheritOnly' }
        )

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $script:ReleaseSpec `
            -InheritanceEnabled $false `
            -ActualSharePermissions $actualShare `
            -ActualNtfsPermissions $actualNtfs

        @($mismatches).Count | Should -Be 1
        $mismatches[0].Layer | Should -Be 'NTFS'
        $mismatches[0].Type | Should -Be 'ExcessPermissions'
    }
}

Describe 'hosts_helper.ps1 - Get-UpdatedHostsContent' {
    It 'replaces existing CORP-FS-01 entry and restores cleanly without duplicates' {
        $initial = @(
            '# localhost'
            "10.10.30.20`tCORP-FS-01`t# corp-it-ops-lab"
        )
        $injected = Get-UpdatedHostsContent -Lines $initial -HostName 'CORP-FS-01' -TargetIP '10.10.30.99' -Tag '# corp-it-ops-lab-fault-A'
        @($injected | Where-Object { $_ -match 'CORP-FS-01' }).Count | Should -Be 1
        ($injected -join "`n") | Should -Match '10\.10\.30\.99\s+CORP-FS-01'

        $restored = Get-UpdatedHostsContent -Lines $injected -HostName 'CORP-FS-01' -TargetIP '10.10.30.20' -Tag '# corp-it-ops-lab'
        @($restored | Where-Object { $_ -match 'CORP-FS-01' }).Count | Should -Be 1
        ($restored -join "`n") | Should -Match '10\.10\.30\.20\s+CORP-FS-01'
    }

    It 'leaves prefixed hostnames (CORP-FS-01-backup) and comments untouched while keeping co-located aliases (Item E)' {
        $initial = @(
            '10.10.30.50	CORP-FS-01-backup	# backup mirror'
            '10.10.30.60	other-srv	# CORP-FS-01 comment mention'
            '10.10.30.70	alias-keep	CORP-FS-01'
        )
        $updated = Get-UpdatedHostsContent -Lines $initial -HostName 'CORP-FS-01' -TargetIP '10.10.30.99' -Tag '# corp-it-ops-lab-fault-A'

        ($updated -join "`n") | Should -Match '10\.10\.30\.50\s+CORP-FS-01-backup'
        ($updated -join "`n") | Should -Match '10\.10\.30\.60\s+other-srv\s+# CORP-FS-01 comment mention'
        ($updated -join "`n") | Should -Match '10\.10\.30\.70\s+alias-keep'
        ($updated -join "`n") | Should -Match '10\.10\.30\.99\s+CORP-FS-01\s+# corp-it-ops-lab-fault-A'
    }
}

Describe 'SMB share reconciliation - Unblock Deny and recreate mismatched path (Items C & D)' {
    BeforeAll {
        $spec = Get-Content -LiteralPath $script:ExpectedAclFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $script:ReleaseSpec = $spec.shares | Where-Object { $_.shareName -eq 'CAD_Release' }
    }

    It 'Set-LabSmbShare removes mismatched share path, unblocks Deny ACE, revokes Allow ACE, and grants expected rights' {
        Mock -CommandName Get-SmbShare -MockWith {
            [PSCustomObject]@{ Name = 'CAD_Release'; Path = 'D:\Shares\WrongFolder' }
        }
        Mock -CommandName Remove-SmbShare -MockWith { }
        Mock -CommandName New-SmbShare -MockWith { }
        Mock -CommandName Get-SmbShareAccess -MockWith {
            @(
                [PSCustomObject]@{ AccountName = 'prod01'; AccessControlType = 'Deny'; AccessRight = 'Read' }
                [PSCustomObject]@{ AccountName = 'Everyone'; AccessControlType = 'Allow'; AccessRight = 'Read' }
            )
        }
        Mock -CommandName Unblock-SmbShareAccess -MockWith { }
        Mock -CommandName Revoke-SmbShareAccess -MockWith { }
        Mock -CommandName Grant-SmbShareAccess -MockWith { }

        Set-LabSmbShare -ShareSpec $script:ReleaseSpec

        Should -Invoke -CommandName Remove-SmbShare -Times 1 -Exactly
        Should -Invoke -CommandName New-SmbShare -Times 1 -Exactly
        Should -Invoke -CommandName Unblock-SmbShareAccess -Times 1 -Exactly -ParameterFilter { $AccountName -eq 'prod01' }
        Should -Invoke -CommandName Revoke-SmbShareAccess -Times 1 -Exactly -ParameterFilter { $AccountName -eq 'Everyone' }
        Should -Invoke -CommandName Grant-SmbShareAccess -Times 3 -Exactly
    }

    It 'Reset-LabSmbShare removes mismatched share path, unblocks Deny ACE, revokes Allow ACE, and grants expected rights' {
        Mock -CommandName Get-SmbShare -MockWith {
            [PSCustomObject]@{ Name = 'CAD_Release'; Path = 'D:\Shares\WrongFolder' }
        }
        Mock -CommandName Remove-SmbShare -MockWith { }
        Mock -CommandName New-SmbShare -MockWith { }
        Mock -CommandName Get-SmbShareAccess -MockWith {
            @(
                [PSCustomObject]@{ AccountName = 'prod01'; AccessControlType = 'Deny'; AccessRight = 'Read' }
                [PSCustomObject]@{ AccountName = 'Everyone'; AccessControlType = 'Allow'; AccessRight = 'Read' }
            )
        }
        Mock -CommandName Unblock-SmbShareAccess -MockWith { }
        Mock -CommandName Revoke-SmbShareAccess -MockWith { }
        Mock -CommandName Grant-SmbShareAccess -MockWith { }

        Reset-LabSmbShare -ShareSpec $script:ReleaseSpec

        Should -Invoke -CommandName Remove-SmbShare -Times 1 -Exactly
        Should -Invoke -CommandName New-SmbShare -Times 1 -Exactly
        Should -Invoke -CommandName Unblock-SmbShareAccess -Times 1 -Exactly -ParameterFilter { $AccountName -eq 'prod01' }
        Should -Invoke -CommandName Revoke-SmbShareAccess -Times 1 -Exactly -ParameterFilter { $AccountName -eq 'Everyone' }
        Should -Invoke -CommandName Grant-SmbShareAccess -Times 3 -Exactly
    }
}

Describe 'Direct script entrypoint execution and exit codes' {
    BeforeEach {
        $script:TestTempDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("p1_entry_" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:TestTempDir -Force | Out-Null
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:TestTempDir) {
            Remove-Item -LiteralPath $script:TestTempDir -Recurse -Force
        }
    }

    It 'diagnose_access.ps1 returns exit code 40 (not 1) when gateway ping fails and writes JSON + console summary' {
        $output = & $script:PwshExe -NoProfile -File $script:DiagnoseScript `
            -ServerName 'CORP-FS-01' `
            -ExpectedIP '10.10.30.20' `
            -GatewayIP 'nonexistent-gw.invalid' `
            -LogDir $script:TestTempDir 2>&1
        $exitCode = $LASTEXITCODE

        $exitCode | Should -Be 40
        ($output -join "`n") | Should -Match '=== Access Diagnosis Summary'
        ($output -join "`n") | Should -Match 'ExitCode\s*:\s*40'
        @(Get-ChildItem -LiteralPath $script:TestTempDir -Filter 'diag_*.json').Count | Should -Be 1
    }

    It 'diagnose_access.ps1 returns exit code 10 (Cause A) when gateway responds but hostname fails resolution' {
        $output = & $script:PwshExe -NoProfile -File $script:DiagnoseScript `
            -ServerName 'nonexistent-host.corp.invalid' `
            -ExpectedIP '10.10.30.20' `
            -GatewayIP '127.0.0.1' `
            -LogDir $script:TestTempDir 2>&1
        $exitCode = $LASTEXITCODE

        $exitCode | Should -Be 10
        ($output -join "`n") | Should -Match 'ExitCode\s*:\s*10'
    }

    It 'check_share_acl.ps1 returns exit code 2 (not 1) on mismatches and writes JSON + console summary' {
        $output = & $script:PwshExe -NoProfile -File $script:CheckAclScript `
            -ExpectedAclPath $script:ExpectedAclFile `
            -LogDir $script:TestTempDir 2>&1
        $exitCode = $LASTEXITCODE

        $exitCode | Should -Be 2
        ($output -join "`n") | Should -Match '=== Share: CAD_Release'
        @(Get-ChildItem -LiteralPath $script:TestTempDir -Filter 'acl_check_*.json').Count | Should -Be 1
    }

    It 'check_share_acl.ps1 resolves default ExpectedAclPath via $PSScriptRoot when invoked with -File without -ExpectedAclPath' {
        $output = & $script:PwshExe -NoProfile -File $script:CheckAclScript `
            -LogDir $script:TestTempDir 2>&1
        $exitCode = $LASTEXITCODE

        $exitCode | Should -Be 2
        ($output -join "`n") | Should -Match '=== Share: CAD_Release'
        ($output -join "`n") | Should -Not -Match 'empty string'
    }

    It 'reset_lab.ps1 refuses direct execution without explicit -Target' {
        $output = & $script:PwshExe -NoProfile -File $script:ResetLabScript 2>&1
        $exitCode = $LASTEXITCODE

        $exitCode | Should -Be 1
        ($output -join "`n") | Should -Match '-Target'
    }

    It 'reset_lab.ps1 preserves custom -ServerName and -HostsPath when importing hosts_helper.ps1' {
        $tempHosts = Join-Path -Path $script:TestTempDir -ChildPath 'hosts'
        Set-Content -LiteralPath $tempHosts -Value @(
            '# test hosts'
            "10.10.30.99`tCORP-CUSTOM-01`t# corp-it-ops-lab-fault-A"
        ) -Encoding ASCII

        $null = & $script:PwshExe -NoProfile -File $script:ResetLabScript `
            -Target Client `
            -ServerName 'CORP-CUSTOM-01' `
            -ExpectedIP '10.10.30.55' `
            -HostsPath $tempHosts 2>&1
        $exitCode = $LASTEXITCODE

        $exitCode | Should -Be 0
        $content = Get-Content -LiteralPath $tempHosts -Raw
        $content | Should -Match '10\.10\.30\.55\s+CORP-CUSTOM-01'
        $content | Should -Not -Match '10\.10\.30\.99'
    }
}
