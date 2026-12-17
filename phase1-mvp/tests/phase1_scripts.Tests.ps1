BeforeAll {
    $script:Phase1Root = Split-Path -Path $PSScriptRoot -Parent
    $script:ExpectedAclFile = Join-Path -Path $script:Phase1Root -ChildPath 'expected_acl.json'
    $script:ScriptsDir = Join-Path -Path $script:Phase1Root -ChildPath 'scripts'
    $script:DiagnoseScript = Join-Path -Path $script:Phase1Root -ChildPath 'diagnose_access.ps1'
    $script:CheckAclScript = Join-Path -Path $script:ScriptsDir -ChildPath 'check_share_acl.ps1'
    $script:HostsHelperScript = Join-Path -Path $script:ScriptsDir -ChildPath 'hosts_helper.ps1'
    $script:ResetLabScript = Join-Path -Path $script:ScriptsDir -ChildPath 'reset_lab.ps1'
    $script:PwshExe = (Get-Process -Id $PID).Path

    . $script:DiagnoseScript
    . $script:CheckAclScript
    . $script:HostsHelperScript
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

    It 'reports 0 mismatches when SMB Share and NTFS permissions match expected_acl.json' {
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
            -ActualNtfsPermissions $actualNtfs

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
