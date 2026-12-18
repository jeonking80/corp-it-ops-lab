#Requires -Modules Pester

BeforeAll {
    $script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AclSpecPath = Join-Path $script:RepoRoot 'phase2-full/expected_acl.json'
    $script:MatrixPath = Join-Path $PSScriptRoot 'fw_test_matrix.csv'
    $script:ConfigsDir = Join-Path $script:RepoRoot 'phase2-full/configs'

    . (Join-Path $script:RepoRoot 'phase2-full/scripts/retention_helper.ps1')
    . (Join-Path $script:RepoRoot 'phase2-full/scripts/disk_check_pull.ps1')
    . (Join-Path $script:RepoRoot 'phase2-full/scripts/backup_pull.ps1')
    . (Join-Path $script:RepoRoot 'phase2-full/scripts/backup_mssql.ps1')
    . (Join-Path $script:RepoRoot 'phase2-full/scripts/onboard_user.ps1')
    . (Join-Path $PSScriptRoot 'test_connectivity.ps1')
    . (Join-Path $script:RepoRoot 'tools/mask_check.ps1')
}

Describe 'Phase 2 Expected ACL Schema (7-Share RBAC)' {
    BeforeAll {
        $script:AclSpec = Get-Content -LiteralPath $script:AclSpecPath -Raw -Encoding UTF8 | ConvertFrom-Json
    }

    It 'defines exactly the 7 Phase 2 shares with inheritance disabled' {
        $expectedNames = @(
            'Common_Notice',
            'Sales_Quotes',
            'CAD_Source',
            'CAD_Release',
            'QC_Reports',
            'WH_Bonded',
            'HR_Finance'
        )
        $actualNames = @($script:AclSpec.shares | ForEach-Object { $_.shareName })
        $actualNames.Count | Should -Be 7
        foreach ($name in $expectedNames) {
            $actualNames | Should -Contain $name
        }
        foreach ($share in $script:AclSpec.shares) {
            $share.disableInheritance | Should -BeTrue
        }
    }

    It 'enforces SoD on HR_Finance (disallows G_IT, grants Full/FullControl to G_Admin)' {
        $hr = $script:AclSpec.shares | Where-Object { $_.shareName -eq 'HR_Finance' }
        $hr | Should -Not -BeNullOrEmpty
        $hr.disallowedPrincipals | Should -Contain 'G_IT'
        @($hr.sharePermissions | Where-Object { $_.principal -eq 'G_IT' }).Count | Should -Be 0
        @($hr.ntfsPermissions | Where-Object { $_.principal -eq 'G_IT' }).Count | Should -Be 0
        ($hr.sharePermissions | Where-Object { $_.principal -eq 'G_Admin' }).accessRight | Should -Be 'Full'
        ($hr.ntfsPermissions | Where-Object { $_.principal -eq 'G_Admin' }).rights | Should -Be 'FullControl'
    }

    It 'isolates CAD_Source from production group G_Prod' {
        $cadSource = $script:AclSpec.shares | Where-Object { $_.shareName -eq 'CAD_Source' }
        $cadSource | Should -Not -BeNullOrEmpty
        $cadSource.disallowedPrincipals | Should -Contain 'G_Prod'
        @($cadSource.sharePermissions | Where-Object { $_.principal -eq 'G_Prod' }).Count | Should -Be 0
        @($cadSource.ntfsPermissions | Where-Object { $_.principal -eq 'G_Prod' }).Count | Should -Be 0
    }

    It 'grants svc_backup read-only access on all 7 shares for Pull backup' {
        foreach ($share in $script:AclSpec.shares) {
            ($share.sharePermissions | Where-Object { $_.principal -eq 'svc_backup' }).accessRight | Should -Be 'Read'
            ($share.ntfsPermissions | Where-Object { $_.principal -eq 'svc_backup' }).rights | Should -Be 'ReadAndExecute'
        }
    }
}

Describe 'Phase 2 Firewall Matrix (fw_test_matrix.csv)' {
    BeforeAll {
        $script:MatrixRows = @(Import-Csv -LiteralPath $script:MatrixPath)
    }

    It 'contains at least 45 unique valid test cases with stage classification' {
        $script:MatrixRows.Count | Should -BeGreaterOrEqual 45
        $ids = @($script:MatrixRows | ForEach-Object { $_.case_id })
        ($ids | Select-Object -Unique).Count | Should -Be $script:MatrixRows.Count

        foreach ($row in $script:MatrixRows) {
            $row.case_id | Should -Match '^FW-\d+$'
            $row.src_vlan | Should -Not -BeNullOrEmpty
            $row.src_host | Should -Not -BeNullOrEmpty
            $row.dst | Should -Not -BeNullOrEmpty
            $row.proto | Should -BeIn @('TCP', 'UDP', 'ICMP')
            $row.expected | Should -BeIn @('ALLOW', 'DENY')
            $row.stage | Should -BeIn @('M2_BASE', 'M3_SVC')
        }
    }

    It 'includes all 6 mandatory cases, 7 VLAN gateway ICMP rows, BK WinRM to DC, and admin_vpn DNS' {
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'HQ_CORP' -and $_.dst -eq '10.10.20.20' -and $_.port -eq '445' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'HQ_CORP' -and $_.dst -eq '10.10.25.10' -and $_.port -eq '1433' -and $_.expected -eq 'DENY' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'SRV' -and $_.dst -eq '10.10.25.10' -and $_.port -eq '1433' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'SRV' -and $_.dst -eq '10.10.40.100' -and $_.port -eq '4840' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'SRV' -and $_.dst -like '10.10.10.*' -and $_.expected -eq 'DENY' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'GUEST_WIFI' -and ($_.dst -like '10.10.20.*' -or $_.dst -like '10.10.10.*') -and $_.expected -eq 'DENY' }).Count | Should -BeGreaterOrEqual 2

        foreach ($gwIp in @('10.10.10.1', '10.10.20.1', '10.10.25.1', '10.10.30.1', '10.10.40.1', '10.10.50.1', '10.10.60.1')) {
            @($script:MatrixRows | Where-Object { $_.dst -eq $gwIp -and $_.proto -eq 'ICMP' -and $_.expected -eq 'ALLOW' -and $_.stage -eq 'M2_BASE' }).Count | Should -BeGreaterOrEqual 1
        }
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'MGMT' -and $_.src_host -eq '10.10.10.20' -and $_.dst -eq '10.10.20.10' -and $_.port -eq '5985' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'WG_VPN' -and $_.src_host -eq '10.10.99.2' -and $_.dst -eq '10.10.20.10' -and $_.port -eq '53' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
    }
}

Describe 'Backup Retention Helper (Get-BackupRetentionPlan)' {
    It 'keeps all snapshots when counts are below Daily=7 and Weekly=4 limits' {
        $items = @(
            1..5 | ForEach-Object {
                [PSCustomObject]@{ Tier = 'Daily'; Timestamp = (Get-Date).AddDays(-$_); Name = "d$_" }
            }
        ) + @(
            1..2 | ForEach-Object {
                [PSCustomObject]@{ Tier = 'Weekly'; Timestamp = (Get-Date).AddDays(-7 * $_); Name = "w$_" }
            }
        )

        $plan = Get-BackupRetentionPlan -BackupItems $items -KeepDaily 7 -KeepWeekly 4
        $plan.Keep.Count | Should -Be 7
        $plan.Remove.Count | Should -Be 0
    }

    It 'separately enforces Daily=7 and Weekly=4 without cross-tier deletion' {
        $baseDate = [datetime]'2026-12-16T02:00:00'
        $daily = @(
            0..9 | ForEach-Object {
                [PSCustomObject]@{ Tier = 'Daily'; Timestamp = $baseDate.AddDays(-$_); Name = "daily-$_" }
            }
        )
        $weekly = @(
            0..5 | ForEach-Object {
                [PSCustomObject]@{ Tier = 'Weekly'; Timestamp = $baseDate.AddDays(-7 * $_); Name = "weekly-$_" }
            }
        )

        $plan = Get-BackupRetentionPlan -BackupItems ($daily + $weekly) -KeepDaily 7 -KeepWeekly 4
        @($plan.Keep | Where-Object { $_.Tier -eq 'Daily' }).Count | Should -Be 7
        @($plan.Keep | Where-Object { $_.Tier -eq 'Weekly' }).Count | Should -Be 4
        @($plan.Remove | Where-Object { $_.Tier -eq 'Daily' }).Count | Should -Be 3
        @($plan.Remove | Where-Object { $_.Tier -eq 'Weekly' }).Count | Should -Be 2

        ($plan.Keep | Where-Object { $_.Tier -eq 'Daily' } | ForEach-Object { $_.Name }) | Should -Not -Contain 'daily-7'
        ($plan.Remove | Where-Object { $_.Tier -eq 'Daily' } | ForEach-Object { $_.Name }) | Should -Contain 'daily-9'
        ($plan.Keep | Where-Object { $_.Tier -eq 'Weekly' } | ForEach-Object { $_.Name }) | Should -Not -Contain 'weekly-4'
        ($plan.Remove | Where-Object { $_.Tier -eq 'Weekly' } | ForEach-Object { $_.Name }) | Should -Contain 'weekly-5'
    }
}

Describe 'Backup Completion Marker Isolation (R-03)' {
    BeforeEach {
        $script:BackupTempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("p2_bk_" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $script:BackupTempRoot 'Daily') -Force | Out-Null
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:BackupTempRoot) {
            Remove-Item -LiteralPath $script:BackupTempRoot -Recurse -Force
        }
    }

    It 'excludes incomplete share snapshots without .backup_complete.json from retention eviction (backup_pull)' {
        $dailyDir = Join-Path $script:BackupTempRoot 'Daily'
        $baseDate = [datetime]'2026-12-01T02:00:00'

        # 8 complete snapshots + 6 newer incomplete snapshots
        for ($d = 0; $d -lt 8; $d++) {
            $snapName = $baseDate.AddDays($d).ToString('yyyyMMdd-HHmmss')
            $snapPath = Join-Path $dailyDir $snapName
            New-Item -ItemType Directory -Path $snapPath -Force | Out-Null
            @{ status = 'COMPLETE' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $snapPath '.backup_complete.json') -Encoding UTF8
        }
        for ($f = 10; $f -lt 16; $f++) {
            $failName = $baseDate.AddDays($f).ToString('yyyyMMdd-HHmmss')
            $failPath = Join-Path $dailyDir $failName
            New-Item -ItemType Directory -Path $failPath -Force | Out-Null
            @{ status = 'INCOMPLETE' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $failPath '.backup_incomplete.json') -Encoding UTF8
        }

        $found = Get-ExistingSnapshotItem -RootPath $script:BackupTempRoot
        $found.Count | Should -Be 8

        $plan = Get-BackupRetentionPlan -BackupItems $found -KeepDaily 7 -KeepWeekly 4
        $plan.Keep.Count | Should -Be 7
        $plan.Remove.Count | Should -Be 1
        $plan.Remove[0].Name | Should -Be '20261201-020000'
    }

    It 'scopes share snapshot retention to matching -ShareNames so subset runs never evict full backups (Codex P2)' {
        $dailyDir = Join-Path $script:BackupTempRoot 'Daily'
        $baseDate = [datetime]'2026-12-01T02:00:00'
        $fullShares = @('Common_Notice', 'Sales_Quotes', 'CAD_Source', 'CAD_Release', 'QC_Reports', 'WH_Bonded', 'HR_Finance')

        # 2 older complete full 7-share snapshots
        for ($d = 0; $d -lt 2; $d++) {
            $snapName = $baseDate.AddDays($d).ToString('yyyyMMdd-HHmmss')
            $snapPath = Join-Path $dailyDir $snapName
            New-Item -ItemType Directory -Path $snapPath -Force | Out-Null
            @{ status = 'COMPLETE'; shares = $fullShares } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $snapPath '.backup_complete.json') -Encoding UTF8
        }

        # 8 newer subset snapshots containing only CAD_Release
        for ($s = 5; $s -lt 13; $s++) {
            $subName = $baseDate.AddDays($s).ToString('yyyyMMdd-HHmmss')
            $subPath = Join-Path $dailyDir $subName
            New-Item -ItemType Directory -Path $subPath -Force | Out-Null
            @{ status = 'COMPLETE'; shares = @('CAD_Release') } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $subPath '.backup_complete.json') -Encoding UTF8
        }

        $subsetFound = Get-ExistingSnapshotItem -RootPath $script:BackupTempRoot -ShareNames @('CAD_Release')
        $subsetFound.Count | Should -Be 8

        $planSub = Get-BackupRetentionPlan -BackupItems $subsetFound -KeepDaily 7 -KeepWeekly 4
        $planSub.Keep.Count | Should -Be 7
        $planSub.Remove.Count | Should -Be 1
        $planSub.Remove[0].Name | Should -Be '20261206-020000'

        $fullFound = Get-ExistingSnapshotItem -RootPath $script:BackupTempRoot -ShareNames ($fullShares | Sort-Object -Descending)
        $fullFound.Count | Should -Be 2
    }

    It 'excludes unmarked .bak and .partial files from SQL retention eviction (backup_mssql)' {
        $dailyDir = Join-Path $script:BackupTempRoot 'Daily'
        $baseDate = [datetime]'2026-12-01T03:00:00'

        for ($d = 0; $d -lt 8; $d++) {
            $ts = $baseDate.AddDays($d).ToString('yyyyMMdd-HHmmss')
            $bakPath = Join-Path $dailyDir "QC_Trace_Lab_full_${ts}.bak"
            Set-Content -LiteralPath $bakPath -Value 'complete' -Encoding ASCII
            @{ status = 'COMPLETE' } | ConvertTo-Json | Set-Content -LiteralPath "${bakPath}.complete.json" -Encoding UTF8
        }
        Set-Content -LiteralPath (Join-Path $dailyDir 'QC_Trace_Lab_full_20261215-030000.bak') -Value 'unmarked' -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $dailyDir 'QC_Trace_Lab_full_20261216-030000.bak.partial') -Value 'partial' -Encoding ASCII

        $found = Get-ExistingSqlSnapshot -RootPath $script:BackupTempRoot
        $found.Count | Should -Be 8

        $plan = Get-BackupRetentionPlan -BackupItems $found -KeepDaily 7 -KeepWeekly 4
        $plan.Keep.Count | Should -Be 7
        $plan.Remove.Count | Should -Be 1
        $plan.Remove[0].Name | Should -Be 'QC_Trace_Lab_full_20261201-030000.bak'
    }

    It 'scopes SQL retention strictly to the target -DatabaseName so other DB backups are untouched (Codex P2)' {
        $dailyDir = Join-Path $script:BackupTempRoot 'Daily'
        $baseDate = [datetime]'2026-12-01T04:00:00'

        # DB_A: 2 complete snapshots
        for ($a = 0; $a -lt 2; $a++) {
            $tsA = $baseDate.AddDays($a).ToString('yyyyMMdd-HHmmss')
            $bakA = Join-Path $dailyDir "DB_A_full_${tsA}.bak"
            Set-Content -LiteralPath $bakA -Value 'dba' -Encoding ASCII
            @{ status = 'COMPLETE'; databaseName = 'DB_A' } | ConvertTo-Json | Set-Content -LiteralPath "${bakA}.complete.json" -Encoding UTF8
        }

        # DB_B: 8 complete snapshots
        for ($b = 0; $b -lt 8; $b++) {
            $tsB = $baseDate.AddDays($b + 5).ToString('yyyyMMdd-HHmmss')
            $bakB = Join-Path $dailyDir "DB_B_full_${tsB}.bak"
            Set-Content -LiteralPath $bakB -Value 'dbb' -Encoding ASCII
            @{ status = 'COMPLETE'; databaseName = 'DB_B' } | ConvertTo-Json | Set-Content -LiteralPath "${bakB}.complete.json" -Encoding UTF8
        }

        $dbBSnapshots = Get-ExistingSqlSnapshot -RootPath $script:BackupTempRoot -DatabaseName 'DB_B'
        $dbBSnapshots.Count | Should -Be 8
        @($dbBSnapshots | Where-Object { $_.Name -like 'DB_A*' }).Count | Should -Be 0

        $planB = Get-BackupRetentionPlan -BackupItems $dbBSnapshots -KeepDaily 7 -KeepWeekly 4
        $planB.Keep.Count | Should -Be 7
        $planB.Remove.Count | Should -Be 1
        $planB.Remove[0].Name | Should -BeLike 'DB_B_full_*'
    }
}

Describe 'Pull Disk Threshold & CollectorHost Helper (Get-DiskAlertStatus / Get-DefaultDiskTarget)' {
    It 'classifies OK, WARN, and CRIT boundaries accurately' {
        Get-DiskAlertStatus -UsedPercent 79.9 | Should -Be 'OK'
        Get-DiskAlertStatus -UsedPercent 80.0 | Should -Be 'WARN'
        Get-DiskAlertStatus -UsedPercent 89.9 | Should -Be 'WARN'
        Get-DiskAlertStatus -UsedPercent 90.0 | Should -Be 'CRIT'
        Get-DiskAlertStatus -UsedPercent 99.5 | Should -Be 'CRIT'
    }

    It 'honors custom WarnPercent and CritPercent thresholds' {
        Get-DiskAlertStatus -UsedPercent 74.9 -WarnPercent 75 -CritPercent 85 | Should -Be 'OK'
        Get-DiskAlertStatus -UsedPercent 75.0 -WarnPercent 75 -CritPercent 85 | Should -Be 'WARN'
        Get-DiskAlertStatus -UsedPercent 85.0 -WarnPercent 75 -CritPercent 85 | Should -Be 'CRIT'
    }

    It 'assigns appropriate Local vs LocalLinux probes per CollectorHost (R-07)' {
        $bkTargets = Get-DefaultDiskTarget -CollectorHost 'CORP-BK-01'
        ($bkTargets | Where-Object { $_.Host -eq 'CORP-BK-01' }).OsType | Should -Be 'Local'
        ($bkTargets | Where-Object { $_.Host -eq 'CORP-MGMT-DOCKER' }).OsType | Should -Be 'Linux'

        $kumaTargets = Get-DefaultDiskTarget -CollectorHost 'CORP-MGMT-DOCKER'
        ($kumaTargets | Where-Object { $_.Host -eq 'CORP-MGMT-DOCKER' }).OsType | Should -Be 'LocalLinux'
        ($kumaTargets | Where-Object { $_.Host -eq 'CORP-BK-01' }).OsType | Should -Be 'Windows'
    }

    It 'ignores leading SSH/stderr warning lines and Filesystem header in ConvertFrom-DfOutput' {
        $raw = @(
            'load pubkey "C:\ProgramData\CorpBackupSsh\id_ed25519": invalid format',
            'Warning: Permanently added ''10.10.10.15'' (ED25519) to the list of known hosts.',
            'Filesystem     1G-blocks  Used Available Capacity Mounted on',
            '/dev/sda2            38G    4G       32G      11% /',
            '/dev/sda1             2G    1G        1G      15% /boot'
        )
        $parsed = ConvertFrom-DfOutput -RawLines $raw
        $parsed.Count | Should -Be 2
        $parsed[0].Volume | Should -Be '/'
        $parsed[0].SizeGB | Should -Be 38
        $parsed[0].FreeGB | Should -Be 32
        $parsed[0].UsedPercent | Should -Be 11
        $parsed[1].Volume | Should -Be '/boot'
        $parsed[1].SizeGB | Should -Be 2
        $parsed[1].FreeGB | Should -Be 1
        $parsed[1].UsedPercent | Should -Be 15
    }
}

Describe 'Connectivity Matrix Helpers (Compare-MatrixRowResult / Select-MatrixRow)' {
    BeforeAll {
        $script:LoadedMatrix = @(Import-Csv -LiteralPath $script:MatrixPath)
    }

    It 'evaluates ALLOW, DENY, and REFUSED outcomes accurately (R-01)' {
        $passAllow = Compare-MatrixRowResult -Expected 'ALLOW' -Actual 'ALLOW'
        $passAllow.Passed | Should -BeTrue
        $passAllow.Status | Should -Be 'PASS'

        $passDeny = Compare-MatrixRowResult -Expected 'DENY' -Actual 'DENY'
        $passDeny.Passed | Should -BeTrue
        $passDeny.Status | Should -Be 'PASS'

        $failRefusedOnDeny = Compare-MatrixRowResult -Expected 'DENY' -Actual 'REFUSED'
        $failRefusedOnDeny.Passed | Should -BeFalse
        $failRefusedOnDeny.Status | Should -Be 'FAIL'

        $failRefusedOnAllow = Compare-MatrixRowResult -Expected 'ALLOW' -Actual 'REFUSED'
        $failRefusedOnAllow.Passed | Should -BeFalse
        $failRefusedOnAllow.Status | Should -Be 'FAIL'
    }

    It 'requires -SourceHost when filtered VLAN has multiple source hosts (R-02)' {
        {
            Select-MatrixRow -Rows $script:LoadedMatrix -SourceVlan 'WG_VPN' -SkipHostIpCheck
        } | Should -Throw '*Multiple src_host*'

        $salesOnly = Select-MatrixRow -Rows $script:LoadedMatrix -SourceVlan 'WG_VPN' -SourceHost '10.10.99.10' -SkipHostIpCheck
        @($salesOnly | ForEach-Object { $_.src_host } | Select-Object -Unique) | Should -Be @('10.10.99.10')

        $adminOnly = Select-MatrixRow -Rows $script:LoadedMatrix -SourceVlan 'WG_VPN' -SourceHost '10.10.99.2' -SkipHostIpCheck
        @($adminOnly | Where-Object { $_.port -eq '53' -and $_.expected -eq 'ALLOW' }).Count | Should -Be 1
        @($adminOnly | Where-Object { $_.port -eq '3389' -and $_.expected -eq 'ALLOW' }).Count | Should -Be 1
    }

    It 'validates local IPv4 host match unless -SkipHostIpCheck is set and filters Stage (R-01, R-02)' {
        {
            Select-MatrixRow -Rows $script:LoadedMatrix -SourceVlan 'HQ_CORP' -LocalIpAddresses @('10.10.99.10')
        } | Should -Throw '*Source host mismatch*'

        $hqBase = Select-MatrixRow -Rows $script:LoadedMatrix -SourceVlan 'HQ_CORP' -Stage 'M2_BASE' -LocalIpAddresses @('10.10.30.100')
        $hqBase.Count | Should -BeGreaterOrEqual 1
        foreach ($r in $hqBase) {
            $r.stage | Should -Be 'M2_BASE'
        }
    }
}

Describe 'Phase 2 Config Example Templates Mask Check' {
    It 'passes Invoke-MaskCheck across phase2-full/configs with 0 findings' {
        $result = Invoke-MaskCheck -TargetPath $script:ConfigsDir
        $result.ScannedFiles | Should -BeGreaterOrEqual 4
        $result.Findings.Count | Should -Be 0
    }
}

Describe 'AD User Lifecycle and SoD Automation (onboard_user.ps1)' {
    It 'maps all 6 departments to G_* groups and derives expected shares from expected_acl.json' {
        $expected = @{
            'IT'     = 'G_IT'
            'Sales'  = 'G_Sales'
            'Design' = 'G_Design'
            'Prod'   = 'G_Prod'
            'WH'     = 'G_WH'
            'Admin'  = 'G_Admin'
        }
        foreach ($dept in $expected.Keys) {
            $map = Get-DepartmentRbacMapping -DepartmentName $dept -AclSpecPath $script:AclSpecPath
            $map.SecurityGroup | Should -Be $expected[$dept]
        }

        $prodMap = Get-DepartmentRbacMapping -DepartmentName 'Prod' -AclSpecPath $script:AclSpecPath
        @($prodMap.AllowedShares | ForEach-Object { $_.ShareName }) | Should -Contain 'CAD_Release'
        $prodMap.DeniedShares | Should -Contain 'CAD_Source'

        $itMap = Get-DepartmentRbacMapping -DepartmentName 'IT' -AclSpecPath $script:AclSpecPath
        $itMap.DeniedShares | Should -Contain 'HR_Finance'

        $adminMap = Get-DepartmentRbacMapping -DepartmentName 'Admin' -AclSpecPath $script:AclSpecPath
        $hrShare = $adminMap.AllowedShares | Where-Object { $_.ShareName -eq 'HR_Finance' }
        $hrShare.ShareAccess | Should -Be 'Full'
        $hrShare.NtfsRights | Should -Be 'FullControl'
    }

    It 'rejects privileged group escalation via Test-SodGroupCompliance and New-UserLifecyclePlan' {
        foreach ($privGroup in @('Domain Admins', 'Enterprise Admins', 'Administrators')) {
            $sod = Test-SodGroupCompliance -Groups @('G_IT', $privGroup)
            $sod.Compliant | Should -BeFalse
            ($sod.Violations -join ' ') | Should -Match 'privileged group'

            {
                New-UserLifecyclePlan `
                    -Action 'Onboard' `
                    -SamAccountName 'it_new01' `
                    -Department 'IT' `
                    -AdditionalGroups @($privGroup) `
                    -AclSpecPath $script:AclSpecPath
            } | Should -Throw '*privileged group*'
        }
    }

    It 'enforces G_IT and G_Admin mutual exclusion for HR_Finance SoD' {
        $sod = Test-SodGroupCompliance -Groups @('G_IT', 'G_Admin')
        $sod.Compliant | Should -BeFalse

        {
            New-UserLifecyclePlan `
                -Action 'Onboard' `
                -SamAccountName 'it_new02' `
                -Department 'IT' `
                -AdditionalGroups @('G_Admin') `
                -AclSpecPath $script:AclSpecPath
        } | Should -Throw '*mutually exclusive*'

        {
            New-UserLifecyclePlan `
                -Action 'Onboard' `
                -SamAccountName 'admin02' `
                -Department 'Admin' `
                -AdditionalGroups @('G_IT') `
                -AclSpecPath $script:AclSpecPath
        } | Should -Throw '*mutually exclusive*'
    }

    It 'prevents privilege creep on Transfer by removing prior department G_* group' {
        $plan = New-UserLifecyclePlan `
            -Action 'Transfer' `
            -SamAccountName 'prod01' `
            -Department 'Design' `
            -CurrentGroups @('G_Prod', 'Domain Users') `
            -AclSpecPath $script:AclSpecPath

        $plan.DepartmentGroup | Should -Be 'G_Design'
        $plan.GroupsToRemove | Should -Contain 'G_Prod'
        $plan.GroupsToAdd | Should -Contain 'G_Design'
        $plan.EffectiveGroups | Should -Not -Contain 'G_Prod'
        @($plan.AllowedShares | ForEach-Object { $_.ShareName }) | Should -Contain 'CAD_Source'
    }

    It 'plans full revocation and CorpDisabled OU move on Offboard' {
        $plan = New-UserLifecyclePlan `
            -Action 'Offboard' `
            -SamAccountName 'sales01' `
            -CurrentGroups @('G_Sales', 'Remote Management Users', 'Domain Users') `
            -AclSpecPath $script:AclSpecPath

        $plan.AccountEnabled | Should -BeFalse
        $plan.TargetOuDn | Should -Be 'OU=CorpDisabled,OU=CorpOps,DC=corp,DC=internal'
        $plan.GroupsToRemove | Should -Contain 'G_Sales'
        $plan.GroupsToRemove | Should -Contain 'Remote Management Users'
        $plan.GroupsToRemove | Should -Not -Contain 'Domain Users'
    }

    It 'blocks offboarding of protected system and service accounts' {
        foreach ($acct in @('Administrator', 'krbtgt', 'svc_backup')) {
            {
                New-UserLifecyclePlan -Action 'Offboard' -SamAccountName $acct
            } | Should -Throw '*protected*'
        }
    }

    It 'rejects invalid SamAccountName formats and converts DNS domains to DN' {
        ConvertTo-DomainDistinguishedName -DnsDomainName 'corp.internal' | Should -Be 'DC=corp,DC=internal'
        {
            New-UserLifecyclePlan -Action 'Onboard' -SamAccountName 'ab' -Department 'Prod'
        } | Should -Throw '*Invalid SamAccountName*'
        {
            New-UserLifecyclePlan -Action 'Onboard' -SamAccountName 'bad$name' -Department 'Prod'
        } | Should -Throw '*Invalid SamAccountName*'
    }
}
