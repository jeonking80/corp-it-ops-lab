#Requires -Modules Pester

BeforeAll {
    $script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AclSpecPath = Join-Path $script:RepoRoot 'phase2-full/expected_acl.json'
    $script:MatrixPath = Join-Path $PSScriptRoot 'fw_test_matrix.csv'
    $script:ConfigsDir = Join-Path $script:RepoRoot 'phase2-full/configs'

    . (Join-Path $script:RepoRoot 'phase2-full/scripts/retention_helper.ps1')
    . (Join-Path $script:RepoRoot 'phase2-full/scripts/disk_check_pull.ps1')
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

    It 'contains at least 45 unique valid test cases' {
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
        }
    }

    It 'includes all 6 mandatory segmentation test cases' {
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'HQ_CORP' -and $_.dst -eq '10.10.20.20' -and $_.port -eq '445' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'HQ_CORP' -and $_.dst -eq '10.10.25.10' -and $_.port -eq '1433' -and $_.expected -eq 'DENY' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'SRV' -and $_.dst -eq '10.10.25.10' -and $_.port -eq '1433' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'SRV' -and $_.dst -eq '10.10.40.100' -and $_.port -eq '4840' -and $_.expected -eq 'ALLOW' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'SRV' -and $_.dst -like '10.10.10.*' -and $_.expected -eq 'DENY' }).Count | Should -BeGreaterOrEqual 1
        @($script:MatrixRows | Where-Object { $_.src_vlan -eq 'GUEST_WIFI' -and ($_.dst -like '10.10.20.*' -or $_.dst -like '10.10.10.*') -and $_.expected -eq 'DENY' }).Count | Should -BeGreaterOrEqual 2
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

Describe 'Pull Disk Threshold Helper (Get-DiskAlertStatus)' {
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
}

Describe 'Connectivity Matrix Comparison Helper (Compare-MatrixRowResult)' {
    It 'evaluates ALLOW/DENY PASS and FAIL outcomes correctly' {
        $passAllow = Compare-MatrixRowResult -Expected 'ALLOW' -Actual 'ALLOW'
        $passAllow.Passed | Should -BeTrue
        $passAllow.Status | Should -Be 'PASS'

        $passDeny = Compare-MatrixRowResult -Expected 'DENY' -Actual 'DENY'
        $passDeny.Passed | Should -BeTrue
        $passDeny.Status | Should -Be 'PASS'

        $failAllow = Compare-MatrixRowResult -Expected 'ALLOW' -Actual 'DENY'
        $failAllow.Passed | Should -BeFalse
        $failAllow.Status | Should -Be 'FAIL'

        $failDeny = Compare-MatrixRowResult -Expected 'DENY' -Actual 'ALLOW'
        $failDeny.Passed | Should -BeFalse
        $failDeny.Status | Should -Be 'FAIL'
    }
}

Describe 'Phase 2 Config Example Templates Mask Check' {
    It 'passes Invoke-MaskCheck across phase2-full/configs with 0 findings' {
        $result = Invoke-MaskCheck -TargetPath $script:ConfigsDir
        $result.ScannedFiles | Should -BeGreaterOrEqual 4
        $result.Findings.Count | Should -Be 0
    }
}
