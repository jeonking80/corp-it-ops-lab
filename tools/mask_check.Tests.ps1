BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'mask_check.ps1')
}

Describe 'Test-IsAllowedIPv4' {
    It 'allows RFC1918 private addresses and documented public DNS resolvers' {
        Test-IsAllowedIPv4 -IPAddress '10.10.30.20' -AllowList @('1.1.1.1') | Should -BeTrue
        Test-IsAllowedIPv4 -IPAddress '172.16.0.1' -AllowList @('1.1.1.1') | Should -BeTrue
        Test-IsAllowedIPv4 -IPAddress '192.168.1.10' -AllowList @('1.1.1.1') | Should -BeTrue
        Test-IsAllowedIPv4 -IPAddress '127.0.0.1' -AllowList @('1.1.1.1') | Should -BeTrue
        Test-IsAllowedIPv4 -IPAddress '1.1.1.1' -AllowList @('1.1.1.1') | Should -BeTrue
        Test-IsAllowedIPv4 -IPAddress '203.0.113.10' -AllowList @('1.1.1.1') | Should -BeTrue
    }

    It 'flags unmasked routable public IPv4 addresses' {
        Test-IsAllowedIPv4 -IPAddress '211.45.67.89' -AllowList @('1.1.1.1') | Should -BeFalse
        Test-IsAllowedIPv4 -IPAddress '52.94.236.248' -AllowList @('1.1.1.1') | Should -BeFalse
    }
}

Describe 'Invoke-MaskCheck' {
    BeforeEach {
        $script:TempDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("mask_test_" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:TempDir) {
            Remove-Item -LiteralPath $script:TempDir -Recurse -Force
        }
    }

    It 'passes when only RFC1918 IPs, variable references, and redacted placeholders are present' {
        $sample = @(
            'Server = 10.10.30.20'
            'DNS = 1.1.1.1'
            'PrivateKey = <REDACTED>'
            'Password = <YOUR_PASSWORD>'
            '$password = $ProdPassword'
            '{"password": "<REDACTED>"}'
        )
        $file = Join-Path -Path $script:TempDir -ChildPath 'clean.conf.example'
        Set-Content -LiteralPath $file -Value $sample

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $res.Findings.Count | Should -Be 0
    }

    It 'does not flag PowerShell cmdlet calls, external reads, or UI prompt strings (Items B & I)' {
        $sample = @(
            '$pwd = Get-Location'
            '$password = ConvertTo-SecureString -AsPlainText -Force'
            '$password = ConvertTo-SecureString "<REDACTED>" -AsPlainText -Force'
            '$password = Read-Host -Prompt ''Enter password for local account prod01'' -AsSecureString'
            'password = Read-Host'
            '$password = Get-Content -Path ''C:\secrets\password.txt'''
            '$password = ConvertTo-SecureString $env:MY_PASS -Key (Get-Content ''C:\key.bin'')'
            '$password = ConvertTo-SecureString $env:MY_PASS -AsPlainText -Force'
            'Write-Host "Enter password: please"'
            'Write-Output "Invalid password: retry"'
        )
        $file = Join-Path -Path $script:TempDir -ChildPath 'cmdlets.ps1'
        Set-Content -LiteralPath $file -Value $sample

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $res.Findings.Count | Should -Be 0
    }

    It 'detects public IP, WireGuard PrivateKey, and hardcoded passwords in bare, PowerShell, JSON, env, inline, and ConvertTo-SecureString forms' {
        $fakeWgKey = ('A' * 43) + '='
        $sample = @(
            'WAN_IP = 211.45.67.89'
            ('PrivateKey = ' + $fakeWgKey)
            ('password = ' + 'LabPass1234!')
            ('$password = ' + "'PsSecret123!'")
            ('{"password": ' + '"JsonSecret99!"}')
            ('DB_PASSWORD=' + 'MySecret99!')
            ('conn user=sa password=' + 'InlineSecret99!')
            ('$password = ConvertTo-SecureString ' + '"LabPass1234!"' + ' -AsPlainText -Force')
            ('$sec = ConvertTo-SecureString -String ' + "'LabPass5678!'" + ' -AsPlainText -Force')
            ('$sec2 = ConvertTo-SecureString -AsPlainText -Force -String ' + "'LabPass9012!'")
            ('$sec3 = ConvertTo-SecureString -AsPlainText -Force ' + "'LabPass3456!'")
        )
        $file = Join-Path -Path $script:TempDir -ChildPath 'leaky.txt'
        Set-Content -LiteralPath $file -Value $sample

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $rules = $res.Findings | Select-Object -ExpandProperty Rule
        $rules | Should -Contain 'PublicIPv4'
        $rules | Should -Contain 'WireGuardKey'
        @($res.Findings | Where-Object { $_.Rule -eq 'HardcodedPassword' }).Count | Should -Be 9
    }

    It 'inspects second and subsequent ConvertTo-SecureString calls on the same line (R-05)' {
        $leakyMulti = '$a = ConvertTo-SecureString $env:PASS -AsPlainText -Force; $b = ConvertTo-SecureString ' + "'LabPass123!'" + ' -AsPlainText -Force'
        $safeMulti = '$a = ConvertTo-SecureString $env:PASS -AsPlainText -Force; $b = ConvertTo-SecureString $env:PASS2 -Key (Get-Content ''C:\key.bin'')'

        $leakyFile = Join-Path -Path $script:TempDir -ChildPath 'multi_leaky.ps1'
        Set-Content -LiteralPath $leakyFile -Value $leakyMulti
        $safeFile = Join-Path -Path $script:TempDir -ChildPath 'multi_safe.ps1'
        Set-Content -LiteralPath $safeFile -Value $safeMulti

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $flagged = @($res.Findings | Where-Object { $_.Rule -eq 'HardcodedPassword' })
        $flagged.Count | Should -Be 1
        $flagged[0].File | Should -Be $leakyFile
    }

    It 'preserves quoted passwords containing parentheses while stripping unquoted subexpressions (Codex P2)' {
        $leakySingle = '$a = ConvertTo-SecureString ' + "'(LabPass123!)'" + ' -AsPlainText -Force'
        $leakyDouble = '$b = ConvertTo-SecureString ' + '"Pass(123)!"' + ' -AsPlainText -Force'
        $safeKey = '$c = ConvertTo-SecureString $env:MY_PASS -Key (Get-Content ''C:\key.bin'')'

        $file = Join-Path -Path $script:TempDir -ChildPath 'parens.ps1'
        Set-Content -LiteralPath $file -Value @($leakySingle, $leakyDouble, $safeKey)

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $flagged = @($res.Findings | Where-Object { $_.Rule -eq 'HardcodedPassword' })
        $flagged.Count | Should -Be 2
        ($flagged | Select-Object -ExpandProperty Line) | Should -Be @(1, 2)
    }

    It 'detects hardcoded passwords in YAML sequence mappings while ignoring placeholders (Codex P2)' {
        $yamlLines = @(
            'users:'
            ('  - password: ' + "'LabPass1234!'")
            ('  - db_password: ' + 'MySecret99!')
            '  - password: <REDACTED>'
        )
        $file = Join-Path -Path $script:TempDir -ChildPath 'users.yml'
        Set-Content -LiteralPath $file -Value $yamlLines

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $flagged = @($res.Findings | Where-Object { $_.Rule -eq 'HardcodedPassword' })
        $flagged.Count | Should -Be 2
        ($flagged | Select-Object -ExpandProperty Line) | Should -Be @(2, 3)
    }

    It 'scans hidden files such as .env.example and .github while still skipping .git' {
        $dotEnv = Join-Path -Path $script:TempDir -ChildPath '.env.example'
        Set-Content -LiteralPath $dotEnv -Value 'PUBLIC_ENDPOINT=211.45.67.89'

        $ghDir = Join-Path -Path $script:TempDir -ChildPath '.github'
        New-Item -ItemType Directory -Path $ghDir -Force | Out-Null
        $ghFile = Join-Path -Path $ghDir -ChildPath 'workflow.yml'
        Set-Content -LiteralPath $ghFile -Value 'host: 52.94.236.248'

        $gitDir = Join-Path -Path $script:TempDir -ChildPath '.git'
        New-Item -ItemType Directory -Path $gitDir -Force | Out-Null
        $gitFile = Join-Path -Path $gitDir -ChildPath 'ignored.txt'
        Set-Content -LiteralPath $gitFile -Value 'WAN_IP = 211.45.67.90'

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $flaggedFiles = $res.Findings | Select-Object -ExpandProperty File
        $flaggedFiles | Should -Contain $dotEnv
        $flaggedFiles | Should -Contain $ghFile
        $flaggedFiles | Should -Not -Contain $gitFile
    }
}
