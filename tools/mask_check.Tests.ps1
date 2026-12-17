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

    It 'passes when only RFC1918 IPs and redacted placeholders are present' {
        $sample = @(
            'Server = 10.10.30.20'
            'DNS = 1.1.1.1'
            'PrivateKey = <REDACTED>'
            'Password = <YOUR_PASSWORD>'
        )
        $file = Join-Path -Path $script:TempDir -ChildPath 'clean.conf.example'
        Set-Content -LiteralPath $file -Value $sample

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $res.Findings.Count | Should -Be 0
    }

    It 'detects public IP, WireGuard PrivateKey, and hardcoded password' {
        $fakeWgKey = ('A' * 43) + '='
        $sample = @(
            'WAN_IP = 211.45.67.89'
            ('PrivateKey = ' + $fakeWgKey)
            ('password = ' + 'LabPass1234!')
        )
        $file = Join-Path -Path $script:TempDir -ChildPath 'leaky.txt'
        Set-Content -LiteralPath $file -Value $sample

        $res = Invoke-MaskCheck -TargetPath $script:TempDir
        $rules = $res.Findings | Select-Object -ExpandProperty Rule
        $rules | Should -Contain 'PublicIPv4'
        $rules | Should -Contain 'WireGuardKey'
        $rules | Should -Contain 'HardcodedPassword'
    }
}
