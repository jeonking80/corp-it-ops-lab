<#
.SYNOPSIS
    Scans repository files for unmasked public IPv4 addresses, private keys, tokens, and hardcoded passwords.

.DESCRIPTION
    PowerShell 5.1+ and 7+ compatible masking audit script for corp-it-ops-lab.
    Allows RFC1918 private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16),
    RFC5737 documentation ranges, loopback/link-local/mask ranges, and documented
    public DNS resolvers (e.g., 1.1.1.1, 8.8.8.8) unless overridden.

.PARAMETER Path
    Root directory or file path to scan. Defaults to the current directory ('.').

.PARAMETER AllowedPublicIPs
    Public IPv4 addresses explicitly allowed in documentation or config files.
    Defaults to common public DNS resolvers used in lab firewall rules.

.PARAMETER ExcludeDirectories
    Directory names to skip during recursive traversal.

.EXAMPLE
    ./tools/mask_check.ps1 -Path .

.EXAMPLE
    ./tools/mask_check.ps1 -Path ./phase1-mvp/evidence -AllowedPublicIPs @('1.1.1.1')
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Path = '.',

    [Parameter()]
    [string[]]$AllowedPublicIPs = @('1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9'),

    [Parameter()]
    [string[]]$ExcludeDirectories = @('.git', 'node_modules', '.vscode', '.idea')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsAllowedIPv4 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$IPAddress,

        [Parameter()]
        [string[]]$AllowList = @()
    )

    if ($AllowList -contains $IPAddress) {
        return $true
    }

    $parts = $IPAddress.Split('.')
    if ($parts.Count -ne 4) {
        return $true
    }

    $octets = New-Object int[] 4
    for ($i = 0; $i -lt 4; $i++) {
        $parsed = 0
        if (-not [int]::TryParse($parts[$i], [ref]$parsed)) {
            return $true
        }
        if ($parsed -lt 0 -or $parsed -gt 255) {
            return $true
        }
        $octets[$i] = $parsed
    }

    $o1 = $octets[0]
    $o2 = $octets[1]
    $o3 = $octets[2]

    # Unspecified / current network (0.0.0.0/8), loopback (127.0.0.0/8), broadcast/netmasks (255.x.x.x)
    if ($o1 -eq 0 -or $o1 -eq 127 -or $o1 -eq 255) { return $true }

    # RFC1918 private networks
    if ($o1 -eq 10) { return $true }
    if ($o1 -eq 172 -and $o2 -ge 16 -and $o2 -le 31) { return $true }
    if ($o1 -eq 192 -and $o2 -eq 168) { return $true }

    # Link-local (169.254.0.0/16) and CGNAT (100.64.0.0/10)
    if ($o1 -eq 169 -and $o2 -eq 254) { return $true }
    if ($o1 -eq 100 -and $o2 -ge 64 -and $o2 -le 127) { return $true }

    # RFC5737 TEST-NET documentation ranges
    if ($o1 -eq 192 -and $o2 -eq 0 -and $o3 -eq 2) { return $true }
    if ($o1 -eq 198 -and $o2 -eq 51 -and $o3 -eq 100) { return $true }
    if ($o1 -eq 203 -and $o2 -eq 0 -and $o3 -eq 113) { return $true }

    # Multicast / reserved (224.0.0.0/4+)
    if ($o1 -ge 224) { return $true }

    return $false
}

function Format-TextWithoutUnquotedParenthesis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Text
    )

    $sb = New-Object System.Text.StringBuilder
    $inSingle = $false
    $inDouble = $false
    $parenDepth = 0

    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($ch -eq "'" -and -not $inDouble) {
            $inSingle = -not $inSingle
            if ($parenDepth -eq 0) {
                [void]$sb.Append($ch)
            }
        }
        elseif ($ch -eq '"' -and -not $inSingle) {
            $inDouble = -not $inDouble
            if ($parenDepth -eq 0) {
                [void]$sb.Append($ch)
            }
        }
        elseif ((-not $inSingle) -and (-not $inDouble) -and $ch -eq '(') {
            if ($parenDepth -eq 0) {
                [void]$sb.Append(' ')
            }
            $parenDepth++
        }
        elseif ((-not $inSingle) -and (-not $inDouble) -and $ch -eq ')' -and $parenDepth -gt 0) {
            $parenDepth--
        }
        elseif ($parenDepth -eq 0) {
            [void]$sb.Append($ch)
        }
    }

    return $sb.ToString()
}

function Test-HasPlaintextSecureStringLiteral {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Line,

        [Parameter(Mandatory)]
        [string]$QuotedSecretPattern
    )

    if ([string]::IsNullOrWhiteSpace($Line)) {
        return $false
    }

    if ($Line -notmatch '(?i)\bConvertTo-SecureString\b') {
        return $false
    }

    $cmdMatches = [regex]::Matches($Line, '(?i)\bConvertTo-SecureString\b')
    foreach ($cmdMatch in $cmdMatches) {
        $rawTail = $Line.Substring($cmdMatch.Index + $cmdMatch.Length)
        $inSingle = $false
        $inDouble = $false
        $endPos = $rawTail.Length
        for ($i = 0; $i -lt $rawTail.Length; $i++) {
            $ch = $rawTail[$i]
            if ($ch -eq "'" -and -not $inDouble) {
                $inSingle = -not $inSingle
            } elseif ($ch -eq '"' -and -not $inSingle) {
                $inDouble = -not $inDouble
            } elseif ((-not $inSingle) -and (-not $inDouble) -and ($ch -eq ';' -or $ch -eq '|' -or $ch -eq '#')) {
                $endPos = $i
                break
            }
        }

        $segment = $rawTail.Substring(0, $endPos)
        if ($segment -notmatch '(?i)-AsPlainText\b') {
            continue
        }
        $segment = Format-TextWithoutUnquotedParenthesis -Text $segment
        $segment = [regex]::Replace($segment, '(?i)-(?!String\b|AsPlainText\b|Force\b)[A-Za-z]+\s+(?:"[^"]*"|''[^'']*'')', ' ')
        if ($segment -match $QuotedSecretPattern) {
            return $true
        }
    }

    return $false
}

function Invoke-MaskCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TargetPath,

        [Parameter()]
        [string[]]$AllowList = @('1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9'),

        [Parameter()]
        [string[]]$SkipDirectories = @('.git', 'node_modules', '.vscode', '.idea')
    )

    if (-not (Test-Path -LiteralPath $TargetPath)) {
        throw "Target path not found: $TargetPath"
    }

    $resolvedRoot = (Resolve-Path -LiteralPath $TargetPath).Path
    $binaryExtensions = @(
        '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.webp',
        '.pdf', '.zip', '.gz', '.tar', '.7z', '.exe', '.dll',
        '.mp4', '.mkv', '.mov', '.avi', '.webm', '.iso', '.vhdx', '.vhd', '.bak'
    )

    $rootItem = Get-Item -LiteralPath $resolvedRoot -Force
    if ($rootItem.PSIsContainer) {
        $files = Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File -Force | Where-Object {
            $ext = $_.Extension.ToLowerInvariant()
            if ($binaryExtensions -contains $ext) {
                return $false
            }
            $relative = $_.FullName.Substring($resolvedRoot.Length).TrimStart('\', '/')
            $segments = $relative -split '[\\/]'
            foreach ($dir in $SkipDirectories) {
                if ($segments -contains $dir) {
                    return $false
                }
            }
            return $true
        }
    } else {
        $files = @($rootItem)
    }

    # Build secret patterns safely to avoid matching this script itself when scanning the repo
    $privateKeyHeader = '-----BEGIN ' + '[A-Z0-9 ]*' + 'PRIVATE KEY-----'
    $ghPatPrefix = '(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}'
    $awsKeyPattern = '\bAKIA[0-9A-Z]{16}\b'
    $webhookPattern = 'https://(?:hooks\.slack\.com/services/[A-Za-z0-9/_-]+|discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)'
    $wgKeyPattern = '(?i)\b(?:PrivateKey|PresharedKey)\s*=\s*(?!<|YOUR_|REPLACE_|REDACTED|EXAMPLE|MASKED|\*+)[A-Za-z0-9+/=]{20,}'
    $placeholderLookahead = '(?!<|YOUR_|REPLACE_|REDACTED|EXAMPLE|MASKED|\$|\*+|__|null\b|true\b|false\b)'
    $cmdletLookahead = '(?!(?:Get|Set|New|Read|ConvertTo|ConvertFrom|Import|Export|Invoke|Resolve|Test|Select|Find|Join|Split|Format|Out|Write)-[A-Za-z]+\b)'
    $quotedSecret = '(?:"' + $placeholderLookahead + '[^"\r\n]{4,}"|''' + $placeholderLookahead + '[^''\r\n]{4,}'')'
    $unquotedSecret = $placeholderLookahead + $cmdletLookahead + '[A-Za-z0-9!@#$%^&*_+\-=]{4,}'
    $configPasswordPattern = '(?i)(?:^\s*(?:-\s+)*|[{,;]\s*)["'']?[A-Za-z0-9_]*?(?:password|passwd|pwd)["'']?\s*[:=]\s*(?:' + $quotedSecret + '|' + $unquotedSecret + ')'
    $psVarPasswordPattern = '(?i)(?:^|[\s;])\$[A-Za-z0-9_]*?(?:password|passwd|pwd)\s*=\s*(?:' + $quotedSecret + '|' + $unquotedSecret + ')'
    $inlineEqPasswordPattern = '(?i)\s[A-Za-z0-9_]*?(?:password|passwd|pwd)=(?:' + $quotedSecret + '|' + $unquotedSecret + ')'
    $ipv4Regex = '(?<![0-9.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9.])'

    $findings = New-Object System.Collections.Generic.List[PSCustomObject]
    $selfPath = $PSCommandPath

    foreach ($file in $files) {
        if ($selfPath -and ($file.FullName -eq $selfPath)) {
            continue
        }
        # Skip mask_check unit test file which intentionally constructs synthetic test fixtures
        if ($file.Name -eq 'mask_check.Tests.ps1') {
            continue
        }

        $lines = Get-Content -LiteralPath $file.FullName -ErrorAction Stop
        $lineNumber = 0
        foreach ($line in $lines) {
            $lineNumber++

            # 1. Public IPv4 check
            $ipMatches = [regex]::Matches($line, $ipv4Regex)
            foreach ($match in $ipMatches) {
                $candidateIp = $match.Groups[1].Value
                if (-not (Test-IsAllowedIPv4 -IPAddress $candidateIp -AllowList $AllowList)) {
                    $findings.Add([PSCustomObject]@{
                            File    = $file.FullName
                            Line    = $lineNumber
                            Rule    = 'PublicIPv4'
                            Message = "Unmasked public IPv4 detected: $candidateIp"
                        })
                }
            }

            # 2. PEM / OpenSSH Private Key header
            if ($line -match $privateKeyHeader) {
                $findings.Add([PSCustomObject]@{
                        File    = $file.FullName
                        Line    = $lineNumber
                        Rule    = 'PrivateKeyBlock'
                        Message = 'Private key PEM/OpenSSH header detected.'
                    })
            }

            # 3. WireGuard PrivateKey / PresharedKey value
            if ($line -match $wgKeyPattern) {
                $findings.Add([PSCustomObject]@{
                        File    = $file.FullName
                        Line    = $lineNumber
                        Rule    = 'WireGuardKey'
                        Message = 'Unmasked WireGuard PrivateKey/PresharedKey detected.'
                    })
            }

            # 4. Token / Cloud key / Webhook URL
            if (($line -match $ghPatPrefix) -or ($line -match $awsKeyPattern) -or ($line -match $webhookPattern)) {
                $findings.Add([PSCustomObject]@{
                        File    = $file.FullName
                        Line    = $lineNumber
                        Rule    = 'TokenOrWebhook'
                        Message = 'Potential API token, cloud key, or webhook secret detected.'
                    })
            }

            # 5. Hardcoded password assignment or ConvertTo-SecureString -AsPlainText literal (Item I)
            $hasPasswordAssign = ($line -match $configPasswordPattern) -or ($line -match $psVarPasswordPattern) -or ($line -match $inlineEqPasswordPattern)
            $hasSecureStringLiteral = Test-HasPlaintextSecureStringLiteral -Line $line -QuotedSecretPattern $quotedSecret
            if ($hasPasswordAssign -or $hasSecureStringLiteral) {
                $findings.Add([PSCustomObject]@{
                        File    = $file.FullName
                        Line    = $lineNumber
                        Rule    = 'HardcodedPassword'
                        Message = 'Potential hardcoded password literal detected.'
                    })
            }
        }
    }

    return [PSCustomObject]@{
        ScannedFiles = @($files).Count
        Findings     = $findings.ToArray()
    }
}

# Execute directly when run as a script (skip auto-run when dot-sourced by unit tests)
if ($MyInvocation.InvocationName -ne '.') {
    try {
        $result = Invoke-MaskCheck -TargetPath $Path -AllowList $AllowedPublicIPs -SkipDirectories $ExcludeDirectories
        if ($result.Findings.Count -gt 0) {
            Write-Warning "Masking check FAILED: $($result.Findings.Count) issue(s) found across $($result.ScannedFiles) file(s)."
            $result.Findings | Format-Table -AutoSize | Out-String | Write-Output
            exit 2
        }

        Write-Output "Masking check PASSED: 0 issues across $($result.ScannedFiles) scanned file(s)."
        exit 0
    } catch {
        Write-Error "Masking check encountered an unexpected error: $($_.Exception.Message)"
        exit 1
    }
}
