<#
.SYNOPSIS
    Server-side SMB Share Permission and NTFS ACL auditor for CORP-FS-01 (Phase 1 MVP).

.DESCRIPTION
    Inspects SMB Share permissions (Get-SmbShareAccess) and NTFS ACLs (Get-Acl) separately
    for every share defined in expected_acl.json, then compares actual state against the
    expected matrix. Reports inheritance drift, disallowed principals (e.g., BUILTIN\Users,
    Everyone, prod01 on CAD_Source), and missing/mismatched Share or NTFS permissions.

    Exit codes:
      0 = 0 mismatches (matches expected_acl.json)
      2 = 1 or more mismatches detected
      1 = unexpected runtime error

.PARAMETER ExpectedAclPath
    Path to expected_acl.json. Defaults to '..\expected_acl.json' relative to this script.

.PARAMETER LogDir
    Optional directory to write acl_check_<yyyyMMdd-HHmmss>.json.

.EXAMPLE
    .\check_share_acl.ps1

.EXAMPLE
    .\check_share_acl.ps1 -ExpectedAclPath ..\expected_acl.json -LogDir ..\evidence
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$ExpectedAclPath = '',

    [Parameter()]
    [string]$LogDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-PrincipalShortName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Identity
    )

    $trimmed = $Identity.Trim()
    if ($trimmed -match '\\([^\\]+)$') {
        return $Matches[1].ToLowerInvariant()
    }
    return $trimmed.ToLowerInvariant()
}

function Test-PrincipalMatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ActualIdentity,

        [Parameter(Mandatory)]
        [string]$ExpectedIdentity
    )

    $actualNorm = $ActualIdentity.Trim().ToLowerInvariant()
    $expectedNorm = $ExpectedIdentity.Trim().ToLowerInvariant()

    if ($actualNorm -eq $expectedNorm) {
        return $true
    }

    # Allow local machine prefix match (e.g., CORP-FS-01\prod01 matches prod01)
    if ($expectedNorm -notmatch '\\') {
        return (Resolve-PrincipalShortName -Identity $actualNorm) -eq $expectedNorm
    }

    return $false
}

function Resolve-NormalizedPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PathValue
    )

    $normalized = $PathValue.Trim().Replace('/', '\')
    if ($normalized -notmatch '^[A-Za-z]:\\$') {
        $normalized = $normalized.TrimEnd('\')
    }
    return $normalized.ToLowerInvariant()
}

function ConvertTo-MappedGenericNtfsMask {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$RawMask
    )

    # Windows NTFS RtlMapGenericMask mapping using 64-bit literals for Windows PowerShell 5.1+ compatibility
    [int64]$u = ([int64]$RawMask) -band 0xFFFFFFFFL
    [int64]$mapped = $u -band 0x0FFFFFFFL
    if (($u -band 0x10000000L) -ne 0) { $mapped = $mapped -bor 0x001F01FFL } # GENERIC_ALL -> FullControl
    if (($u -band 0x80000000L) -ne 0) { $mapped = $mapped -bor 0x00120089L } # GENERIC_READ
    if (($u -band 0x40000000L) -ne 0) { $mapped = $mapped -bor 0x00120116L } # GENERIC_WRITE
    if (($u -band 0x20000000L) -ne 0) { $mapped = $mapped -bor 0x001200A0L } # GENERIC_EXECUTE
    return [int]($mapped -band (-bnot 0x00100000L))
}

function ConvertTo-NormalizedNtfsMask {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RightsText
    )

    $syncBit = [int][System.Security.AccessControl.FileSystemRights]::Synchronize
    $rawInt = 0
    if (-not [int]::TryParse($RightsText.Trim(), [ref]$rawInt)) {
        try {
            $parsed = [System.Security.AccessControl.FileSystemRights]$RightsText
            $rawInt = [int]$parsed
        } catch {
            return $null
        }
    }

    if (($rawInt -band (-268435456)) -ne 0) {
        return (ConvertTo-MappedGenericNtfsMask -RawMask $rawInt)
    }
    return ($rawInt -band (-bnot $syncBit))
}

function Get-SmbRightRank {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AccessRight
    )

    switch ($AccessRight.Trim().ToLowerInvariant()) {
        'read' { return 1 }
        'change' { return 2 }
        'full' { return 3 }
        default { return 99 }
    }
}

function Test-AceAppliesToFolder {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Ace
    )

    $propInfo = $Ace.PSObject.Properties['PropagationFlags']
    if ($null -eq $propInfo -or [string]::IsNullOrWhiteSpace([string]$propInfo.Value)) {
        return $true
    }
    return ([string]$propInfo.Value -notmatch '(?i)\bInheritOnly\b')
}

function Compare-ShareAclState {
    <#
    .SYNOPSIS
        Pure comparison function between expected share spec and observed Share/NTFS state.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ExpectedShare,

        [Parameter(Mandatory)]
        [bool]$InheritanceEnabled,

        [Parameter()]
        [object[]]$ActualSharePermissions = @(),

        [Parameter()]
        [object[]]$ActualNtfsPermissions = @(),

        [Parameter()]
        [string]$ActualSharePath = ''
    )

    $mismatches = New-Object System.Collections.Generic.List[PSCustomObject]
    $shareName = $ExpectedShare.shareName

    # 0. Actual SMB share path validation (Item D)
    if (-not [string]::IsNullOrWhiteSpace($ActualSharePath)) {
        $actualPathNorm = Resolve-NormalizedPath -PathValue $ActualSharePath
        $expectedPathNorm = Resolve-NormalizedPath -PathValue $ExpectedShare.path
        if ($actualPathNorm -ne $expectedPathNorm) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'SharePathMismatch'
                    Message = "SMB: [$shareName] 실제 공유 경로('$ActualSharePath')가 기대 경로('$($ExpectedShare.path)')와 불일치합니다."
                })
        }
    }

    # 1. Inheritance check (D-04)
    if ($ExpectedShare.disableInheritance -and $InheritanceEnabled) {
        $mismatches.Add([PSCustomObject]@{
                Share   = $shareName
                Layer   = 'NTFS'
                Type    = 'InheritanceEnabled'
                Message = "NTFS: [$shareName] 상속이 활성화되어 있습니다 (DisableInheritance 위반)."
            })
    }

    # 2. Disallowed principals check (Share + NTFS)
    foreach ($blocked in @($ExpectedShare.disallowedPrincipals)) {
        $shareHit = @($ActualSharePermissions | Where-Object {
                ($_.AccessControlType -eq 'Allow') -and (Test-PrincipalMatch -ActualIdentity $_.AccountName -ExpectedIdentity $blocked)
            })
        if ($shareHit.Count -gt 0) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'DisallowedPrincipal'
                    Message = "SMB: [$shareName] 금지 주체 '$blocked' 허용 항목 존재."
                })
        }

        $ntfsHit = @($ActualNtfsPermissions | Where-Object {
                ($_.AccessControlType -eq 'Allow') -and (Test-PrincipalMatch -ActualIdentity $_.IdentityReference -ExpectedIdentity $blocked)
            })
        if ($ntfsHit.Count -gt 0) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'DisallowedPrincipal'
                    Message = "NTFS: [$shareName] 금지 주체 '$blocked' 허용 항목 존재."
                })
        }
    }

    # 3. Expected SMB Share permissions (exact match & excess right check, Item A)
    foreach ($expShare in @($ExpectedShare.sharePermissions)) {
        $principalEntries = @($ActualSharePermissions | Where-Object {
                ($_.AccessControlType -eq 'Allow') -and
                (Test-PrincipalMatch -ActualIdentity $_.AccountName -ExpectedIdentity $expShare.principal)
            })
        if ($principalEntries.Count -eq 0) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'MissingOrMismatch'
                    Message = "SMB: [$shareName] $($expShare.principal) $($expShare.accessRight) 누락 또는 불일치."
                })
            continue
        }

        $expectedRank = Get-SmbRightRank -AccessRight $expShare.accessRight
        $excessEntry = @($principalEntries | Where-Object { (Get-SmbRightRank -AccessRight $_.AccessRight) -gt $expectedRank })
        if ($excessEntry.Count -gt 0) {
            $actualRightsList = ($principalEntries | Select-Object -ExpandProperty AccessRight) -join ', '
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'ExcessPermissions'
                    Message = "SMB: [$shareName] $($expShare.principal) 기대 권한($($expShare.accessRight))을 초과하는 권한 부여됨 (실제: $actualRightsList)."
                })
        } else {
            $exactEntry = @($principalEntries | Where-Object { $_.AccessRight -eq $expShare.accessRight })
            if ($exactEntry.Count -eq 0) {
                $actualRightsList = ($principalEntries | Select-Object -ExpandProperty AccessRight) -join ', '
                $mismatches.Add([PSCustomObject]@{
                        Share   = $shareName
                        Layer   = 'SMB'
                        Type    = 'MissingOrMismatch'
                        Message = "SMB: [$shareName] $($expShare.principal) $($expShare.accessRight) 누락 또는 부족 (실제: $actualRightsList)."
                    })
            }
        }
    }

    # 4. Expected NTFS permissions (normalized bitmask comparison ignoring Synchronize, Items A, G, H)
    foreach ($expNtfs in @($ExpectedShare.ntfsPermissions)) {
        $principalEntries = @($ActualNtfsPermissions | Where-Object {
                ($_.AccessControlType -eq 'Allow') -and
                (Test-PrincipalMatch -ActualIdentity $_.IdentityReference -ExpectedIdentity $expNtfs.principal)
            })
        if ($principalEntries.Count -eq 0) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'MissingOrMismatch'
                    Message = "NTFS: [$shareName] $($expNtfs.principal) $($expNtfs.rights) 누락 또는 불일치."
                })
            continue
        }

        $folderAces = @($principalEntries | Where-Object { Test-AceAppliesToFolder -Ace $_ })
        $inheritOnlyAces = @($principalEntries | Where-Object { -not (Test-AceAppliesToFolder -Ace $_) })

        if ($folderAces.Count -eq 0) {
            $ioNote = if ($inheritOnlyAces.Count -gt 0) { ' (InheritOnly — 하위 폴더/파일 전용, 공유 폴더 자체 미적용)' } else { '' }
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'MissingOrMismatch'
                    Message = "NTFS: [$shareName] $($expNtfs.principal) $($expNtfs.rights) 공유 폴더 자체 적용 권한 누락$ioNote."
                })
            continue
        }

        $expectedMask = ConvertTo-NormalizedNtfsMask -RightsText $expNtfs.rights
        if ($null -eq $expectedMask) {
            throw "Invalid expected NTFS rights in spec for [$shareName] $($expNtfs.principal): $($expNtfs.rights)"
        }

        $combinedMask = 0
        $parseFailed = $false
        foreach ($ace in $folderAces) {
            $aceMask = ConvertTo-NormalizedNtfsMask -RightsText ([string]$ace.FileSystemRights)
            if ($null -eq $aceMask) {
                $parseFailed = $true
                break
            }
            $combinedMask = $combinedMask -bor $aceMask
        }

        $actualRightsText = ($folderAces | Select-Object -ExpandProperty FileSystemRights) -join ' | '
        if ($parseFailed) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'MissingOrMismatch'
                    Message = "NTFS: [$shareName] $($expNtfs.principal) 권한 해석 실패 (실제: $actualRightsText)."
                })
        } elseif ($combinedMask -ne $expectedMask) {
            if ((($combinedMask -band $expectedMask) -eq $expectedMask) -and (($combinedMask -band (-bnot $expectedMask)) -ne 0)) {
                $mismatches.Add([PSCustomObject]@{
                        Share   = $shareName
                        Layer   = 'NTFS'
                        Type    = 'ExcessPermissions'
                        Message = "NTFS: [$shareName] $($expNtfs.principal) 기대 권한($($expNtfs.rights))을 초과하는 권한 부여됨 (실제: $actualRightsText)."
                    })
            } else {
                $mismatches.Add([PSCustomObject]@{
                        Share   = $shareName
                        Layer   = 'NTFS'
                        Type    = 'MissingOrMismatch'
                        Message = "NTFS: [$shareName] $($expNtfs.principal) $($expNtfs.rights) 누락 또는 부족 (실제: $actualRightsText)."
                    })
            }
        }

        # Map and verify every InheritOnly ACE (including Windows generic high-bit masks) so excessive child grants cannot bypass detection (R-04)
        foreach ($ioAce in $inheritOnlyAces) {
            $ioRightsText = [string]$ioAce.FileSystemRights
            $ioMask = ConvertTo-NormalizedNtfsMask -RightsText $ioRightsText
            if (($null -eq $ioMask) -or (($ioMask -band (-bnot $expectedMask)) -ne 0)) {
                $mismatches.Add([PSCustomObject]@{
                        Share   = $shareName
                        Layer   = 'NTFS'
                        Type    = 'ExcessPermissions'
                        Message = "NTFS: [$shareName] $($expNtfs.principal) 상속 전용(InheritOnly) ACE에 기대 권한($($expNtfs.rights))을 초과하는 권한 포함 (실제: $ioRightsText)."
                    })
                break
            }
        }
    }

    # 5. Explicit Deny entries (SMB + NTFS)
    foreach ($actShare in @($ActualSharePermissions)) {
        if ($actShare.AccessControlType -eq 'Deny') {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'ExplicitDeny'
                    Message = "SMB: [$shareName] '$($actShare.AccountName)' 명시적 Deny 항목 존재 ($($actShare.AccessRight))."
                })
        }
    }

    foreach ($actNtfs in @($ActualNtfsPermissions)) {
        if ($actNtfs.AccessControlType -eq 'Deny') {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'ExplicitDeny'
                    Message = "NTFS: [$shareName] '$($actNtfs.IdentityReference)' 명시적 Deny 항목 존재 ($($actNtfs.FileSystemRights))."
                })
        }
    }

    # 6. Unexpected extra Allow principals not in expected matrix (SMB + NTFS)
    foreach ($actShare in @($ActualSharePermissions | Where-Object { $_.AccessControlType -eq 'Allow' })) {
        $isExpected = $false
        foreach ($expShare in @($ExpectedShare.sharePermissions)) {
            if (Test-PrincipalMatch -ActualIdentity $actShare.AccountName -ExpectedIdentity $expShare.principal) {
                $isExpected = $true
                break
            }
        }
        $isAlreadyDisallowed = $false
        foreach ($blocked in @($ExpectedShare.disallowedPrincipals)) {
            if (Test-PrincipalMatch -ActualIdentity $actShare.AccountName -ExpectedIdentity $blocked) {
                $isAlreadyDisallowed = $true
                break
            }
        }
        if ((-not $isExpected) -and (-not $isAlreadyDisallowed)) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'UnexpectedPrincipal'
                    Message = "SMB: [$shareName] 기대 목록에 없는 추가 허용 주체 '$($actShare.AccountName)' ($($actShare.AccessRight))."
                })
        }
    }

    foreach ($actNtfs in @($ActualNtfsPermissions | Where-Object { $_.AccessControlType -eq 'Allow' })) {
        $isExpected = $false
        foreach ($expNtfs in @($ExpectedShare.ntfsPermissions)) {
            if (Test-PrincipalMatch -ActualIdentity $actNtfs.IdentityReference -ExpectedIdentity $expNtfs.principal) {
                $isExpected = $true
                break
            }
        }
        $isAlreadyDisallowed = $false
        foreach ($blocked in @($ExpectedShare.disallowedPrincipals)) {
            if (Test-PrincipalMatch -ActualIdentity $actNtfs.IdentityReference -ExpectedIdentity $blocked) {
                $isAlreadyDisallowed = $true
                break
            }
        }
        if ((-not $isExpected) -and (-not $isAlreadyDisallowed)) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'UnexpectedPrincipal'
                    Message = "NTFS: [$shareName] 기대 목록에 없는 추가 허용 주체 '$($actNtfs.IdentityReference)' ($($actNtfs.FileSystemRights))."
                })
        }
    }

    return @($mismatches)
}

function Invoke-ShareAclAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ExpectedAclPath,

        [Parameter()]
        [string]$LogDir = ''
    )

    if (-not (Test-Path -LiteralPath $ExpectedAclPath)) {
        throw "Expected ACL file not found: $ExpectedAclPath"
    }

    $spec = Get-Content -LiteralPath $ExpectedAclPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $allMismatches = New-Object System.Collections.Generic.List[PSCustomObject]
    $shareReports = New-Object System.Collections.Generic.List[PSCustomObject]

    foreach ($shareSpec in $spec.shares) {
        $shareName = $shareSpec.shareName
        $folderPath = $shareSpec.path

        $actualSharePath = ''
        $actualShareAccess = @()
        try {
            $smbShare = Get-SmbShare -Name $shareName -ErrorAction Stop
            $actualSharePath = [string]$smbShare.Path
            $actualShareAccess = @(Get-SmbShareAccess -Name $shareName -ErrorAction Stop | ForEach-Object {
                    [PSCustomObject]@{
                        AccountName       = [string]$_.AccountName
                        AccessControlType = [string]$_.AccessControlType
                        AccessRight       = [string]$_.AccessRight
                    }
                })
        } catch {
            $allMismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'ShareMissing'
                    Message = "SMB: [$shareName] 공유를 찾을 수 없습니다 ($($_.Exception.Message))."
                })
        }

        $auditPath = if (-not [string]::IsNullOrWhiteSpace($actualSharePath)) { $actualSharePath } else { $folderPath }
        $inheritanceEnabled = $true
        $actualNtfsAccess = @()
        if (Test-Path -LiteralPath $auditPath) {
            $acl = Get-Acl -LiteralPath $auditPath
            $inheritanceEnabled = -not $acl.AreAccessRulesProtected
            $actualNtfsAccess = @($acl.Access | ForEach-Object {
                    [PSCustomObject]@{
                        IdentityReference = $_.IdentityReference.Value
                        AccessControlType = [string]$_.AccessControlType
                        FileSystemRights  = [string]$_.FileSystemRights
                        IsInherited       = [bool]$_.IsInherited
                        InheritanceFlags  = [string]$_.InheritanceFlags
                        PropagationFlags  = [string]$_.PropagationFlags
                    }
                })
        } else {
            $allMismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'FolderMissing'
                    Message = "NTFS: [$shareName] 경로 '$auditPath'가 존재하지 않습니다."
                })
        }

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $shareSpec `
            -InheritanceEnabled $inheritanceEnabled `
            -ActualSharePermissions $actualShareAccess `
            -ActualNtfsPermissions $actualNtfsAccess `
            -ActualSharePath $actualSharePath

        foreach ($m in $mismatches) {
            $allMismatches.Add($m)
        }

        $shareReports.Add([PSCustomObject]@{
                ShareName          = $shareName
                ExpectedPath       = $folderPath
                ActualPath         = $actualSharePath
                Path               = $auditPath
                InheritanceEnabled = $inheritanceEnabled
                SharePermissions   = $actualShareAccess
                NtfsPermissions    = $actualNtfsAccess
                MismatchCount      = @($mismatches).Count
                Mismatches         = @($mismatches)
            })
    }

    $timestamp = Get-Date
    $summary = [PSCustomObject]@{
        Timestamp     = $timestamp.ToString('o')
        HostName      = [System.Environment]::MachineName
        MismatchCount = $allMismatches.Count
        Mismatches    = @($allMismatches)
        Shares        = @($shareReports)
    }

    foreach ($sr in $shareReports) {
        Write-Information -MessageData "=== Share: $($sr.ShareName) ($($sr.Path)) ===" -InformationAction Continue
        Write-Information -MessageData '  [SMB Share Permissions]' -InformationAction Continue
        foreach ($sp in $sr.SharePermissions) {
            Write-Information -MessageData ("    - {0} : {1} ({2})" -f $sp.AccountName, $sp.AccessRight, $sp.AccessControlType) -InformationAction Continue
        }
        Write-Information -MessageData "  [NTFS Permissions] (InheritanceEnabled=$($sr.InheritanceEnabled))" -InformationAction Continue
        foreach ($np in $sr.NtfsPermissions) {
            Write-Information -MessageData ("    - {0} : {1} ({2}, Inherited={3})" -f $np.IdentityReference, $np.FileSystemRights, $np.AccessControlType, $np.IsInherited) -InformationAction Continue
        }
    }

    if ($allMismatches.Count -eq 0) {
        Write-Information -MessageData '결과: 불일치 0건 (SMB 공유 권한 및 NTFS 권한 모두 기대 매트릭스와 일치)' -InformationAction Continue
    } else {
        Write-Information -MessageData "결과: 불일치 $($allMismatches.Count)건 검출" -InformationAction Continue
        foreach ($m in $allMismatches) {
            Write-Information -MessageData "  - $($m.Message)" -InformationAction Continue
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($LogDir)) {
        if (-not (Test-Path -LiteralPath $LogDir)) {
            New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        }
        $logPath = Join-Path -Path $LogDir -ChildPath ("acl_check_$($timestamp.ToString('yyyyMMdd-HHmmss')).json")
        $summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $logPath -Encoding UTF8
        Write-Information -MessageData "LogFile: $logPath" -InformationAction Continue
    }

    return $summary
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($ExpectedAclPath)) {
            $ExpectedAclPath = Join-Path -Path $PSScriptRoot -ChildPath '..\expected_acl.json'
        }
        $audit = Invoke-ShareAclAudit -ExpectedAclPath $ExpectedAclPath -LogDir $LogDir
        if ($audit.MismatchCount -gt 0) {
            exit 2
        }
        exit 0
    } catch {
        Write-Error "check_share_acl.ps1 failed: $($_.Exception.Message)"
        exit 1
    }
}
