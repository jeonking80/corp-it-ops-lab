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
    [string]$ExpectedAclPath = (Join-Path -Path $PSScriptRoot -ChildPath '..\expected_acl.json'),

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
        [object[]]$ActualNtfsPermissions = @()
    )

    $mismatches = New-Object System.Collections.Generic.List[PSCustomObject]
    $shareName = $ExpectedShare.shareName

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

    # 3. Expected SMB Share permissions
    foreach ($expShare in @($ExpectedShare.sharePermissions)) {
        $matched = @($ActualSharePermissions | Where-Object {
                ($_.AccessControlType -eq 'Allow') -and
                (Test-PrincipalMatch -ActualIdentity $_.AccountName -ExpectedIdentity $expShare.principal) -and
                ($_.AccessRight -eq $expShare.accessRight)
            })
        if ($matched.Count -eq 0) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'SMB'
                    Type    = 'MissingOrMismatch'
                    Message = "SMB: [$shareName] $($expShare.principal) $($expShare.accessRight) 누락 또는 불일치."
                })
        }
    }

    # 4. Expected NTFS permissions
    foreach ($expNtfs in @($ExpectedShare.ntfsPermissions)) {
        $matched = @($ActualNtfsPermissions | Where-Object {
                ($_.AccessControlType -eq 'Allow') -and
                (Test-PrincipalMatch -ActualIdentity $_.IdentityReference -ExpectedIdentity $expNtfs.principal) -and
                ($_.FileSystemRights -match "(?i)\b$([regex]::Escape($expNtfs.rights))\b")
            })
        if ($matched.Count -eq 0) {
            $mismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'MissingOrMismatch'
                    Message = "NTFS: [$shareName] $($expNtfs.principal) $($expNtfs.rights) 누락 또는 불일치."
                })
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

        $actualShareAccess = @()
        try {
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

        $inheritanceEnabled = $true
        $actualNtfsAccess = @()
        if (Test-Path -LiteralPath $folderPath) {
            $acl = Get-Acl -LiteralPath $folderPath
            $inheritanceEnabled = -not $acl.AreAccessRulesProtected
            $actualNtfsAccess = @($acl.Access | ForEach-Object {
                    [PSCustomObject]@{
                        IdentityReference = $_.IdentityReference.Value
                        AccessControlType = [string]$_.AccessControlType
                        FileSystemRights  = [string]$_.FileSystemRights
                        IsInherited       = [bool]$_.IsInherited
                    }
                })
        } else {
            $allMismatches.Add([PSCustomObject]@{
                    Share   = $shareName
                    Layer   = 'NTFS'
                    Type    = 'FolderMissing'
                    Message = "NTFS: [$shareName] 경로 '$folderPath'가 존재하지 않습니다."
                })
        }

        $mismatches = Compare-ShareAclState `
            -ExpectedShare $shareSpec `
            -InheritanceEnabled $inheritanceEnabled `
            -ActualSharePermissions $actualShareAccess `
            -ActualNtfsPermissions $actualNtfsAccess

        foreach ($m in $mismatches) {
            $allMismatches.Add($m)
        }

        $shareReports.Add([PSCustomObject]@{
                ShareName          = $shareName
                Path               = $folderPath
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
