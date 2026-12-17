<#
.SYNOPSIS
    CORP-FS-01 7개 SMB 공유 폴더 및 NTFS 최소 권한(RBAC) 멱등 구성 스크립트

.DESCRIPTION
    phase2-full/expected_acl.json 명세를 읽어 D:\Shares\* 디렉터리 생성,
    NTFS 상속 차단, 비인가 주체 제거, SMB/NTFS 권한 부여를 멱등하게 수행합니다.
    선택적으로 -CreateAdGroups 스위치를 지정하면 corp.internal AD 보안 그룹 존재를 보장합니다.

.PARAMETER ExpectedAclPath
    기대 ACL 명세 JSON 파일 경로입니다. 기본값은 phase2-full/expected_acl.json입니다.

.PARAMETER DomainNetBios
    AD 도메인 NetBIOS 접두사입니다. 기본값은 CORP입니다.

.PARAMETER CreateAdGroups
    지정 시 AD 보안 그룹(G_IT, G_Sales, G_Design, G_Prod, G_WH, G_Admin)이 없으면 생성합니다(DC 또는 RSAT 환경 필요).

.PARAMETER LogDir
    실행 결과 JSON 로그를 저장할 디렉터리입니다. 기본값은 phase2-full/evidence/setup_shares입니다.

.EXAMPLE
    .\setup_shares.ps1 -Verbose

.EXAMPLE
    .\setup_shares.ps1 -ExpectedAclPath ..\expected_acl.json -CreateAdGroups -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ExpectedAclPath,
    [string]$DomainNetBios = 'CORP',
    [switch]$CreateAdGroups,
    [string]$LogDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-QualifiedPrincipal {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Principal,

        [string]$DomainPrefix = 'CORP'
    )

    $trimmed = $Principal.Trim()
    if ($trimmed -match '\\' -or $trimmed -in @('Everyone', 'SYSTEM', 'Administrators')) {
        return $trimmed
    }
    return "${DomainPrefix}\${trimmed}"
}

function Initialize-LabAdGroup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string[]]$GroupNames
    )

    if (-not (Get-Command -Name 'Get-ADGroup' -ErrorAction SilentlyContinue)) {
        Write-Warning 'ActiveDirectory module/cmdlets are unavailable on this host; skipping AD group creation.'
        return
    }

    foreach ($groupName in $GroupNames) {
        $existing = Get-ADGroup -Filter "Name -eq '$groupName'" -ErrorAction SilentlyContinue
        if ($null -eq $existing) {
            if ($PSCmdlet.ShouldProcess($groupName, 'Create AD Security Group')) {
                New-ADGroup -Name $groupName -GroupScope Global -GroupCategory Security -Description "Corp IT Ops Lab RBAC group ($groupName)" | Out-Null
                Write-Information -MessageData "[CREATED] AD Group: $groupName" -InformationAction Continue
            }
        }
        else {
            Write-Information -MessageData "[OK] AD Group already exists: $groupName" -InformationAction Continue
        }
    }
}

function Set-LabNtfsPermission {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$FolderPath,

        [Parameter(Mandatory)]
        [object[]]$NtfsEntries,

        [bool]$DisableInheritance = $true,

        [string]$DomainPrefix = 'CORP'
    )

    if (-not (Test-Path -LiteralPath $FolderPath)) {
        if ($PSCmdlet.ShouldProcess($FolderPath, 'Create share directory')) {
            New-Item -ItemType Directory -Path $FolderPath -Force | Out-Null
        }
    }

    if (-not (Test-Path -LiteralPath $FolderPath)) {
        return
    }

    $acl = Get-Acl -LiteralPath $FolderPath
    if ($DisableInheritance) {
        $acl.SetAccessRuleProtection($true, $false)
    }

    $existingRules = @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
    foreach ($rule in $existingRules) {
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }

    $inheritFlags = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propFlags = [System.Security.AccessControl.PropagationFlags]::None

    foreach ($entry in $NtfsEntries) {
        $qualified = Resolve-QualifiedPrincipal -Principal $entry.principal -DomainPrefix $DomainPrefix
        $rights = [System.Security.AccessControl.FileSystemRights]$entry.rights
        $newRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $qualified,
            $rights,
            $inheritFlags,
            $propFlags,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($newRule)
    }

    if ($PSCmdlet.ShouldProcess($FolderPath, 'Apply NTFS ACL baseline')) {
        Set-Acl -LiteralPath $FolderPath -AclObject $acl
    }
}

function Set-LabSmbSharePermission {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$ShareName,

        [Parameter(Mandatory)]
        [string]$FolderPath,

        [Parameter(Mandatory)]
        [object[]]$ShareEntries,

        [string[]]$DisallowedPrincipals = @(),

        [string]$DomainPrefix = 'CORP'
    )

    $existingShare = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    if ($null -ne $existingShare -and $existingShare.Path.TrimEnd('\') -ne $FolderPath.TrimEnd('\')) {
        if ($PSCmdlet.ShouldProcess($ShareName, "Recreate SMB share with path '$FolderPath'")) {
            Remove-SmbShare -Name $ShareName -Force
            $existingShare = $null
        }
    }

    if ($null -eq $existingShare) {
        if ($PSCmdlet.ShouldProcess($ShareName, "Create SMB share -> '$FolderPath'")) {
            New-SmbShare -Name $ShareName -Path $FolderPath -FullAccess 'BUILTIN\Administrators' | Out-Null
        }
    }

    $desiredMap = @{}
    foreach ($entry in $ShareEntries) {
        $qualified = Resolve-QualifiedPrincipal -Principal $entry.principal -DomainPrefix $DomainPrefix
        $desiredMap[$qualified.ToUpperInvariant()] = $entry.accessRight
    }

    if ($desiredMap.ContainsKey('BUILTIN\ADMINISTRATORS')) {
        if ($PSCmdlet.ShouldProcess("${ShareName} (BUILTIN\Administrators)", 'Ensure Administrators Full SMB access before revoking stale ACEs')) {
            Unblock-SmbShareAccess -Name $ShareName -AccountName 'BUILTIN\Administrators' -Force -ErrorAction SilentlyContinue | Out-Null
            Grant-SmbShareAccess -Name $ShareName -AccountName 'BUILTIN\Administrators' -AccessRight 'Full' -Force | Out-Null
        }
    }

    $currentAccess = @(Get-SmbShareAccess -Name $ShareName -ErrorAction SilentlyContinue)
    foreach ($ace in $currentAccess) {
        $acctUpper = $ace.AccountName.ToUpperInvariant()
        $desiredRight = $desiredMap[$acctUpper]
        $isAdminFull = ($acctUpper -eq 'BUILTIN\ADMINISTRATORS' -and "$($ace.AccessRight)" -eq 'Full')
        $isMismatch = $desiredMap.ContainsKey($acctUpper) -and ("$($ace.AccessRight)" -ne "$desiredRight") -and (-not $isAdminFull)
        if ($ace.AccessControlType -eq 'Deny' -or -not $desiredMap.ContainsKey($acctUpper) -or $isMismatch) {
            if ($PSCmdlet.ShouldProcess("${ShareName} ($($ace.AccountName))", 'Revoke stale or mismatched SMB share permission')) {
                Revoke-SmbShareAccess -Name $ShareName -AccountName $ace.AccountName -Force | Out-Null
            }
        }
    }

    foreach ($disallowed in $DisallowedPrincipals) {
        $qualifiedBad = Resolve-QualifiedPrincipal -Principal $disallowed -DomainPrefix $DomainPrefix
        $hasBad = @($currentAccess | Where-Object { $_.AccountName.ToUpperInvariant() -eq $qualifiedBad.ToUpperInvariant() })
        if ($hasBad.Count -gt 0) {
            if ($PSCmdlet.ShouldProcess("${ShareName} ($qualifiedBad)", 'Revoke disallowed SMB principal')) {
                Revoke-SmbShareAccess -Name $ShareName -AccountName $qualifiedBad -Force | Out-Null
            }
        }
    }

    foreach ($entry in $ShareEntries) {
        $qualified = Resolve-QualifiedPrincipal -Principal $entry.principal -DomainPrefix $DomainPrefix
        if ($PSCmdlet.ShouldProcess("${ShareName} ($qualified)", "Grant SMB '$($entry.accessRight)' access")) {
            Unblock-SmbShareAccess -Name $ShareName -AccountName $qualified -Force -ErrorAction SilentlyContinue | Out-Null
            Grant-SmbShareAccess -Name $ShareName -AccountName $qualified -AccessRight $entry.accessRight -Force | Out-Null
        }
    }
}

function Invoke-ShareBaselineSetup {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$SpecPath,

        [string]$DomainPrefix = 'CORP',

        [switch]$EnsureAdGroups,

        [Parameter(Mandatory)]
        [string]$EvidenceDir
    )

    if (-not (Test-Path -LiteralPath $SpecPath)) {
        throw "Expected ACL JSON not found: $SpecPath"
    }

    $spec = Get-Content -LiteralPath $SpecPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($EnsureAdGroups) {
        $adGroups = @('G_IT', 'G_Sales', 'G_Design', 'G_Prod', 'G_WH', 'G_Admin')
        Initialize-LabAdGroup -GroupNames $adGroups
    }

    $appliedShares = New-Object System.Collections.Generic.List[object]
    foreach ($shareSpec in $spec.shares) {
        Set-LabNtfsPermission `
            -FolderPath $shareSpec.path `
            -NtfsEntries $shareSpec.ntfsPermissions `
            -DisableInheritance ([bool]$shareSpec.disableInheritance) `
            -DomainPrefix $DomainPrefix

        Set-LabSmbSharePermission `
            -ShareName $shareSpec.shareName `
            -FolderPath $shareSpec.path `
            -ShareEntries $shareSpec.sharePermissions `
            -DisallowedPrincipals @($shareSpec.disallowedPrincipals) `
            -DomainPrefix $DomainPrefix

        $appliedShares.Add([PSCustomObject]@{
            shareName = $shareSpec.shareName
            path      = $shareSpec.path
            status    = 'APPLIED'
        })
        Write-Information -MessageData "[APPLIED] $($shareSpec.shareName) ($($shareSpec.path))" -InformationAction Continue
    }

    if (-not (Test-Path -LiteralPath $EvidenceDir)) {
        New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
    }
    $logFile = Join-Path $EvidenceDir ("setup_shares_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
    $report = [PSCustomObject]@{
        timestamp  = (Get-Date).ToString('o')
        serverName = $env:COMPUTERNAME
        domain     = $DomainPrefix
        specPath   = $SpecPath
        shareCount = $appliedShares.Count
        shares     = $appliedShares.ToArray()
    }
    if ($PSCmdlet.ShouldProcess($logFile, 'Write setup_shares JSON log')) {
        $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $logFile -Encoding UTF8
    }

    [PSCustomObject]@{
        Report  = $report
        LogPath = $logFile
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($ExpectedAclPath)) {
            $ExpectedAclPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'expected_acl.json'
        }
        if ([string]::IsNullOrWhiteSpace($LogDir)) {
            $LogDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence/setup_shares'
        }

        $result = Invoke-ShareBaselineSetup `
            -SpecPath $ExpectedAclPath `
            -DomainPrefix $DomainNetBios `
            -EnsureAdGroups:$CreateAdGroups `
            -EvidenceDir $LogDir
        Write-Information -MessageData "Completed 7-share RBAC setup. Log: $($result.LogPath)" -InformationAction Continue
        exit 0
    }
    catch {
        Write-Error -Message "Share baseline setup failed: $($_.Exception.Message)"
        exit 1
    }
}
