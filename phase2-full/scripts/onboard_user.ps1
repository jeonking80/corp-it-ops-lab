<#
.SYNOPSIS
    Phase 2 M6 (P2-17) Idempotent AD User Onboarding, Transfer, and Offboarding Automation with SoD Guard.

.DESCRIPTION
    Manages Active Directory user lifecycle accounts under corp.internal (CORP-DC-01) aligned with
    phase2-full\scripts\setup_m3_ad_domain.ps1 and phase2-full\expected_acl.json:
      - Onboard  : Creates/reconciles user in OU=CorpUsers,OU=CorpOps,<DomainDN>, assigns department RBAC
                   group (G_IT, G_Sales, G_Design, G_Prod, G_WH, G_Admin), enforces SoD compliance.
      - Transfer : Removes prior managed department G_* groups to prevent privilege creep and adds
                   the new department group while preserving SoD boundaries.
      - Offboard : Disables account, removes managed security/remote groups, moves user to
                   OU=CorpDisabled,OU=CorpOps,<DomainDN>, and blocks protected system/service accounts.

    Pure planning and validation helpers (ConvertTo-DomainDistinguishedName, Get-DepartmentRbacMapping,
    Test-SodGroupCompliance, New-UserLifecyclePlan) require no ActiveDirectory module and are unit-tested
    via Pester on Linux and Windows.

.PARAMETER Action
    Lifecycle operation: Onboard, Transfer, or Offboard.

.PARAMETER SamAccountName
    Target AD sAMAccountName (3-20 chars: letters, digits, ., _, -).

.PARAMETER DisplayName
    Optional AD DisplayName (defaults to SamAccountName).

.PARAMETER Department
    Target department key (IT, Sales, Design, Prod, WH, Admin). Required for Onboard and Transfer.

.PARAMETER AdditionalGroups
    Optional extra non-privileged AD group names (subject to SoD checks).

.PARAMETER InitialPassword
    SecureString password used when creating a new AD user on Onboard.

.PARAMETER DomainName
    AD DNS domain name. Defaults to 'corp.internal'.

.PARAMETER UsersOuDn
    Override distinguished name for active users OU (default: OU=CorpUsers,OU=CorpOps,<DomainDN>).

.PARAMETER DisabledOuDn
    Override distinguished name for offboarded users OU (default: OU=CorpDisabled,OU=CorpOps,<DomainDN>).

.PARAMETER ExpectedAclPath
    Path to phase2-full/expected_acl.json for share entitlement preview.

.PARAMETER LogDir
    Directory to save masked JSON lifecycle audit logs (default: phase2-full/evidence/ad_lifecycle).

.EXAMPLE
    .\onboard_user.ps1 -Action Onboard -SamAccountName prod02 -DisplayName "Production Operator 02" -Department Prod -InitialPassword $pw -WhatIf

.EXAMPLE
    .\onboard_user.ps1 -Action Transfer -SamAccountName prod02 -Department Design

.EXAMPLE
    .\onboard_user.ps1 -Action Offboard -SamAccountName prod02
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [ValidateSet('Onboard', 'Transfer', 'Offboard')]
    [string]$Action = 'Onboard',

    [Parameter()]
    [string]$SamAccountName = '',

    [Parameter()]
    [string]$DisplayName = '',

    [Parameter()]
    [ValidateSet('', 'IT', 'Sales', 'Design', 'Prod', 'WH', 'Admin')]
    [string]$Department = '',

    [Parameter()]
    [string[]]$AdditionalGroups = @(),

    [Parameter()]
    [SecureString]$InitialPassword,

    [Parameter()]
    [string]$DomainName = 'corp.internal',

    [Parameter()]
    [string]$UsersOuDn = '',

    [Parameter()]
    [string]$DisabledOuDn = '',

    [Parameter()]
    [string]$ExpectedAclPath = '',

    [Parameter()]
    [string]$LogDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-DomainDistinguishedName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$DnsDomainName
    )

    if ([string]::IsNullOrWhiteSpace($DnsDomainName)) {
        throw 'DomainName cannot be empty.'
    }

    $parts = @($DnsDomainName.Trim().Split('.') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($parts.Count -eq 0) {
        throw "Invalid DNS domain name: '$DnsDomainName'."
    }

    return (($parts | ForEach-Object { "DC=$($_.Trim())" }) -join ',')
}

function Get-DepartmentRbacMapping {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$DepartmentName,

        [Parameter()]
        [string]$AclSpecPath = ''
    )

    if ([string]::IsNullOrWhiteSpace($DepartmentName)) {
        throw 'Department cannot be empty. Allowed: IT, Sales, Design, Prod, WH, Admin.'
    }

    $catalog = [ordered]@{
        'it'     = [PSCustomObject]@{ Department = 'IT';     SecurityGroup = 'G_IT';     VlanZone = '10/30 (MGMT/HQ_CORP)'; Description = 'IT Operations daily non-Domain-Admin RBAC group' }
        'sales'  = [PSCustomObject]@{ Department = 'Sales';  SecurityGroup = 'G_Sales';  VlanZone = '30/99 (HQ_CORP/WG_VPN)'; Description = 'Overseas Sales / TradeFlow AI RBAC group' }
        'design' = [PSCustomObject]@{ Department = 'Design'; SecurityGroup = 'G_Design'; VlanZone = '30 (HQ_CORP)';        Description = 'CAD/CAM Design RBAC group' }
        'prod'   = [PSCustomObject]@{ Department = 'Prod';   SecurityGroup = 'G_Prod';   VlanZone = '30/40 (HQ_CORP/YARD_OT)'; Description = 'Production & QC RBAC group' }
        'wh'     = [PSCustomObject]@{ Department = 'WH';     SecurityGroup = 'G_WH';     VlanZone = '50 (WH_BONDED)';      Description = 'Bonded Warehouse / WMS Lite RBAC group' }
        'admin'  = [PSCustomObject]@{ Department = 'Admin';  SecurityGroup = 'G_Admin';  VlanZone = '30 (HQ_CORP)';        Description = 'HR & Finance RBAC group (SoD isolated from G_IT)' }
    }

    $key = $DepartmentName.Trim().ToLowerInvariant()
    if (-not $catalog.Contains($key)) {
        throw "Invalid department '$DepartmentName'. Allowed: IT, Sales, Design, Prod, WH, Admin."
    }

    $entry = $catalog[$key]
    $allowedShares = New-Object System.Collections.Generic.List[object]
    $deniedShares = New-Object System.Collections.Generic.List[string]

    if (-not [string]::IsNullOrWhiteSpace($AclSpecPath) -and (Test-Path -LiteralPath $AclSpecPath)) {
        $spec = Get-Content -LiteralPath $AclSpecPath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($share in @($spec.shares)) {
            $shareName = [string]$share.shareName
            $disallowed = @($share.disallowedPrincipals)
            $shareRule = @($share.sharePermissions | Where-Object { $_.principal -eq $entry.SecurityGroup }) | Select-Object -First 1
            $ntfsRule = @($share.ntfsPermissions | Where-Object { $_.principal -eq $entry.SecurityGroup }) | Select-Object -First 1

            if (($disallowed -contains $entry.SecurityGroup) -or ($null -eq $shareRule -and $null -eq $ntfsRule)) {
                $deniedShares.Add($shareName)
            }
            else {
                $allowedShares.Add([PSCustomObject]@{
                    ShareName   = $shareName
                    ShareAccess = if ($null -ne $shareRule) { [string]$shareRule.accessRight } else { 'None' }
                    NtfsRights  = if ($null -ne $ntfsRule) { [string]$ntfsRule.rights } else { 'None' }
                })
            }
        }
    }

    [PSCustomObject]@{
        Department    = $entry.Department
        SecurityGroup = $entry.SecurityGroup
        VlanZone      = $entry.VlanZone
        Description   = $entry.Description
        AllowedShares = @($allowedShares.ToArray())
        DeniedShares  = @($deniedShares.ToArray())
    }
}

function Test-SodGroupCompliance {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter()]
        [AllowNull()]
        [string[]]$Groups = @()
    )

    $forbiddenPrivileged = @(
        'Domain Admins',
        'Enterprise Admins',
        'Schema Admins',
        'Administrators',
        'Account Operators',
        'Backup Operators'
    )

    $normalizedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $cleanList = New-Object System.Collections.Generic.List[string]
    foreach ($g in @($Groups)) {
        if (-not [string]::IsNullOrWhiteSpace($g)) {
            $trimmed = $g.Trim()
            if ($normalizedSet.Add($trimmed)) {
                $cleanList.Add($trimmed)
            }
        }
    }

    $violations = New-Object System.Collections.Generic.List[string]
    foreach ($g in $cleanList) {
        if ($forbiddenPrivileged -contains $g) {
            $violations.Add("SoD violation: privileged group '$g' cannot be assigned via lifecycle automation.")
        }
    }

    if ($normalizedSet.Contains('G_IT') -and $normalizedSet.Contains('G_Admin')) {
        $violations.Add("SoD violation: 'G_IT' and 'G_Admin' are mutually exclusive (HR_Finance isolation).")
    }

    [PSCustomObject]@{
        Compliant  = ($violations.Count -eq 0)
        Violations = @($violations.ToArray())
        Groups     = @($cleanList.ToArray())
    }
}

function New-UserLifecyclePlan {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory lifecycle plan object with no side effects.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Onboard', 'Transfer', 'Offboard')]
        [string]$Action,

        [Parameter(Mandatory)]
        [string]$SamAccountName,

        [Parameter()]
        [string]$DisplayName = '',

        [Parameter()]
        [string]$Department = '',

        [Parameter()]
        [AllowNull()]
        [string[]]$AdditionalGroups = @(),

        [Parameter()]
        [AllowNull()]
        [string[]]$CurrentGroups = @(),

        [Parameter()]
        [string]$DomainName = 'corp.internal',

        [Parameter()]
        [string]$UsersOuDn = '',

        [Parameter()]
        [string]$DisabledOuDn = '',

        [Parameter()]
        [string]$AclSpecPath = ''
    )

    if ([string]::IsNullOrWhiteSpace($SamAccountName) -or ($SamAccountName.Trim() -notmatch '^[a-zA-Z0-9._-]{3,20}$')) {
        throw "Invalid SamAccountName '$SamAccountName'. Must match ^[a-zA-Z0-9._-]{3,20}$."
    }

    $cleanSam = $SamAccountName.Trim()
    $cleanDisplay = if ([string]::IsNullOrWhiteSpace($DisplayName)) { $cleanSam } else { $DisplayName.Trim() }
    $domainDn = ConvertTo-DomainDistinguishedName -DnsDomainName $DomainName
    $resolvedUsersOu = if ([string]::IsNullOrWhiteSpace($UsersOuDn)) { "OU=CorpUsers,OU=CorpOps,$domainDn" } else { $UsersOuDn.Trim() }
    $resolvedDisabledOu = if ([string]::IsNullOrWhiteSpace($DisabledOuDn)) { "OU=CorpDisabled,OU=CorpOps,$domainDn" } else { $DisabledOuDn.Trim() }

    $managedDeptGroups = @('G_IT', 'G_Sales', 'G_Design', 'G_Prod', 'G_WH', 'G_Admin')
    $protectedAccounts = @('Administrator', 'krbtgt', 'svc_backup')

    $cleanCurrent = New-Object System.Collections.Generic.List[string]
    $currentSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cg in @($CurrentGroups)) {
        if (-not [string]::IsNullOrWhiteSpace($cg)) {
            $t = $cg.Trim()
            if ($currentSet.Add($t)) {
                $cleanCurrent.Add($t)
            }
        }
    }

    $cleanExtra = New-Object System.Collections.Generic.List[string]
    $extraSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ag in @($AdditionalGroups)) {
        if (-not [string]::IsNullOrWhiteSpace($ag)) {
            $t = $ag.Trim()
            if ($extraSet.Add($t)) {
                $cleanExtra.Add($t)
            }
        }
    }

    $deptCanonical = ''
    $deptGroup = ''
    $vlanZone = ''
    $allowedShares = @()
    $deniedShares = @()
    $accountEnabled = $true
    $targetOu = $resolvedUsersOu
    $groupsToAdd = New-Object System.Collections.Generic.List[string]
    $groupsToRemove = New-Object System.Collections.Generic.List[string]
    $effectiveGroups = New-Object System.Collections.Generic.List[string]

    if ($Action -eq 'Offboard') {
        foreach ($prot in $protectedAccounts) {
            if ([string]::Equals($cleanSam, $prot, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing to offboard protected system or service account '$cleanSam'."
            }
        }

        $accountEnabled = $false
        $targetOu = $resolvedDisabledOu
        $revocableFallback = @($managedDeptGroups + @('Remote Management Users'))
        if ($cleanCurrent.Count -gt 0) {
            foreach ($cg in $cleanCurrent) {
                if (-not [string]::Equals($cg, 'Domain Users', [System.StringComparison]::OrdinalIgnoreCase)) {
                    $groupsToRemove.Add($cg)
                }
            }
        }
        else {
            foreach ($rg in $revocableFallback) {
                $groupsToRemove.Add($rg)
            }
        }
    }
    else {
        $mapping = Get-DepartmentRbacMapping -DepartmentName $Department -AclSpecPath $AclSpecPath
        $deptCanonical = $mapping.Department
        $deptGroup = $mapping.SecurityGroup
        $vlanZone = $mapping.VlanZone
        $allowedShares = @($mapping.AllowedShares)
        $deniedShares = @($mapping.DeniedShares)

        $effectiveSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

        if ($Action -eq 'Transfer') {
            foreach ($cg in $cleanCurrent) {
                $isManagedDept = $false
                foreach ($mg in $managedDeptGroups) {
                    if ([string]::Equals($cg, $mg, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $isManagedDept = $true
                        break
                    }
                }
                if ($isManagedDept -and (-not [string]::Equals($cg, $deptGroup, [System.StringComparison]::OrdinalIgnoreCase))) {
                    $groupsToRemove.Add($cg)
                }
                else {
                    if ($effectiveSet.Add($cg)) {
                        $effectiveGroups.Add($cg)
                    }
                }
            }
        }

        if ($effectiveSet.Add($deptGroup)) {
            $effectiveGroups.Add($deptGroup)
        }
        foreach ($eg in $cleanExtra) {
            if ($effectiveSet.Add($eg)) {
                $effectiveGroups.Add($eg)
            }
        }

        foreach ($eff in $effectiveGroups) {
            if (-not $currentSet.Contains($eff)) {
                $groupsToAdd.Add($eff)
            }
        }

        $sodResult = Test-SodGroupCompliance -Groups $effectiveGroups.ToArray()
        if (-not $sodResult.Compliant) {
            throw ($sodResult.Violations -join '; ')
        }
    }

    [PSCustomObject]@{
        Action            = $Action
        SamAccountName    = $cleanSam
        UserPrincipalName = "${cleanSam}@${DomainName}"
        DisplayName       = $cleanDisplay
        Department        = $deptCanonical
        DepartmentGroup   = $deptGroup
        VlanZone          = $vlanZone
        AccountEnabled    = $accountEnabled
        DomainDn          = $domainDn
        TargetOuDn        = $targetOu
        GroupsToAdd       = @($groupsToAdd.ToArray())
        GroupsToRemove    = @($groupsToRemove.ToArray())
        EffectiveGroups   = @($effectiveGroups.ToArray())
        SodCompliant      = $true
        AllowedShares     = @($allowedShares)
        DeniedShares      = @($deniedShares)
    }
}

function Invoke-AdUserLifecycle {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Plan,

        [Parameter()]
        [SecureString]$AccountPassword,

        [Parameter()]
        [string]$EvidenceLogDir = ''
    )

    if (-not (Get-Command -Name 'Get-ADUser' -ErrorAction SilentlyContinue)) {
        throw 'ActiveDirectory PowerShell module cmdlets are required to execute live AD lifecycle operations.'
    }

    $corpOpsOu = "OU=CorpOps,$($Plan.DomainDn)"
    if ($Plan.TargetOuDn -match '^OU=([^,]+),(.+)$') {
        $leafOuName = $Matches[1]
        $parentDn = $Matches[2]
        $existingOu = Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$($Plan.TargetOuDn)'" -ErrorAction SilentlyContinue
        if ($null -eq $existingOu) {
            if ($PSCmdlet.ShouldProcess($Plan.TargetOuDn, "Create AD OU '$leafOuName' under '$parentDn'")) {
                $parentCheck = Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$parentDn'" -ErrorAction SilentlyContinue
                if ($null -eq $parentCheck -and $parentDn -eq $corpOpsOu) {
                    New-ADOrganizationalUnit -Name 'CorpOps' -Path $Plan.DomainDn -ProtectedFromAccidentalDeletion:$true | Out-Null
                }
                New-ADOrganizationalUnit -Name $leafOuName -Path $parentDn -ProtectedFromAccidentalDeletion:$true | Out-Null
            }
        }
    }

    $existingUser = Get-ADUser -Filter "SamAccountName -eq '$($Plan.SamAccountName)'" -Properties MemberOf, DistinguishedName, Enabled -ErrorAction SilentlyContinue
    $operationOutcome = 'WhatIf'

    if ($Plan.Action -eq 'Offboard') {
        if ($null -eq $existingUser) {
            throw "Cannot offboard '$($Plan.SamAccountName)': AD user account was not found."
        }
        if ($PSCmdlet.ShouldProcess($Plan.SamAccountName, "Disable account, revoke groups ($($Plan.GroupsToRemove -join ',')), and move to $($Plan.TargetOuDn)")) {
            Disable-ADAccount -Identity $existingUser.DistinguishedName
            $offboardTag = "Offboarded on $(Get-Date -Format 'yyyy-MM-dd')"
            Set-ADUser -Identity $existingUser.DistinguishedName -Description $offboardTag
            foreach ($grp in $Plan.GroupsToRemove) {
                $grpObj = Get-ADGroup -Filter "SamAccountName -eq '$grp'" -ErrorAction SilentlyContinue
                if ($null -ne $grpObj) {
                    Remove-ADGroupMember -Identity $grpObj.DistinguishedName -Members $existingUser.DistinguishedName -Confirm:$false -ErrorAction SilentlyContinue
                }
            }
            if ($existingUser.DistinguishedName -notlike "*,$($Plan.TargetOuDn)") {
                Move-ADObject -Identity $existingUser.DistinguishedName -TargetPath $Plan.TargetOuDn
            }
            $operationOutcome = 'Offboarded'
        }
    }
    elseif ($Plan.Action -eq 'Transfer') {
        if ($null -eq $existingUser) {
            throw "Cannot transfer '$($Plan.SamAccountName)': AD user account was not found."
        }
        if ($PSCmdlet.ShouldProcess($Plan.SamAccountName, "Transfer department to $($Plan.Department) (Remove: [$($Plan.GroupsToRemove -join ',')] Add: [$($Plan.GroupsToAdd -join ',')])")) {
            foreach ($grp in $Plan.GroupsToRemove) {
                Remove-ADGroupMember -Identity $grp -Members $existingUser.DistinguishedName -Confirm:$false -ErrorAction SilentlyContinue
            }
            foreach ($grp in $Plan.GroupsToAdd) {
                Add-ADGroupMember -Identity $grp -Members $existingUser.DistinguishedName
            }
            Set-ADUser -Identity $existingUser.DistinguishedName -Department $Plan.Department -DisplayName $Plan.DisplayName -Enabled $true
            $operationOutcome = 'Transferred'
        }
    }
    else {
        if ($null -eq $existingUser) {
            if ($null -eq $AccountPassword) {
                throw "InitialPassword (-InitialPassword) is required to create new AD user '$($Plan.SamAccountName)'."
            }
            if ($PSCmdlet.ShouldProcess($Plan.SamAccountName, "Create AD user in $($Plan.TargetOuDn) with department $($Plan.Department)")) {
                New-ADUser `
                    -Name $Plan.SamAccountName `
                    -SamAccountName $Plan.SamAccountName `
                    -UserPrincipalName $Plan.UserPrincipalName `
                    -DisplayName $Plan.DisplayName `
                    -Department $Plan.Department `
                    -Path $Plan.TargetOuDn `
                    -AccountPassword $AccountPassword `
                    -Enabled $true `
                    -PasswordNeverExpires $false `
                    -ChangePasswordAtLogon $true | Out-Null
                $operationOutcome = 'Created'
            }
        }
        else {
            if ($PSCmdlet.ShouldProcess($Plan.SamAccountName, "Reconcile AD user in department $($Plan.Department)")) {
                Set-ADUser -Identity $existingUser.DistinguishedName -Department $Plan.Department -DisplayName $Plan.DisplayName -Enabled $true
                $operationOutcome = 'Reconciled'
            }
        }

        foreach ($grp in $Plan.GroupsToAdd) {
            if ($PSCmdlet.ShouldProcess("${grp}:$($Plan.SamAccountName)", 'Add AD user to RBAC group')) {
                Add-ADGroupMember -Identity $grp -Members $Plan.SamAccountName
            }
        }
    }

    $logPath = $null
    if (-not [string]::IsNullOrWhiteSpace($EvidenceLogDir) -and (-not $WhatIfPreference)) {
        if (-not (Test-Path -LiteralPath $EvidenceLogDir)) {
            New-Item -ItemType Directory -Path $EvidenceLogDir -Force | Out-Null
        }
        $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $logPath = Join-Path $EvidenceLogDir "onboard_$($Plan.Action.ToLowerInvariant())_$($Plan.SamAccountName)_${ts}.json"
        $record = [PSCustomObject]@{
            timestamp         = (Get-Date).ToString('o')
            action            = $Plan.Action
            samAccountName    = $Plan.SamAccountName
            userPrincipalName = $Plan.UserPrincipalName
            department        = $Plan.Department
            departmentGroup   = $Plan.DepartmentGroup
            targetOuDn        = $Plan.TargetOuDn
            accountEnabled    = $Plan.AccountEnabled
            groupsAdded       = $Plan.GroupsToAdd
            groupsRemoved     = $Plan.GroupsToRemove
            sodCompliant      = $Plan.SodCompliant
            outcome           = $operationOutcome
        }
        $record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $logPath -Encoding UTF8
    }

    [PSCustomObject]@{
        Outcome = $operationOutcome
        Plan    = $Plan
        LogPath = $logPath
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    if ([string]::IsNullOrWhiteSpace($ExpectedAclPath)) {
        $ExpectedAclPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'expected_acl.json'
    }
    if ([string]::IsNullOrWhiteSpace($LogDir)) {
        $LogDir = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence') 'ad_lifecycle'
    }

    if ([string]::IsNullOrWhiteSpace($SamAccountName)) {
        throw 'Parameter -SamAccountName is required when executing onboard_user.ps1.'
    }

    $currentGroups = @()
    if (Get-Command -Name 'Get-ADUser' -ErrorAction SilentlyContinue) {
        $adUser = Get-ADUser -Filter "SamAccountName -eq '$($SamAccountName.Trim())'" -ErrorAction SilentlyContinue
        if ($null -ne $adUser) {
            $currentGroups = @(Get-ADPrincipalGroupMembership -Identity $adUser.DistinguishedName -ErrorAction SilentlyContinue | ForEach-Object { $_.SamAccountName })
        }
    }

    $plan = New-UserLifecyclePlan `
        -Action $Action `
        -SamAccountName $SamAccountName `
        -DisplayName $DisplayName `
        -Department $Department `
        -AdditionalGroups $AdditionalGroups `
        -CurrentGroups $currentGroups `
        -DomainName $DomainName `
        -UsersOuDn $UsersOuDn `
        -DisabledOuDn $DisabledOuDn `
        -AclSpecPath $ExpectedAclPath

    $result = Invoke-AdUserLifecycle -Plan $plan -AccountPassword $InitialPassword -EvidenceLogDir $LogDir
    Write-Output "[OK] AD Lifecycle $($result.Plan.Action) ($($result.Outcome)): $($result.Plan.UserPrincipalName) -> OU=$($result.Plan.TargetOuDn) | Add=[$($result.Plan.GroupsToAdd -join ',')] | Remove=[$($result.Plan.GroupsToRemove -join ',')] | SoD=$($result.Plan.SodCompliant)"
}
