<#
.SYNOPSIS
    Restores Phase 1 MVP lab environment after Cause A, B, or C fault injection.

.DESCRIPTION
    Reverts all Phase 1 fault injections cleanly without requiring account passwords:
      - Client (CORP-PC-001): Restores hosts entry (CORP-FS-01 -> 10.10.30.20), flushes DNS cache,
        and optionally clears cached SMB sessions (net use * /delete /y).
      - Server (CORP-FS-01): Removes Cause B TCP 445 block firewall rule and reapplies explicit
        NTFS ACLs and SMB Share permissions from expected_acl.json.

.PARAMETER Target
    Required when executed directly. Which side to reset: 'Client' (CORP-PC-001), 'Server' (CORP-FS-01), or 'All'.

.PARAMETER ServerName
    Target file server hostname for hosts restoration. Defaults to 'CORP-FS-01'.

.PARAMETER ExpectedIP
    Expected IPv4 address for CORP-FS-01. Defaults to '10.10.30.20'.

.PARAMETER HostsPath
    Path to the Windows hosts file. Defaults to "$env:SystemRoot\System32\drivers\etc\hosts".

.PARAMETER ExpectedAclPath
    Path to expected_acl.json. Defaults to '..\expected_acl.json' relative to this script.

.PARAMETER FirewallRuleName
    Firewall rule name created by inject_fault.ps1 -Cause B. Defaults to 'CORP-LAB-Block-SMB-445'.

.PARAMETER ClearSmbSessions
    When set (typically on CORP-PC-001), executes 'net use * /delete /y' to flush cached SMB sessions.

.EXAMPLE
    # On CORP-PC-001 (Admin PowerShell)
    .\reset_lab.ps1 -Target Client -ClearSmbSessions

.EXAMPLE
    # On CORP-FS-01 (Admin PowerShell)
    .\reset_lab.ps1 -Target Server
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [ValidateSet('', 'All', 'Client', 'Server')]
    [string]$Target = '',

    [Parameter()]
    [string]$ServerName = 'CORP-FS-01',

    [Parameter()]
    [string]$ExpectedIP = '10.10.30.20',

    [Parameter()]
    [string]$HostsPath = '',

    [Parameter()]
    [string]$ExpectedAclPath = '',

    [Parameter()]
    [string]$FirewallRuleName = 'CORP-LAB-Block-SMB-445',

    [Parameter()]
    [switch]$ClearSmbSessions
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Import parameter-free hosts helper so caller parameters (-ServerName, -HostsPath, -FirewallRuleName) are preserved
. (Join-Path -Path $PSScriptRoot -ChildPath 'hosts_helper.ps1')

function Reset-ClientLabState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$ServerName,

        [Parameter(Mandatory)]
        [string]$ExpectedIP,

        [Parameter()]
        [string]$HostsPath = '',

        [Parameter()]
        [switch]$ClearSmbSessions
    )

    $resolvedHosts = if ([string]::IsNullOrWhiteSpace($HostsPath)) {
        Join-Path -Path $env:SystemRoot -ChildPath 'System32\drivers\etc\hosts'
    } else {
        $HostsPath
    }

    if (Test-Path -LiteralPath $resolvedHosts) {
        if ($PSCmdlet.ShouldProcess($resolvedHosts, "Restore hosts entry ($ServerName -> $ExpectedIP)")) {
            $existingLines = @(Get-Content -LiteralPath $resolvedHosts -ErrorAction Stop)
            $newLines = Get-UpdatedHostsContent -Lines $existingLines -HostName $ServerName -TargetIP $ExpectedIP -Tag '# corp-it-ops-lab'
            Set-Content -LiteralPath $resolvedHosts -Value $newLines -Encoding ASCII
            if (Get-Command -Name Clear-DnsClientCache -ErrorAction SilentlyContinue) {
                Clear-DnsClientCache
            }
            Write-Output "[RESET] Client hosts restored: $ServerName -> $ExpectedIP"
        }
    } else {
        Write-Warning "Hosts file not found at $resolvedHosts; skipped hosts reset."
    }

    if ($ClearSmbSessions) {
        if ($PSCmdlet.ShouldProcess('SMB Sessions', 'Clear cached SMB connections (net use * /delete /y)')) {
            & net use * /delete /y | Out-Null
            Write-Output '[RESET] Cleared cached SMB sessions.'
        }
    }
}

function Reset-LabSmbShare {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ShareSpec
    )

    $shareName = $ShareSpec.shareName
    $folderPath = $ShareSpec.path

    if ($PSCmdlet.ShouldProcess($shareName, 'Restore explicit SMB Share permissions from expected_acl.json')) {
        $existingShare = Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue
        if ($existingShare -and ($existingShare.Path.TrimEnd('\', '/') -ine $folderPath.TrimEnd('\', '/'))) {
            Remove-SmbShare -Name $shareName -Force
            $existingShare = $null
        }

        if (-not $existingShare) {
            New-SmbShare -Name $shareName -Path $folderPath -Description $ShareSpec.purpose -FullAccess 'Administrators' | Out-Null
        }

        foreach ($acc in @(Get-SmbShareAccess -Name $shareName)) {
            if ([string]$acc.AccessControlType -eq 'Deny') {
                Unblock-SmbShareAccess -Name $shareName -AccountName $acc.AccountName -Force | Out-Null
            } else {
                Revoke-SmbShareAccess -Name $shareName -AccountName $acc.AccountName -Force | Out-Null
            }
        }

        foreach ($perm in $ShareSpec.sharePermissions) {
            Grant-SmbShareAccess -Name $shareName -AccountName $perm.principal -AccessRight $perm.accessRight -Force | Out-Null
        }
        Write-Information -MessageData "[RESET] Restored SMB Share permissions on $shareName" -InformationAction Continue
    }
}

function Reset-ServerLabState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$ExpectedAclPath,

        [Parameter(Mandatory)]
        [string]$FirewallRuleName
    )

    # 1. Remove Cause B TCP 445 block rule if present
    $fwRule = Get-NetFirewallRule -Name $FirewallRuleName -ErrorAction SilentlyContinue
    if ($fwRule) {
        if ($PSCmdlet.ShouldProcess($FirewallRuleName, 'Remove Cause B TCP 445 block firewall rule')) {
            Remove-NetFirewallRule -Name $FirewallRuleName
            Write-Output "[RESET] Removed firewall rule '$FirewallRuleName'."
        }
    } else {
        Write-Output "[RESET] Firewall rule '$FirewallRuleName' not present (already clean)."
    }

    # 2. Reapply expected NTFS & SMB Share permissions from expected_acl.json (Cause C reset)
    if (-not (Test-Path -LiteralPath $ExpectedAclPath)) {
        throw "Expected ACL file not found: $ExpectedAclPath"
    }
    $spec = Get-Content -LiteralPath $ExpectedAclPath -Raw -Encoding UTF8 | ConvertFrom-Json

    foreach ($shareSpec in $spec.shares) {
        $folderPath = $shareSpec.path

        if (-not (Test-Path -LiteralPath $folderPath)) {
            if ($PSCmdlet.ShouldProcess($folderPath, 'Create missing share directory')) {
                New-Item -ItemType Directory -Path $folderPath -Force | Out-Null
            }
        }

        if ($PSCmdlet.ShouldProcess($folderPath, 'Restore explicit NTFS ACL from expected_acl.json')) {
            $acl = Get-Acl -LiteralPath $folderPath
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($existingRule in @($acl.Access)) {
                [void]$acl.RemoveAccessRuleSpecific($existingRule)
            }
            $inheritFlags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            $propFlags = [System.Security.AccessControl.PropagationFlags]::None

            foreach ($entry in $shareSpec.ntfsPermissions) {
                $rights = [System.Security.AccessControl.FileSystemRights]$entry.rights
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $entry.principal,
                    $rights,
                    $inheritFlags,
                    $propFlags,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )
                $acl.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $folderPath -AclObject $acl
            Write-Output "[RESET] Restored NTFS ACL on $folderPath"
        }

        Reset-LabSmbShare -ShareSpec $shareSpec
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($Target)) {
            throw "Parameter -Target is required when executing reset_lab.ps1 directly. Specify -Target Client, -Target Server, or -Target All."
        }

        if ($Target -eq 'All' -or $Target -eq 'Client') {
            Reset-ClientLabState `
                -ServerName $ServerName `
                -ExpectedIP $ExpectedIP `
                -HostsPath $HostsPath `
                -ClearSmbSessions:$ClearSmbSessions
        }

        if ($Target -eq 'All' -or $Target -eq 'Server') {
            if ([string]::IsNullOrWhiteSpace($ExpectedAclPath)) {
                $ExpectedAclPath = Join-Path -Path $PSScriptRoot -ChildPath '..\expected_acl.json'
            }
            Reset-ServerLabState `
                -ExpectedAclPath $ExpectedAclPath `
                -FirewallRuleName $FirewallRuleName
        }

        Write-Output "Lab reset complete (Target=$Target)."
        exit 0
    } catch {
        Write-Error "reset_lab.ps1 failed: $($_.Exception.Message)"
        exit 1
    }
}
