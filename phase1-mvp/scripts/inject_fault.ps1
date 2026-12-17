<#
.SYNOPSIS
    Injects one of the three Phase 1 MVP faults (Cause A, B, or C) for diagnostic verification and demo recording.

.DESCRIPTION
    Injects a controlled, reversible fault matching development-plan.md section 3.2 (P1-05):
      - Cause A (run on CORP-PC-001 as Admin): Rewrites hosts entry for CORP-FS-01 to WrongIP (10.10.30.99)
        and flushes the local DNS client cache.
      - Cause B (run on CORP-FS-01 as Admin): Adds Windows Firewall inbound block rule on TCP 445.
      - Cause C (run on CORP-FS-01 as Admin): Removes ONLY prod01 NTFS ACE from D:\Shares\CAD_Release,
        leaving SMB Share permissions and CAD_Source intact.

.PARAMETER Cause
    Fault cause to inject: 'A' (DNS/hosts), 'B' (TCP 445 block), or 'C' (CAD_Release NTFS prod01 missing).

.PARAMETER ServerName
    Target server hostname for Cause A hosts entry. Defaults to 'CORP-FS-01'.

.PARAMETER WrongIP
    Incorrect IPv4 written to hosts for Cause A. Defaults to '10.10.30.99'.

.PARAMETER HostsPath
    Path to the Windows hosts file. Defaults to "$env:SystemRoot\System32\drivers\etc\hosts".

.PARAMETER FirewallRuleName
    Firewall rule DisplayName/Name for Cause B. Defaults to 'CORP-LAB-Block-SMB-445'.

.PARAMETER SharePath
    Local folder path for Cause C NTFS ACE removal. Defaults to 'D:\Shares\CAD_Release'.

.PARAMETER Principal
    Account name whose NTFS ACE is removed for Cause C. Defaults to 'prod01'.

.EXAMPLE
    # On CORP-PC-001 (Admin PowerShell)
    .\inject_fault.ps1 -Cause A

.EXAMPLE
    # On CORP-FS-01 (Admin PowerShell)
    .\inject_fault.ps1 -Cause B

.EXAMPLE
    # On CORP-FS-01 (Admin PowerShell) - Main Phase 1 demo fault
    .\inject_fault.ps1 -Cause C
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [ValidateSet('', 'A', 'B', 'C')]
    [string]$Cause = '',

    [Parameter()]
    [string]$ServerName = 'CORP-FS-01',

    [Parameter()]
    [string]$WrongIP = '10.10.30.99',

    [Parameter()]
    [string]$HostsPath = '',

    [Parameter()]
    [string]$FirewallRuleName = 'CORP-LAB-Block-SMB-445',

    [Parameter()]
    [string]$SharePath = 'D:\Shares\CAD_Release',

    [Parameter()]
    [string]$Principal = 'prod01'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-UpdatedHostsContent {
    <#
    .SYNOPSIS
        Pure helper that updates or appends a hosts entry for HostName with TargetIP.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string[]]$Lines = @(),

        [Parameter(Mandatory)]
        [string]$HostName,

        [Parameter(Mandatory)]
        [string]$TargetIP,

        [Parameter()]
        [string]$Tag = '# corp-it-ops-lab'
    )

    $escapedHost = [regex]::Escape($HostName)
    $pattern = "^\s*\d{1,3}(?:\.\d{1,3}){3}\s+.*\b$escapedHost\b"
    $newLine = "$TargetIP`t$HostName`t$Tag"
    $updated = New-Object System.Collections.Generic.List[string]
    $replaced = $false

    foreach ($line in @($Lines)) {
        if ($line -match $pattern) {
            if (-not $replaced) {
                $updated.Add($newLine)
                $replaced = $true
            }
            continue
        }
        $updated.Add($line)
    }

    if (-not $replaced) {
        $updated.Add($newLine)
    }

    return @($updated)
}

function Invoke-FaultInjection {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('A', 'B', 'C')]
        [string]$Cause,

        [Parameter(Mandatory)]
        [string]$ServerName,

        [Parameter(Mandatory)]
        [string]$WrongIP,

        [Parameter()]
        [string]$HostsPath = '',

        [Parameter(Mandatory)]
        [string]$FirewallRuleName,

        [Parameter(Mandatory)]
        [string]$SharePath,

        [Parameter(Mandatory)]
        [string]$Principal
    )

    switch ($Cause) {
        'A' {
            $resolvedHosts = if ([string]::IsNullOrWhiteSpace($HostsPath)) {
                Join-Path -Path $env:SystemRoot -ChildPath 'System32\drivers\etc\hosts'
            } else {
                $HostsPath
            }
            if (-not (Test-Path -LiteralPath $resolvedHosts)) {
                throw "Hosts file not found: $resolvedHosts"
            }

            if ($PSCmdlet.ShouldProcess($resolvedHosts, "Inject Cause A ($ServerName -> $WrongIP)")) {
                $existingLines = @(Get-Content -LiteralPath $resolvedHosts -ErrorAction Stop)
                $newLines = Get-UpdatedHostsContent -Lines $existingLines -HostName $ServerName -TargetIP $WrongIP -Tag '# corp-it-ops-lab-fault-A'
                Set-Content -LiteralPath $resolvedHosts -Value $newLines -Encoding ASCII
                if (Get-Command -Name Clear-DnsClientCache -ErrorAction SilentlyContinue) {
                    Clear-DnsClientCache
                }
                Write-Output "[INJECTED] Cause A: Updated hosts ($ServerName -> $WrongIP) and cleared DNS cache."
            }
        }
        'B' {
            if ($PSCmdlet.ShouldProcess($FirewallRuleName, 'Inject Cause B (block inbound TCP 445)')) {
                $existingRule = Get-NetFirewallRule -Name $FirewallRuleName -ErrorAction SilentlyContinue
                if ($existingRule) {
                    Enable-NetFirewallRule -Name $FirewallRuleName
                } else {
                    New-NetFirewallRule `
                        -Name $FirewallRuleName `
                        -DisplayName $FirewallRuleName `
                        -Direction Inbound `
                        -Protocol TCP `
                        -LocalPort 445 `
                        -Action Block `
                        -Profile Any `
                        -Description 'Phase 1 MVP Cause B fault injection (temporary TCP 445 block)' | Out-Null
                }
                Write-Output "[INJECTED] Cause B: Inbound TCP 445 block rule '$FirewallRuleName' is active."
            }
        }
        'C' {
            if (-not (Test-Path -LiteralPath $SharePath)) {
                throw "Share folder not found: $SharePath"
            }
            if ($PSCmdlet.ShouldProcess($SharePath, "Inject Cause C (remove NTFS ACE for $Principal)")) {
                $acl = Get-Acl -LiteralPath $SharePath
                $removedCount = 0
                foreach ($rule in @($acl.Access)) {
                    $id = $rule.IdentityReference.Value
                    if (($id -ieq $Principal) -or ($id -imatch "\\$([regex]::Escape($Principal))$")) {
                        if ($acl.RemoveAccessRuleSpecific($rule)) {
                            $removedCount++
                        }
                    }
                }
                Set-Acl -LiteralPath $SharePath -AclObject $acl
                Write-Output "[INJECTED] Cause C: Removed $removedCount NTFS ACE(s) for '$Principal' on $SharePath (SMB Share permissions untouched)."
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($Cause)) {
            throw "Parameter -Cause is required when executing inject_fault.ps1 directly. Valid values: A, B, C."
        }
        Invoke-FaultInjection `
            -Cause $Cause `
            -ServerName $ServerName `
            -WrongIP $WrongIP `
            -HostsPath $HostsPath `
            -FirewallRuleName $FirewallRuleName `
            -SharePath $SharePath `
            -Principal $Principal
        exit 0
    } catch {
        Write-Error "inject_fault.ps1 failed: $($_.Exception.Message)"
        exit 1
    }
}
