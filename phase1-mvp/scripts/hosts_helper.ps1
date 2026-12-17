<#
.SYNOPSIS
    Parameter-free shared hosts-file helper for Phase 1 MVP scripts.

.DESCRIPTION
    Provides Get-UpdatedHostsContent without a script-level param() block so
    callers (inject_fault.ps1, reset_lab.ps1, Pester tests) can dot-source this
    file safely without overwriting caller parameters.

.EXAMPLE
    . (Join-Path -Path $PSScriptRoot -ChildPath 'hosts_helper.ps1')
    Get-UpdatedHostsContent -Lines $lines -HostName 'CORP-FS-01' -TargetIP '10.10.30.20'
#>

function Get-UpdatedHostsContent {
    <#
    .SYNOPSIS
        Pure helper that updates or appends a hosts entry for HostName with TargetIP.

    .PARAMETER Lines
        Existing lines from the hosts file.

    .PARAMETER HostName
        Target hostname to update or append.

    .PARAMETER TargetIP
        IPv4 address to associate with HostName.

    .PARAMETER Tag
        Trailing comment tag appended to the managed entry.

    .EXAMPLE
        Get-UpdatedHostsContent -Lines @('# localhost') -HostName 'CORP-FS-01' -TargetIP '10.10.30.20'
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
