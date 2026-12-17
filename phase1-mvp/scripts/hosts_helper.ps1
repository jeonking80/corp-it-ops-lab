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

    .DESCRIPTION
        Parses each line outside trailing comments into IP and hostname tokens and
        matches exact case-insensitive aliases so similar names (e.g., CORP-FS-01-backup)
        and comment text (# CORP-FS-01) remain untouched.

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

    $newLine = "$TargetIP`t$HostName`t$Tag"
    $updated = New-Object System.Collections.Generic.List[string]
    $replaced = $false

    foreach ($line in @($Lines)) {
        $commentIdx = $line.IndexOf('#')
        if ($commentIdx -ge 0) {
            $effective = $line.Substring(0, $commentIdx)
            $trailingComment = $line.Substring($commentIdx)
        } else {
            $effective = $line
            $trailingComment = ''
        }

        if ([string]::IsNullOrWhiteSpace($effective)) {
            $updated.Add($line)
            continue
        }

        $tokens = @($effective.Trim() -split '\s+')
        [System.Net.IPAddress]$parsedIp = $null
        $looksLikeIp = ($tokens.Count -ge 2) -and (
            ($tokens[0] -match '^\d{1,3}(?:\.\d{1,3}){3}$') -or
            ($tokens[0] -match ':')
        ) -and [System.Net.IPAddress]::TryParse($tokens[0], [ref]$parsedIp)

        if (-not $looksLikeIp) {
            $updated.Add($line)
            continue
        }

        $aliases = @($tokens[1..($tokens.Count - 1)])
        $hasExactMatch = @($aliases | Where-Object { $_ -ieq $HostName }).Count -gt 0
        if (-not $hasExactMatch) {
            $updated.Add($line)
            continue
        }

        $remaining = @($aliases | Where-Object { $_ -ine $HostName })
        if ($remaining.Count -gt 0) {
            $keptLine = "$($tokens[0])`t$($remaining -join ' ')"
            if (-not [string]::IsNullOrWhiteSpace($trailingComment)) {
                $keptLine = "$keptLine $trailingComment"
            }
            $updated.Add($keptLine)
        }

        if (-not $replaced) {
            $updated.Add($newLine)
            $replaced = $true
        }
    }

    if (-not $replaced) {
        $updated.Add($newLine)
    }

    return @($updated)
}
