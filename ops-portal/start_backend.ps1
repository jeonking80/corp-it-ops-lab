<#
.SYNOPSIS
    Starts the CORP IT Ops Portal FastAPI backend on the Windows 11 Hyper-V host.

.DESCRIPTION
    Creates an ephemeral DPAPI credential folder for Hyper-V PowerShell Direct (dom, srv, svc, user),
    bootstraps a Python virtual environment under ops-portal/backend/.venv if needed, launches
    uvicorn app.main:app on 127.0.0.1:8787, and removes temporary credential files on exit.

.PARAMETER Mode
    Backend execution mode: 'Live' (controls Hyper-V VMs) or 'Replay' (reads committed evidence only).

.PARAMETER Port
    Local TCP port for FastAPI/Uvicorn. Defaults to 8787.

.PARAMETER SkipCredPrompt
    Skip credential prompts when running in Replay mode.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('Live', 'Replay')]
    [string]$Mode = 'Live',

    [Parameter()]
    [ValidateRange(1024, 65535)]
    [int]$Port = 8787,

    [Parameter()]
    [switch]$SkipCredPrompt,

    [Parameter()]
    [PSCredential]$DomCred,

    [Parameter()]
    [PSCredential]$SrvCred,

    [Parameter()]
    [PSCredential]$SvcCred,

    [Parameter()]
    [PSCredential]$UserCred
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$portalRoot = $PSScriptRoot
$backendDir = Join-Path $portalRoot 'backend'
$reqFile = Join-Path $backendDir 'requirements.txt'
$venvDir = Join-Path $backendDir '.venv'
$pythonExe = Join-Path $venvDir 'Scripts\python.exe'

$credDir = Join-Path $env:TEMP ("corp-ops-portal-creds-" + $PID)

try {
    if ($Mode -eq 'Live' -and (-not $SkipCredPrompt)) {
        New-Item -ItemType Directory -Path $credDir -Force | Out-Null
        if ($null -eq $SrvCred) {
            $SrvCred = Get-Credential -UserName 'Administrator' -Message 'CORP-BK-01 / Server Local Administrator'
        }
        if ($null -eq $DomCred) {
            $DomCred = Get-Credential -UserName 'CORP\Administrator' -Message 'CORP\Administrator Domain Admin'
        }
        if ($null -eq $SvcCred) {
            $SvcCred = Get-Credential -UserName 'CORP\svc_backup' -Message 'CORP\svc_backup Pull Service Account'
        }
        if ($null -eq $UserCred) {
            $UserCred = Get-Credential -UserName 'CORP\prod01' -Message 'CORP\prod01 Test Domain User'
        }

        $SrvCred | Export-Clixml -LiteralPath (Join-Path $credDir 'srv.xml')
        $DomCred | Export-Clixml -LiteralPath (Join-Path $credDir 'dom.xml')
        $SvcCred | Export-Clixml -LiteralPath (Join-Path $credDir 'svc.xml')
        $UserCred | Export-Clixml -LiteralPath (Join-Path $credDir 'user.xml')
        $env:CORP_OPS_CRED_DIR = $credDir
    }
    else {
        Remove-Item Env:\CORP_OPS_CRED_DIR -ErrorAction SilentlyContinue
    }

    if (-not (Test-Path -LiteralPath $pythonExe)) {
        Write-Output "[SETUP] Creating Python virtual environment in $venvDir ..."
        & python -m venv $venvDir
        if ($LASTEXITCODE -ne 0) {
            throw 'Failed to create Python virtual environment.'
        }
    }

    Write-Output '[SETUP] Ensuring backend dependencies are installed...'
    & $pythonExe -m pip install -q -r $reqFile
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to install backend Python dependencies.'
    }

    $env:CORP_OPS_MODE = $Mode.ToLowerInvariant()
    Write-Output "[START] CORP IT Ops Portal API listening on http://127.0.0.1:$Port (Mode=$($env:CORP_OPS_MODE))"
    Write-Output "[INFO] OpenAPI docs: http://127.0.0.1:$Port/docs"

    Push-Location -LiteralPath $backendDir
    try {
        & $pythonExe -m uvicorn app.main:app --host 127.0.0.1 --port $Port
    }
    finally {
        Pop-Location
    }
}
finally {
    Remove-Item Env:\CORP_OPS_CRED_DIR -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $credDir) {
        Remove-Item -LiteralPath $credDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
