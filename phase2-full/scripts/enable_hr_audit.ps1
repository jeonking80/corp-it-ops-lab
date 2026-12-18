<#
.SYNOPSIS
    HR_Finance 기밀 폴더 NTFS SACL 및 Windows 파일 시스템 감사 정책 활성화 스크립트

.DESCRIPTION
    CORP-FS-01에서 File System 감사 하위 범주(GUID {0CCE921D-69AE-11D9-BED3-505054503030})를 활성화하고,
    D:\Shares\HR_Finance 폴더에 ReadData, ChangePermissions, TakeOwnership, Delete 감사 규칙(SACL)을
    멱등하게 설정하여 이벤트 ID 4663 / 4670이 기록되도록 구성합니다.

.PARAMETER TargetPath
    SACL을 적용할 대상 폴더 경로입니다. 기본값은 D:\Shares\HR_Finance입니다.

.PARAMETER AuditPrincipal
    감사 대상 보안 주체입니다. 기본값은 Everyone입니다(SoD 위반 시도 포함 전수 감사).

.PARAMETER LogDir
    감사 구성 증적 JSON을 저장할 디렉터리입니다. 기본값은 phase2-full/evidence/hr_audit입니다.

.EXAMPLE
    .\enable_hr_audit.ps1 -Verbose

.EXAMPLE
    .\enable_hr_audit.ps1 -TargetPath D:\Shares\HR_Finance -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$TargetPath = 'D:\Shares\HR_Finance',
    [string]$AuditPrincipal = 'Everyone',
    [string]$LogDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Enable-FileSystemAuditSubcategory {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param()

    # GUID for "Audit File System" subcategory (locale-independent: works on Korean and English Windows Server)
    $fileSystemSubcategoryGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'
    if ($PSCmdlet.ShouldProcess($fileSystemSubcategoryGuid, 'Enable File System Success and Failure auditing via auditpol')) {
        $prevErrorAction = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $output = & auditpol.exe /set "/subcategory:$fileSystemSubcategoryGuid" /success:enable /failure:enable 2>&1
            $exitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevErrorAction
        }
        if ($exitCode -ne 0) {
            throw "auditpol failed (exit=$exitCode): $($output -join ' ')"
        }
        return ($output -join ' ').Trim()
    }
    return 'WhatIf: auditpol skipped'
}

function Set-FolderAuditSacl {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$FolderPath,

        [string]$Principal = 'Everyone'
    )

    if (-not (Test-Path -LiteralPath $FolderPath)) {
        throw "Target folder not found: $FolderPath"
    }

    $acl = Get-Acl -LiteralPath $FolderPath -Audit
    $auditRights = [System.Security.AccessControl.FileSystemRights]'ReadData, ChangePermissions, TakeOwnership, Delete'
    $inheritFlags = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propFlags = [System.Security.AccessControl.PropagationFlags]::None
    $auditFlags = [System.Security.AccessControl.AuditFlags]'Success, Failure'

    $auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule(
        $Principal,
        $auditRights,
        $inheritFlags,
        $propFlags,
        $auditFlags
    )

    $acl.SetAuditRule($auditRule)

    if ($PSCmdlet.ShouldProcess($FolderPath, "Apply NTFS SACL for '$Principal' ($auditRights / $auditFlags)")) {
        Set-Acl -LiteralPath $FolderPath -AclObject $acl
    }

    $verifiedAcl = Get-Acl -LiteralPath $FolderPath -Audit
    $rules = @($verifiedAcl.GetAuditRules($true, $false, [System.Security.Principal.NTAccount]) | ForEach-Object {
        [PSCustomObject]@{
            identityReference = $_.IdentityReference.Value
            fileSystemRights  = $_.FileSystemRights.ToString()
            auditFlags        = $_.AuditFlags.ToString()
        }
    })

    [PSCustomObject]@{
        targetPath = $FolderPath
        ruleCount  = $rules.Count
        auditRules = $rules
    }
}

function Invoke-HrAuditSetup {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$FolderPath,

        [string]$Principal = 'Everyone',

        [Parameter(Mandatory)]
        [string]$EvidenceDir
    )

    $auditpolResult = Enable-FileSystemAuditSubcategory
    $saclResult = Set-FolderAuditSacl -FolderPath $FolderPath -Principal $Principal

    if (-not (Test-Path -LiteralPath $EvidenceDir)) {
        New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
    }
    $logFile = Join-Path $EvidenceDir ("hr_audit_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
    $report = [PSCustomObject]@{
        timestamp        = (Get-Date).ToString('o')
        serverName       = $env:COMPUTERNAME
        expectedEventIds = @(4663, 4670)
        auditpolOutput   = $auditpolResult
        saclState        = $saclResult
    }
    if ($PSCmdlet.ShouldProcess($logFile, 'Write HR_Finance audit JSON log')) {
        $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $logFile -Encoding UTF8
    }

    [PSCustomObject]@{
        Report  = $report
        LogPath = $logFile
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($LogDir)) {
            $LogDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence/hr_audit'
        }

        $result = Invoke-HrAuditSetup -FolderPath $TargetPath -Principal $AuditPrincipal -EvidenceDir $LogDir
        Write-Information -MessageData "HR_Finance auditing enabled (Event ID 4663/4670). Log: $($result.LogPath)" -InformationAction Continue
        exit 0
    }
    catch {
        Write-Error -Message "Failed to enable HR_Finance SACL auditing: $($_.Exception.Message)"
        exit 1
    }
}
