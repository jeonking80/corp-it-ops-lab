<#
.SYNOPSIS
    Phase 1 MVP Hyper-V 호스트 스위치 및 VM(CORP-FS-01, CORP-PC-001) 자동 생성 스크립트

.DESCRIPTION
    WO-01(P1-01) 명세에 따라 Phase 1 전용 Hyper-V Internal NAT 스위치(CORP-P1-NAT, 10.10.30.0/24)와
    VM 2대(CORP-FS-01, CORP-PC-001)를 멱등하게 생성합니다.
    - 저장소 루트는 C: 드라이브를 차단하고 SSD D:\ 또는 E:\ 하위 경로만 허용합니다(-AllowSystemDrive로 재정의 가능).
    - CORP-PC-001(Windows 11 Pro)은 Secure Boot + 가상 TPM 2.0을 자동 활성화합니다.
    - 실제 Hyper-V 변경 전에 -WhatIf로 실행 계획을 미리 확인할 수 있습니다.

.PARAMETER StorageRoot
    VHDX 및 VM 구성 파일을 저장할 루트 경로입니다 (예: D:\HyperV\corp-it-ops-lab). C: 드라이브는 기본 금지됩니다.

.PARAMETER ServerIsoPath
    CORP-FS-01에 마운트할 Windows Server 2022/2025 평가판 ISO 경로입니다(선택).

.PARAMETER ClientIsoPath
    CORP-PC-001에 마운트할 Windows 11 Pro ISO 경로입니다(선택).

.PARAMETER SwitchName
    Phase 1 내부 NAT 가상 스위치 및 NetNat 이름입니다. 기본값은 CORP-P1-NAT입니다.

.PARAMETER GatewayIp
    호스트 vEthernet 어댑터 게이트웨이 IP입니다. 기본값은 10.10.30.1입니다.

.PARAMETER NatSubnet
    WinNAT 내부 서브넷 CIDR입니다. 기본값은 10.10.30.0/24입니다.

.PARAMETER ReplaceExistingNat
    기존 다른 대역의 WinNAT 규칙이 존재할 경우 제거하고 교체합니다.

.PARAMETER AllowSystemDrive
    권장하지 않으나 테스트 목적으로 C: 드라이브 경로를 명시적으로 허용합니다.

.PARAMETER SkipIsoCheck
    ISO 파일 실재 여부 사전 검사를 건너뜁니다.

.PARAMETER LogDir
    프로비저닝 결과 JSON 요약 로그 저장 폴더입니다. 기본값은 <StorageRoot>\logs입니다.

.EXAMPLE
    .\phase1-mvp\scripts\provision_hyperv_phase1.ps1 `
      -StorageRoot "E:\HyperV\corp-it-ops-lab" `
      -ServerIsoPath "E:\ISO\WinServer2022.iso" `
      -ClientIsoPath "E:\ISO\Win11Pro.iso" -WhatIf

.EXAMPLE
    .\phase1-mvp\scripts\provision_hyperv_phase1.ps1 `
      -StorageRoot "E:\HyperV\corp-it-ops-lab" `
      -ServerIsoPath "E:\ISO\WinServer2022.iso" `
      -ClientIsoPath "E:\ISO\Win11Pro.iso"
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [string]$StorageRoot = '',

    [Parameter()]
    [string]$ServerIsoPath = '',

    [Parameter()]
    [string]$ClientIsoPath = '',

    [Parameter()]
    [string]$SwitchName = 'CORP-P1-NAT',

    [Parameter()]
    [string]$GatewayIp = '10.10.30.1',

    [Parameter()]
    [string]$NatSubnet = '10.10.30.0/24',

    [Parameter()]
    [switch]$ReplaceExistingNat,

    [Parameter()]
    [switch]$AllowSystemDrive,

    [Parameter()]
    [switch]$SkipIsoCheck,

    [Parameter()]
    [string]$LogDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:HyperVCommonPath = Join-Path -Path (Join-Path -Path $script:RepoRoot -ChildPath 'tools') -ChildPath 'hyperv_common.ps1'
. $script:HyperVCommonPath

function Get-Phase1VmSpec {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()]
        [string]$SwitchName = 'CORP-P1-NAT',

        [Parameter()]
        [string]$ServerIsoPath = '',

        [Parameter()]
        [string]$ClientIsoPath = ''
    )

    return @(
        [PSCustomObject]@{
            VmName             = 'CORP-FS-01'
            Role               = 'Phase 1 File Server (Windows Server 2022/2025 Eval)'
            ProcessorCount     = 2
            MemoryStartupBytes = 4GB
            MemoryGB           = 4
            OsDiskSizeBytes    = 60GB
            OsDiskGB           = 60
            DataDiskSizeBytes  = 40GB
            DataDiskGB         = 40
            PrimarySwitchName  = $SwitchName
            PrimaryAdapterName = 'LAN'
            SecureBoot         = 'On'
            SecureBootTemplate = ''
            EnableTpm          = $false
            IsoPath            = $ServerIsoPath
        }
        [PSCustomObject]@{
            VmName             = 'CORP-PC-001'
            Role               = 'Phase 1 Client PC (Windows 11 Pro + vTPM 2.0)'
            ProcessorCount     = 2
            MemoryStartupBytes = 4GB
            MemoryGB           = 4
            OsDiskSizeBytes    = 60GB
            OsDiskGB           = 60
            DataDiskSizeBytes  = 0
            DataDiskGB         = 0
            PrimarySwitchName  = $SwitchName
            PrimaryAdapterName = 'LAN'
            SecureBoot         = 'On'
            SecureBootTemplate = ''
            EnableTpm          = $true
            IsoPath            = $ClientIsoPath
        }
    )
}

function Invoke-Phase1HyperVProvision {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$StorageRoot,

        [Parameter()]
        [string]$ServerIsoPath = '',

        [Parameter()]
        [string]$ClientIsoPath = '',

        [Parameter()]
        [string]$SwitchName = 'CORP-P1-NAT',

        [Parameter()]
        [string]$GatewayIp = '10.10.30.1',

        [Parameter()]
        [string]$NatSubnet = '10.10.30.0/24',

        [Parameter()]
        [switch]$ReplaceExistingNat,

        [Parameter()]
        [switch]$AllowSystemDrive,

        [Parameter()]
        [switch]$SkipIsoCheck,

        [Parameter()]
        [string]$LogDir = ''
    )

    $pathCheck = Test-LabStoragePath -Path $StorageRoot -AllowSystemDrive:$AllowSystemDrive
    if (-not $pathCheck.IsValid) {
        throw $pathCheck.Reason
    }
    $normalizedRoot = $pathCheck.NormalizedPath

    $mediaWarning = Get-LabDriveMediaWarning -DriveLetter $pathCheck.DriveLetter
    if (-not [string]::IsNullOrWhiteSpace($mediaWarning)) {
        Write-Warning $mediaWarning
    }

    $specs = @(Get-Phase1VmSpec -SwitchName $SwitchName -ServerIsoPath $ServerIsoPath -ClientIsoPath $ClientIsoPath)
    if (-not $SkipIsoCheck) {
        foreach ($spec in $specs) {
            if (-not [string]::IsNullOrWhiteSpace($spec.IsoPath) -and -not (Test-LabPath -Path $spec.IsoPath)) {
                throw "ISO file not found for VM '$($spec.VmName)': $($spec.IsoPath)"
            }
        }
    }

    $networkResult = Initialize-LabNatSwitch `
        -SwitchName $SwitchName `
        -GatewayIp $GatewayIp `
        -PrefixLength 24 `
        -NatName $SwitchName `
        -NatSubnet $NatSubnet `
        -ReplaceExistingNat:$ReplaceExistingNat

    $vmResults = New-Object System.Collections.Generic.List[object]
    foreach ($spec in $specs) {
        $vmRes = Initialize-LabVm `
            -VmName $spec.VmName `
            -StorageRoot $normalizedRoot `
            -ProcessorCount $spec.ProcessorCount `
            -MemoryStartupBytes $spec.MemoryStartupBytes `
            -OsDiskSizeBytes $spec.OsDiskSizeBytes `
            -DataDiskSizeBytes $spec.DataDiskSizeBytes `
            -PrimarySwitchName $spec.PrimarySwitchName `
            -PrimaryAdapterName $spec.PrimaryAdapterName `
            -SecureBoot $spec.SecureBoot `
            -SecureBootTemplate $spec.SecureBootTemplate `
            -EnableTpm:$spec.EnableTpm `
            -IsoPath $spec.IsoPath `
            -SkipIsoCheck:$SkipIsoCheck
        $vmResults.Add($vmRes)
        Write-Information -MessageData "[$($vmRes.Status)] $($spec.VmName) (Switch=$($spec.PrimarySwitchName), vTPM=$($spec.EnableTpm))" -InformationAction Continue
    }

    $effectiveLogDir = if ([string]::IsNullOrWhiteSpace($LogDir)) {
        Join-LabChildPath -Parent $normalizedRoot -Child 'logs'
    }
    else {
        $LogDir
    }
    $logFile = Join-LabChildPath -Parent $effectiveLogDir -Child ("hyperv_phase1_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))

    $report = [PSCustomObject]@{
        timestamp   = (Get-Date).ToString('o')
        phase       = 'phase1-mvp'
        storageRoot = $normalizedRoot
        driveLetter = $pathCheck.DriveLetter
        network     = $networkResult
        vms         = $vmResults.ToArray()
        logPath     = $logFile
    }

    if ($PSCmdlet.ShouldProcess($logFile, 'Write Phase 1 Hyper-V provisioning JSON report')) {
        if (-not (Test-Path -LiteralPath $effectiveLogDir)) {
            New-Item -ItemType Directory -Path $effectiveLogDir -Force | Out-Null
        }
        $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $logFile -Encoding UTF8
    }

    return $report
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([string]::IsNullOrWhiteSpace($StorageRoot)) {
            throw "StorageRoot parameter is required (e.g. -StorageRoot 'E:\HyperV\corp-it-ops-lab')."
        }

        $prereq = Test-HyperVHostPrerequisite
        if (-not $prereq.Ready) {
            throw ($prereq.Messages -join ' ')
        }

        $result = Invoke-Phase1HyperVProvision `
            -StorageRoot $StorageRoot `
            -ServerIsoPath $ServerIsoPath `
            -ClientIsoPath $ClientIsoPath `
            -SwitchName $SwitchName `
            -GatewayIp $GatewayIp `
            -NatSubnet $NatSubnet `
            -ReplaceExistingNat:$ReplaceExistingNat `
            -AllowSystemDrive:$AllowSystemDrive `
            -SkipIsoCheck:$SkipIsoCheck `
            -LogDir $LogDir

        Write-Information -MessageData '' -InformationAction Continue
        Write-Information -MessageData '[NEXT STEPS — WO-01]' -InformationAction Continue
        Write-Information -MessageData '1. Hyper-V 관리자에서 CORP-FS-01, CORP-PC-001 시작 후 OS 설치(Server 평가판 만료일 기록).' -InformationAction Continue
        Write-Information -MessageData '2. 고정 IP 설정: CORP-FS-01 = 10.10.30.20/24 (GW 10.10.30.1), CORP-PC-001 = 10.10.30.101/24 (GW 10.10.30.1).' -InformationAction Continue
        Write-Information -MessageData '3. CORP-FS-01 데이터 디스크(40GB) D: 드라이브(NTFS) 초기화 및 포맷.' -InformationAction Continue
        Write-Information -MessageData '4. 기본 설정 후 체크포인트 생성: .\tools\manage_lab_hyperv.ps1 -Action CreateCheckpoint -Phase Phase1 -SnapshotSuffix P1_clean' -InformationAction Continue
        Write-Information -MessageData "Log saved (unless -WhatIf): $($result.logPath)" -InformationAction Continue
        exit 0
    }
    catch {
        Write-Error -Message "Phase 1 Hyper-V provisioning failed: $($_.Exception.Message)"
        exit 1
    }
}
