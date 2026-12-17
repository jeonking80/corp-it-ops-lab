<#
.SYNOPSIS
    Phase 2 Hyper-V 가상 스위치(WAN/VLAN Trunk) 및 8대 VM 일괄 프로비저닝 스크립트

.DESCRIPTION
    WO-04(P2-01) 및 topology.md 명세에 따라 Phase 2 가상 스위치(CORP-WAN-NAT, CORP-LAB-TRUNK)와
    8대 VM을 멱등하게 생성합니다(총 메모리 27GB / 48GB 호스트 동시 기동 기준).
    - CORP-FW-01(OPNsense): Gen 2, Secure Boot Off, WAN + LAN 802.1Q Trunk(10,20,25,30,40,50,60)
    - CORP-MGMT-DOCKER(Ubuntu): MicrosoftUEFICertificateAuthority Secure Boot 템플릿 적용
    - CORP-PC-001(Windows 11 Pro): 가상 TPM 2.0 + Secure Boot 활성화
    - Phase 1에서 이미 생성한 CORP-FS-01/CORP-PC-001을 재사용하려면 -ReconfigureExistingNetwork를 지정하세요.

.PARAMETER StorageRoot
    VHDX 및 VM 구성 파일을 저장할 SSD 루트 경로입니다 (예: E:\HyperV\corp-it-ops-lab). C:는 기본 금지됩니다.

.PARAMETER Stage
    생성할 단계 필터입니다 (M2, M3, M4, All). 기본값은 All입니다.

.PARAMETER VmNames
    특정 VM 이름만 선택 생성할 때 지정합니다(예: CORP-FW-01, CORP-TEST-LNX).

.PARAMETER WanSwitchMode
    WAN 스위치 유형입니다. InternalNat(기본, 192.168.150.0/24) 또는 External(물리 NIC 브리지).

.PARAMETER ExternalNetAdapterName
    -WanSwitchMode External 사용 시 연결할 호스트 물리 어댑터 이름입니다(Get-NetAdapter 확인).

.PARAMETER WanSwitchName
    WAN 가상 스위치 이름입니다. 기본값은 CORP-WAN-NAT입니다.

.PARAMETER WanGatewayIp
    InternalNat 모드 시 WAN 스위치 게이트웨이 IP입니다. 기본값은 192.168.150.1입니다.

.PARAMETER WanNatSubnet
    InternalNat 모드 시 WinNAT 서브넷 CIDR입니다. 기본값은 192.168.150.0/24입니다.

.PARAMETER TrunkSwitchName
    내부 VLAN 802.1Q 트렁크 스위치 이름입니다. 기본값은 CORP-LAB-TRUNK입니다.

.PARAMETER OpnsenseIsoPath
    CORP-FW-01에 마운트할 OPNsense ISO 경로입니다(선택).

.PARAMETER WindowsServerIsoPath
    CORP-DC-01, CORP-FS-01, CORP-DB-01, CORP-BK-01에 마운트할 Windows Server ISO 경로입니다(선택).

.PARAMETER WindowsClientIsoPath
    CORP-PC-001에 마운트할 Windows 11 Pro ISO 경로입니다(선택).

.PARAMETER UbuntuServerIsoPath
    CORP-MGMT-DOCKER에 마운트할 Ubuntu Server ISO 경로입니다(선택).

.PARAMETER TestLinuxIsoPath
    CORP-TEST-LNX에 마운트할 경량 Linux(Alpine/Ubuntu) ISO 경로입니다(선택).

.PARAMETER ReplaceExistingNat
    기존 Phase 1(10.10.30.0/24) 등 다른 대역 WinNAT 규칙을 제거하고 WAN WinNAT으로 교체합니다.

.PARAMETER ReconfigureExistingNetwork
    이미 존재하는 VM(예: Phase 1의 CORP-FS-01/CORP-PC-001)의 스위치와 VLAN Access/Trunk 설정을 Phase 2 토폴로지로 전환합니다.

.PARAMETER AllowSystemDrive
    권장하지 않으나 테스트 목적으로 C: 드라이브 경로를 허용합니다.

.PARAMETER SkipIsoCheck
    ISO 파일 존재 여부 사전 검사를 건너뜁니다.

.PARAMETER LogDir
    프로비저닝 결과 JSON 로그 디렉터리입니다. 기본값은 <StorageRoot>\logs입니다.

.EXAMPLE
    .\phase2-full\scripts\provision_hyperv_phase2.ps1 `
      -StorageRoot "E:\HyperV\corp-it-ops-lab" `
      -Stage M2 `
      -OpnsenseIsoPath "E:\ISO\OPNsense-dvd-amd64.iso" `
      -TestLinuxIsoPath "E:\ISO\alpine-virt.iso" `
      -ReplaceExistingNat -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [string]$StorageRoot = '',

    [Parameter()]
    [ValidateSet('M2', 'M3', 'M4', 'All')]
    [string]$Stage = 'All',

    [Parameter()]
    [string[]]$VmNames = @(),

    [Parameter()]
    [ValidateSet('InternalNat', 'External')]
    [string]$WanSwitchMode = 'InternalNat',

    [Parameter()]
    [string]$ExternalNetAdapterName = '',

    [Parameter()]
    [string]$WanSwitchName = 'CORP-WAN-NAT',

    [Parameter()]
    [string]$WanGatewayIp = '192.168.150.1',

    [Parameter()]
    [string]$WanNatSubnet = '192.168.150.0/24',

    [Parameter()]
    [string]$TrunkSwitchName = 'CORP-LAB-TRUNK',

    [Parameter()]
    [string]$OpnsenseIsoPath = '',

    [Parameter()]
    [string]$WindowsServerIsoPath = '',

    [Parameter()]
    [string]$WindowsClientIsoPath = '',

    [Parameter()]
    [string]$UbuntuServerIsoPath = '',

    [Parameter()]
    [string]$TestLinuxIsoPath = '',

    [Parameter()]
    [switch]$ReplaceExistingNat,

    [Parameter()]
    [switch]$ReconfigureExistingNetwork,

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

function Get-Phase2VmSpec {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()]
        [ValidateSet('M2', 'M3', 'M4', 'All')]
        [string]$Stage = 'All',

        [Parameter()]
        [string[]]$VmNames = @(),

        [Parameter()]
        [string]$WanSwitchName = 'CORP-WAN-NAT',

        [Parameter()]
        [string]$TrunkSwitchName = 'CORP-LAB-TRUNK',

        [Parameter()]
        [string]$OpnsenseIsoPath = '',

        [Parameter()]
        [string]$WindowsServerIsoPath = '',

        [Parameter()]
        [string]$WindowsClientIsoPath = '',

        [Parameter()]
        [string]$UbuntuServerIsoPath = '',

        [Parameter()]
        [string]$TestLinuxIsoPath = ''
    )

    $allSpecs = @(
        [PSCustomObject]@{
            VmName                 = 'CORP-FW-01'
            Stage                  = 'M2'
            Role                   = 'OPNsense Firewall / WireGuard Gateway'
            ProcessorCount         = 2
            MemoryStartupBytes     = 2GB
            MemoryGB               = 2
            OsDiskSizeBytes        = 20GB
            OsDiskGB               = 20
            DataDiskSizeBytes      = 0
            DataDiskGB             = 0
            PrimarySwitchName      = $WanSwitchName
            PrimaryAdapterName     = 'WAN'
            SecondarySwitchName    = $TrunkSwitchName
            SecondaryAdapterName   = 'LAN'
            AccessVlanId           = 0
            TrunkAllowedVlanIdList = '10,20,25,30,40,50,60'
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'Off'
            SecureBootTemplate     = ''
            EnableTpm              = $false
            DomainJoined           = $false
            IsoPath                = $OpnsenseIsoPath
        }
        [PSCustomObject]@{
            VmName                 = 'CORP-TEST-LNX'
            Stage                  = 'M2'
            Role                   = 'Lightweight Linux VLAN Switchable Test VM / OPC UA 4840'
            ProcessorCount         = 1
            MemoryStartupBytes     = 1GB
            MemoryGB               = 1
            OsDiskSizeBytes        = 16GB
            OsDiskGB               = 16
            DataDiskSizeBytes      = 0
            DataDiskGB             = 0
            PrimarySwitchName      = $TrunkSwitchName
            PrimaryAdapterName     = 'LAN'
            SecondarySwitchName    = ''
            SecondaryAdapterName   = ''
            AccessVlanId           = 40
            TrunkAllowedVlanIdList = ''
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'Off'
            SecureBootTemplate     = ''
            EnableTpm              = $false
            DomainJoined           = $false
            IsoPath                = $TestLinuxIsoPath
        }
        [PSCustomObject]@{
            VmName                 = 'CORP-DC-01'
            Stage                  = 'M3'
            Role                   = 'AD DS / DNS / NTP Domain Controller (corp.internal)'
            ProcessorCount         = 2
            MemoryStartupBytes     = 4GB
            MemoryGB               = 4
            OsDiskSizeBytes        = 60GB
            OsDiskGB               = 60
            DataDiskSizeBytes      = 0
            DataDiskGB             = 0
            PrimarySwitchName      = $TrunkSwitchName
            PrimaryAdapterName     = 'LAN'
            SecondarySwitchName    = ''
            SecondaryAdapterName   = ''
            AccessVlanId           = 20
            TrunkAllowedVlanIdList = ''
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'On'
            SecureBootTemplate     = ''
            EnableTpm              = $false
            DomainJoined           = $true
            IsoPath                = $WindowsServerIsoPath
        }
        [PSCustomObject]@{
            VmName                 = 'CORP-FS-01'
            Stage                  = 'M3'
            Role                   = 'File Server (7-Share RBAC + HR_Finance SACL)'
            ProcessorCount         = 2
            MemoryStartupBytes     = 4GB
            MemoryGB               = 4
            OsDiskSizeBytes        = 60GB
            OsDiskGB               = 60
            DataDiskSizeBytes      = 40GB
            DataDiskGB             = 40
            PrimarySwitchName      = $TrunkSwitchName
            PrimaryAdapterName     = 'LAN'
            SecondarySwitchName    = ''
            SecondaryAdapterName   = ''
            AccessVlanId           = 20
            TrunkAllowedVlanIdList = ''
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'On'
            SecureBootTemplate     = ''
            EnableTpm              = $false
            DomainJoined           = $true
            IsoPath                = $WindowsServerIsoPath
        }
        [PSCustomObject]@{
            VmName                 = 'CORP-DB-01'
            Stage                  = 'M3'
            Role                   = 'SQL Server 2022 Dev (QC_Trace_Lab)'
            ProcessorCount         = 2
            MemoryStartupBytes     = 6GB
            MemoryGB               = 6
            OsDiskSizeBytes        = 60GB
            OsDiskGB               = 60
            DataDiskSizeBytes      = 40GB
            DataDiskGB             = 40
            PrimarySwitchName      = $TrunkSwitchName
            PrimaryAdapterName     = 'LAN'
            SecondarySwitchName    = ''
            SecondaryAdapterName   = ''
            AccessVlanId           = 25
            TrunkAllowedVlanIdList = ''
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'On'
            SecureBootTemplate     = ''
            EnableTpm              = $false
            DomainJoined           = $true
            IsoPath                = $WindowsServerIsoPath
        }
        [PSCustomObject]@{
            VmName                 = 'CORP-PC-001'
            Stage                  = 'M3'
            Role                   = 'HQ Workstation (Windows 11 Pro + vTPM 2.0)'
            ProcessorCount         = 2
            MemoryStartupBytes     = 4GB
            MemoryGB               = 4
            OsDiskSizeBytes        = 60GB
            OsDiskGB               = 60
            DataDiskSizeBytes      = 0
            DataDiskGB             = 0
            PrimarySwitchName      = $TrunkSwitchName
            PrimaryAdapterName     = 'LAN'
            SecondarySwitchName    = ''
            SecondaryAdapterName   = ''
            AccessVlanId           = 30
            TrunkAllowedVlanIdList = ''
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'On'
            SecureBootTemplate     = ''
            EnableTpm              = $true
            DomainJoined           = $true
            IsoPath                = $WindowsClientIsoPath
        }
        [PSCustomObject]@{
            VmName                 = 'CORP-BK-01'
            Stage                  = 'M4'
            Role                   = 'Isolated Pull Backup Server (Non-Domain Joined)'
            ProcessorCount         = 2
            MemoryStartupBytes     = 4GB
            MemoryGB               = 4
            OsDiskSizeBytes        = 60GB
            OsDiskGB               = 60
            DataDiskSizeBytes      = 60GB
            DataDiskGB             = 60
            PrimarySwitchName      = $TrunkSwitchName
            PrimaryAdapterName     = 'LAN'
            SecondarySwitchName    = ''
            SecondaryAdapterName   = ''
            AccessVlanId           = 10
            TrunkAllowedVlanIdList = ''
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'On'
            SecureBootTemplate     = ''
            EnableTpm              = $false
            DomainJoined           = $false
            IsoPath                = $WindowsServerIsoPath
        }
        [PSCustomObject]@{
            VmName                 = 'CORP-MGMT-DOCKER'
            Stage                  = 'M4'
            Role                   = 'Ubuntu Docker Host (Uptime Kuma)'
            ProcessorCount         = 2
            MemoryStartupBytes     = 2GB
            MemoryGB               = 2
            OsDiskSizeBytes        = 40GB
            OsDiskGB               = 40
            DataDiskSizeBytes      = 0
            DataDiskGB             = 0
            PrimarySwitchName      = $TrunkSwitchName
            PrimaryAdapterName     = 'LAN'
            SecondarySwitchName    = ''
            SecondaryAdapterName   = ''
            AccessVlanId           = 10
            TrunkAllowedVlanIdList = ''
            TrunkNativeVlanId      = 1
            TrunkAdapterName       = 'LAN'
            SecureBoot             = 'On'
            SecureBootTemplate     = 'MicrosoftUEFICertificateAuthority'
            EnableTpm              = $false
            DomainJoined           = $false
            IsoPath                = $UbuntuServerIsoPath
        }
    )

    $validNames = @($allSpecs | ForEach-Object { $_.VmName })
    if ($VmNames -and $VmNames.Count -gt 0) {
        foreach ($requested in $VmNames) {
            if ($validNames -notcontains $requested) {
                throw "Unknown Phase 2 VM name: '$requested'. Valid names: $($validNames -join ', ')"
            }
        }
    }

    $selected = $allSpecs
    if ($Stage -ne 'All') {
        $selected = @($selected | Where-Object { $_.Stage -eq $Stage })
    }
    if ($VmNames -and $VmNames.Count -gt 0) {
        $selected = @($selected | Where-Object { $VmNames -contains $_.VmName })
    }

    return @($selected)
}

function Invoke-Phase2HyperVProvision {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$StorageRoot,

        [Parameter()]
        [ValidateSet('M2', 'M3', 'M4', 'All')]
        [string]$Stage = 'All',

        [Parameter()]
        [string[]]$VmNames = @(),

        [Parameter()]
        [ValidateSet('InternalNat', 'External')]
        [string]$WanSwitchMode = 'InternalNat',

        [Parameter()]
        [string]$ExternalNetAdapterName = '',

        [Parameter()]
        [string]$WanSwitchName = 'CORP-WAN-NAT',

        [Parameter()]
        [string]$WanGatewayIp = '192.168.150.1',

        [Parameter()]
        [string]$WanNatSubnet = '192.168.150.0/24',

        [Parameter()]
        [string]$TrunkSwitchName = 'CORP-LAB-TRUNK',

        [Parameter()]
        [string]$OpnsenseIsoPath = '',

        [Parameter()]
        [string]$WindowsServerIsoPath = '',

        [Parameter()]
        [string]$WindowsClientIsoPath = '',

        [Parameter()]
        [string]$UbuntuServerIsoPath = '',

        [Parameter()]
        [string]$TestLinuxIsoPath = '',

        [Parameter()]
        [switch]$ReplaceExistingNat,

        [Parameter()]
        [switch]$ReconfigureExistingNetwork,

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

    $specs = @(Get-Phase2VmSpec `
        -Stage $Stage `
        -VmNames $VmNames `
        -WanSwitchName $WanSwitchName `
        -TrunkSwitchName $TrunkSwitchName `
        -OpnsenseIsoPath $OpnsenseIsoPath `
        -WindowsServerIsoPath $WindowsServerIsoPath `
        -WindowsClientIsoPath $WindowsClientIsoPath `
        -UbuntuServerIsoPath $UbuntuServerIsoPath `
        -TestLinuxIsoPath $TestLinuxIsoPath)

    if (-not $SkipIsoCheck) {
        foreach ($spec in $specs) {
            if (-not [string]::IsNullOrWhiteSpace($spec.IsoPath) -and -not (Test-LabPath -Path $spec.IsoPath)) {
                throw "ISO file not found for VM '$($spec.VmName)': $($spec.IsoPath)"
            }
        }
    }

    $wanResult = if ($WanSwitchMode -eq 'External') {
        Initialize-LabExternalSwitch -SwitchName $WanSwitchName -NetAdapterName $ExternalNetAdapterName
    }
    else {
        Initialize-LabNatSwitch `
            -SwitchName $WanSwitchName `
            -GatewayIp $WanGatewayIp `
            -PrefixLength 24 `
            -NatName $WanSwitchName `
            -NatSubnet $WanNatSubnet `
            -ReplaceExistingNat:$ReplaceExistingNat
    }

    $trunkResult = Initialize-LabInternalSwitch -SwitchName $TrunkSwitchName

    $vmResults = New-Object System.Collections.Generic.List[object]
    $totalMemoryGb = 0
    foreach ($spec in $specs) {
        $totalMemoryGb += [int]$spec.MemoryGB
        $vmRes = Initialize-LabVm `
            -VmName $spec.VmName `
            -StorageRoot $normalizedRoot `
            -ProcessorCount $spec.ProcessorCount `
            -MemoryStartupBytes $spec.MemoryStartupBytes `
            -OsDiskSizeBytes $spec.OsDiskSizeBytes `
            -DataDiskSizeBytes $spec.DataDiskSizeBytes `
            -PrimarySwitchName $spec.PrimarySwitchName `
            -PrimaryAdapterName $spec.PrimaryAdapterName `
            -SecondarySwitchName $spec.SecondarySwitchName `
            -SecondaryAdapterName $spec.SecondaryAdapterName `
            -SecureBoot $spec.SecureBoot `
            -SecureBootTemplate $spec.SecureBootTemplate `
            -EnableTpm:$spec.EnableTpm `
            -AccessVlanId $spec.AccessVlanId `
            -TrunkAllowedVlanIdList $spec.TrunkAllowedVlanIdList `
            -TrunkNativeVlanId $spec.TrunkNativeVlanId `
            -TrunkAdapterName $spec.TrunkAdapterName `
            -IsoPath $spec.IsoPath `
            -SkipIsoCheck:$SkipIsoCheck `
            -ReconfigureExistingNetwork:$ReconfigureExistingNetwork
        $vmResults.Add($vmRes)

        $vlanDesc = if ($spec.AccessVlanId -gt 0) { "VLAN $($spec.AccessVlanId)" } else { "Trunk $($spec.TrunkAllowedVlanIdList)" }
        Write-Information -MessageData "[$($vmRes.Status)] $($spec.VmName) (Stage=$($spec.Stage), $vlanDesc, RAM=$($spec.MemoryGB)GB)" -InformationAction Continue
    }

    $effectiveLogDir = if ([string]::IsNullOrWhiteSpace($LogDir)) {
        Join-LabChildPath -Parent $normalizedRoot -Child 'logs'
    }
    else {
        $LogDir
    }
    $logFile = Join-LabChildPath -Parent $effectiveLogDir -Child ("hyperv_phase2_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))

    $report = [PSCustomObject]@{
        timestamp     = (Get-Date).ToString('o')
        phase         = 'phase2-full'
        stage         = $Stage
        storageRoot   = $normalizedRoot
        driveLetter   = $pathCheck.DriveLetter
        totalMemoryGB = $totalMemoryGb
        wanSwitch     = $wanResult
        trunkSwitch   = $trunkResult
        vms           = $vmResults.ToArray()
        logPath       = $logFile
    }

    if ($PSCmdlet.ShouldProcess($logFile, 'Write Phase 2 Hyper-V provisioning JSON report')) {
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

        $result = Invoke-Phase2HyperVProvision `
            -StorageRoot $StorageRoot `
            -Stage $Stage `
            -VmNames $VmNames `
            -WanSwitchMode $WanSwitchMode `
            -ExternalNetAdapterName $ExternalNetAdapterName `
            -WanSwitchName $WanSwitchName `
            -WanGatewayIp $WanGatewayIp `
            -WanNatSubnet $WanNatSubnet `
            -TrunkSwitchName $TrunkSwitchName `
            -OpnsenseIsoPath $OpnsenseIsoPath `
            -WindowsServerIsoPath $WindowsServerIsoPath `
            -WindowsClientIsoPath $WindowsClientIsoPath `
            -UbuntuServerIsoPath $UbuntuServerIsoPath `
            -TestLinuxIsoPath $TestLinuxIsoPath `
            -ReplaceExistingNat:$ReplaceExistingNat `
            -ReconfigureExistingNetwork:$ReconfigureExistingNetwork `
            -AllowSystemDrive:$AllowSystemDrive `
            -SkipIsoCheck:$SkipIsoCheck `
            -LogDir $LogDir

        Write-Information -MessageData '' -InformationAction Continue
        Write-Information -MessageData '[NEXT STEPS — WO-04 ~ WO-06]' -InformationAction Continue
        Write-Information -MessageData "선택된 VM 총 메모리 할당량: $($result.totalMemoryGB)GB / 48GB" -InformationAction Continue
        Write-Information -MessageData '1. CORP-FW-01(OPNsense) 부팅 → VLAN 7개(10,20,25,30,40,50,60), 방화벽 규칙, WireGuard 설정(WO-04).' -InformationAction Continue
        Write-Information -MessageData '2. CORP-TEST-LNX VLAN 전환 테스트: .\tools\manage_lab_hyperv.ps1 -Action SwitchVlan -VmName CORP-TEST-LNX -VlanId 60' -InformationAction Continue
        Write-Information -MessageData '3. 단계별 체크포인트 생성: .\tools\manage_lab_hyperv.ps1 -Action CreateCheckpoint -Phase Phase2 -SnapshotSuffix M3_ready' -InformationAction Continue
        Write-Information -MessageData "Log saved (unless -WhatIf): $($result.logPath)" -InformationAction Continue
        exit 0
    }
    catch {
        Write-Error -Message "Phase 2 Hyper-V provisioning failed: $($_.Exception.Message)"
        exit 1
    }
}
