<#
.SYNOPSIS
    Hyper-V 테스트 VM VLAN 전환, 일괄 체크포인트 생성, 상태 조회 보조 CLI

.DESCRIPTION
    WO-01 ~ WO-06 수행 중 반복적으로 사용하는 Hyper-V 호스트 작업을 자동화합니다.
    - SwitchVlan: CORP-TEST-LNX 등의 Access VLAN ID(10/20/25/30/40/50/60)를 안전하게 전환
    - CreateCheckpoint: 지정 Phase 또는 VM 목록에 <VMName>_<SnapshotSuffix> 일괄 체크포인트 생성
    - Status: Phase 1/2 가상 스위치, VM 상태, 연결 스위치, VLAN, 체크포인트 현황 조회

.PARAMETER Action
    수행할 작업입니다 (SwitchVlan, CreateCheckpoint, Status). 기본값은 Status입니다.

.PARAMETER VmName
    SwitchVlan 대상 VM 이름입니다. 기본값은 CORP-TEST-LNX입니다.

.PARAMETER VlanId
    SwitchVlan 시 설정할 Phase 2 VLAN ID입니다 (10, 20, 25, 30, 40, 50, 60 중 선택).

.PARAMETER Phase
    CreateCheckpoint 또는 Status 대상 단계입니다 (Phase1, Phase2, All). 기본값은 All입니다.

.PARAMETER VmNames
    CreateCheckpoint 시 -Phase 기본 목록 대신 직접 대상 VM 배열을 지정할 수 있습니다.

.PARAMETER SnapshotSuffix
    CreateCheckpoint 시 사용할 접미사입니다 (예: P1_clean, P1_demo_ready, M3_ready, M4_ready).

.EXAMPLE
    .\tools\manage_lab_hyperv.ps1 -Action SwitchVlan -VmName CORP-TEST-LNX -VlanId 60

.EXAMPLE
    .\tools\manage_lab_hyperv.ps1 -Action CreateCheckpoint -Phase Phase1 -SnapshotSuffix P1_clean

.EXAMPLE
    .\tools\manage_lab_hyperv.ps1 -Action CreateCheckpoint -Phase Phase2 -SnapshotSuffix M3_ready

.EXAMPLE
    .\tools\manage_lab_hyperv.ps1 -Action Status -Phase Phase2
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [ValidateSet('SwitchVlan', 'CreateCheckpoint', 'Status')]
    [string]$Action = 'Status',

    [Parameter()]
    [string]$VmName = 'CORP-TEST-LNX',

    [Parameter()]
    [int]$VlanId = 0,

    [Parameter()]
    [ValidateSet('Phase1', 'Phase2', 'All')]
    [string]$Phase = 'All',

    [Parameter()]
    [string[]]$VmNames = @(),

    [Parameter()]
    [string]$SnapshotSuffix = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-LabVlanZoneMap {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    return @{
        10 = 'MGMT'
        20 = 'SRV'
        25 = 'SRV_DB'
        30 = 'HQ_CORP'
        40 = 'YARD_OT'
        50 = 'WH_BONDED'
        60 = 'GUEST_WIFI'
    }
}

function Get-LabDefaultVmName {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter()]
        [ValidateSet('Phase1', 'Phase2', 'All')]
        [string]$Phase = 'All'
    )

    if ($Phase -eq 'Phase1') {
        return @('CORP-FS-01', 'CORP-PC-001')
    }
    return @('CORP-FW-01', 'CORP-DC-01', 'CORP-FS-01', 'CORP-DB-01', 'CORP-PC-001', 'CORP-BK-01', 'CORP-MGMT-DOCKER', 'CORP-TEST-LNX')
}

function Set-LabVmAccessVlan {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$VmName,

        [Parameter(Mandatory)]
        [int]$VlanId
    )

    $vlanMap = Get-LabVlanZoneMap
    if (-not $vlanMap.ContainsKey($VlanId)) {
        $allowed = (($vlanMap.Keys | Sort-Object) -join ', ')
        throw "Invalid Phase 2 access VLAN ID '$VlanId'. Allowed VLAN IDs: $allowed."
    }

    $vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
    if ($null -eq $vm) {
        throw "Hyper-V VM '$VmName' was not found."
    }

    $adapters = @(Get-VMNetworkAdapter -VMName $VmName -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
    if ($adapters.Count -eq 0) {
        throw "No virtual network adapter found on VM '$VmName'."
    }

    $targetAdapter = $adapters | Where-Object { $_.Name -eq 'LAN' } | Select-Object -First 1
    if ($null -eq $targetAdapter) {
        $targetAdapter = $adapters[0]
    }

    $zoneName = $vlanMap[$VlanId]
    if ($PSCmdlet.ShouldProcess($VmName, "Set adapter '$($targetAdapter.Name)' Access VLAN $VlanId ($zoneName)")) {
        Set-VMNetworkAdapterVlan -VMName $VmName -VMNetworkAdapterName $targetAdapter.Name -Access -VlanId $VlanId
        return [PSCustomObject]@{
            VmName      = $VmName
            AdapterName = $targetAdapter.Name
            VlanId      = $VlanId
            ZoneName    = $zoneName
            Status      = 'UPDATED'
        }
    }

    return [PSCustomObject]@{
        VmName      = $VmName
        AdapterName = $targetAdapter.Name
        VlanId      = $VlanId
        ZoneName    = $zoneName
        Status      = 'WHATIF'
    }
}

function New-LabCheckpoint {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string[]]$TargetVmNames,

        [Parameter(Mandatory)]
        [string]$SnapshotSuffix
    )

    if ([string]::IsNullOrWhiteSpace($SnapshotSuffix) -or $SnapshotSuffix -notmatch '^[A-Za-z0-9._-]+$') {
        throw "SnapshotSuffix must match '^[A-Za-z0-9._-]+$' (e.g. P1_clean, M3_ready, M4_ready): '$SnapshotSuffix'"
    }

    $results = New-Object System.Collections.Generic.List[object]
    foreach ($name in $TargetVmNames) {
        $snapshotName = "${name}_${SnapshotSuffix}"
        $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
        if ($null -eq $vm) {
            $results.Add([PSCustomObject]@{
                VmName       = $name
                SnapshotName = $snapshotName
                Status       = 'MISSING'
            })
            continue
        }

        if ($PSCmdlet.ShouldProcess($name, "Create checkpoint '$snapshotName'")) {
            Checkpoint-VM -Name $name -SnapshotName $snapshotName
            $results.Add([PSCustomObject]@{
                VmName       = $name
                SnapshotName = $snapshotName
                Status       = 'CREATED'
            })
        }
        else {
            $results.Add([PSCustomObject]@{
                VmName       = $name
                SnapshotName = $snapshotName
                Status       = 'WHATIF'
            })
        }
    }

    return $results.ToArray()
}

function Get-LabHyperVStatus {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter()]
        [ValidateSet('Phase1', 'Phase2', 'All')]
        [string]$Phase = 'All'
    )

    $switchNames = switch ($Phase) {
        'Phase1' { @('CORP-P1-NAT') }
        'Phase2' { @('CORP-WAN-NAT', 'CORP-LAB-TRUNK') }
        default  { @('CORP-P1-NAT', 'CORP-WAN-NAT', 'CORP-LAB-TRUNK') }
    }

    $switchRows = New-Object System.Collections.Generic.List[object]
    foreach ($swName in $switchNames) {
        $sw = Get-VMSwitch -Name $swName -ErrorAction SilentlyContinue
        if ($null -eq $sw) {
            $switchRows.Add([PSCustomObject]@{
                SwitchName = $swName
                Present    = $false
                SwitchType = 'MISSING'
            })
        }
        else {
            $switchRows.Add([PSCustomObject]@{
                SwitchName = $swName
                Present    = $true
                SwitchType = "$($sw.SwitchType)"
            })
        }
    }

    $targetVms = Get-LabDefaultVmName -Phase $Phase
    $vmRows = New-Object System.Collections.Generic.List[object]
    foreach ($name in $targetVms) {
        $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
        if ($null -eq $vm) {
            $vmRows.Add([PSCustomObject]@{
                VmName         = $name
                Present        = $false
                State          = 'ABSENT'
                ProcessorCount = 0
                MemoryGB       = 0
                Switches       = @()
                VlanSummary    = ''
                Checkpoints    = @()
            })
            continue
        }

        $adapters = @(Get-VMNetworkAdapter -VMName $name -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
        $switchList = @($adapters | ForEach-Object { "$($_.Name):$($_.SwitchName)" })

        $vlans = @(Get-VMNetworkAdapterVlan -VMName $name -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
        $vlanSummaryParts = New-Object System.Collections.Generic.List[string]
        foreach ($v in $vlans) {
            $modeProp = $v.PSObject.Properties['OperationMode']
            $modeVal = if ($null -ne $modeProp) { "$($modeProp.Value)" } else { 'Unknown' }
            if ($modeVal -eq 'Access' -and $null -ne $v.PSObject.Properties['AccessVlanId']) {
                $vlanSummaryParts.Add("Access($($v.AccessVlanId))")
            }
            elseif ($modeVal -eq 'Trunk' -and $null -ne $v.PSObject.Properties['AllowedVlanIdList']) {
                $vlanSummaryParts.Add("Trunk($($v.AllowedVlanIdList))")
            }
            else {
                $vlanSummaryParts.Add($modeVal)
            }
        }

        $snapshots = @(Get-VMSnapshot -VMName $name -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
        $snapNames = @($snapshots | ForEach-Object { "$($_.Name)" })

        $memBytes = 0L
        if ($null -ne $vm.PSObject.Properties['MemoryStartup'] -and $null -ne $vm.MemoryStartup) {
            $memBytes = [long]$vm.MemoryStartup
        }
        elseif ($null -ne $vm.PSObject.Properties['MemoryAssigned'] -and $null -ne $vm.MemoryAssigned) {
            $memBytes = [long]$vm.MemoryAssigned
        }
        $procCount = if ($null -ne $vm.PSObject.Properties['ProcessorCount'] -and $null -ne $vm.ProcessorCount) { [int]$vm.ProcessorCount } else { 0 }

        $vmRows.Add([PSCustomObject]@{
            VmName         = $name
            Present        = $true
            State          = "$($vm.State)"
            ProcessorCount = $procCount
            MemoryGB       = [math]::Round(($memBytes / 1GB), 2)
            Switches       = $switchList
            VlanSummary    = ($vlanSummaryParts.ToArray() -join ', ')
            Checkpoints    = $snapNames
        })
    }

    return [PSCustomObject]@{
        Phase    = $Phase
        Switches = $switchRows.ToArray()
        Vms      = $vmRows.ToArray()
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path -Path (Join-Path -Path $repoRoot -ChildPath 'tools') -ChildPath 'hyperv_common.ps1')

        $prereq = Test-HyperVHostPrerequisite -SkipAdminCheck:($Action -eq 'Status')
        if (-not $prereq.IsWindows -or -not $prereq.HasHyperVModule) {
            throw ($prereq.Messages -join ' ')
        }
        if ($Action -ne 'Status' -and -not $prereq.IsAdmin) {
            throw 'Administrator privileges are required for SwitchVlan and CreateCheckpoint.'
        }

        switch ($Action) {
            'SwitchVlan' {
                $vlanResult = Set-LabVmAccessVlan -VmName $VmName -VlanId $VlanId
                Write-Information -MessageData "[$($vlanResult.Status)] $($vlanResult.VmName) ($($vlanResult.AdapterName)) -> Access VLAN $($vlanResult.VlanId) ($($vlanResult.ZoneName))" -InformationAction Continue
            }
            'CreateCheckpoint' {
                $targets = if ($VmNames -and $VmNames.Count -gt 0) { $VmNames } else { Get-LabDefaultVmName -Phase $Phase }
                $cpResults = @(New-LabCheckpoint -TargetVmNames $targets -SnapshotSuffix $SnapshotSuffix)
                foreach ($row in $cpResults) {
                    Write-Information -MessageData "[$($row.Status)] $($row.VmName) -> $($row.SnapshotName)" -InformationAction Continue
                }
            }
            'Status' {
                $status = Get-LabHyperVStatus -Phase $Phase
                Write-Information -MessageData "=== Hyper-V Lab Switches ($($status.Phase)) ===" -InformationAction Continue
                foreach ($sw in $status.Switches) {
                    Write-Information -MessageData ("  {0,-18} Present={1,-5} Type={2}" -f $sw.SwitchName, $sw.Present, $sw.SwitchType) -InformationAction Continue
                }
                Write-Information -MessageData "=== Hyper-V Lab VMs ($($status.Phase)) ===" -InformationAction Continue
                foreach ($vmRow in $status.Vms) {
                    $cpText = if ($vmRow.Checkpoints.Count -gt 0) { $vmRow.Checkpoints -join ', ' } else { 'none' }
                    Write-Information -MessageData ("  {0,-18} State={1,-8} vCPU={2} RAM={3}GB VLAN=[{4}] Checkpoints=[{5}]" -f $vmRow.VmName, $vmRow.State, $vmRow.ProcessorCount, $vmRow.MemoryGB, $vmRow.VlanSummary, $cpText) -InformationAction Continue
                }
            }
        }
        exit 0
    }
    catch {
        Write-Error -Message "Hyper-V management action '$Action' failed: $($_.Exception.Message)"
        exit 1
    }
}
