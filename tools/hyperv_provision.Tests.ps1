#Requires -Modules Pester

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:CommonScript = Join-Path -Path $PSScriptRoot -ChildPath 'hyperv_common.ps1'
    $script:ManageScript = Join-Path -Path $PSScriptRoot -ChildPath 'manage_lab_hyperv.ps1'
    $script:Phase1Script = Join-Path -Path $script:RepoRoot -ChildPath 'phase1-mvp/scripts/provision_hyperv_phase1.ps1'
    $script:Phase2Script = Join-Path -Path $script:RepoRoot -ChildPath 'phase2-full/scripts/provision_hyperv_phase2.ps1'

    . $script:CommonScript
    . $script:Phase1Script
    . $script:Phase2Script
    . $script:ManageScript

    # Define cross-platform Hyper-V / NetTCPIP / Storage stubs only when absent so Mocks work on Linux and Windows CI runners.
    $cmdStubs = @{
        'Get-VMSwitch'             = { param([string]$Name) $null = $Name }
        'New-VMSwitch'             = { param([string]$Name, [string]$SwitchType, [string]$NetAdapterName, [bool]$AllowManagementOS) $null = $Name, $SwitchType, $NetAdapterName, $AllowManagementOS }
        'Get-NetAdapter'           = { param([string]$Name) $null = $Name }
        'Get-NetIPAddress'         = { param([uint32[]]$InterfaceIndex, [string[]]$AddressFamily) $null = $InterfaceIndex, $AddressFamily }
        'New-NetIPAddress'         = { param([string]$IPAddress, [byte]$PrefixLength, [uint32]$InterfaceIndex) $null = $IPAddress, $PrefixLength, $InterfaceIndex }
        'Get-NetNat'               = { }
        'Remove-NetNat'            = { [CmdletBinding(SupportsShouldProcess)] param([string[]]$Name) $null = $Name, $PSCmdlet.ShouldProcess(($Name -join ','), 'Remove-NetNat') }
        'New-NetNat'               = { param([string]$Name, [string]$InternalIPInterfaceAddressPrefix) $null = $Name, $InternalIPInterfaceAddressPrefix }
        'Get-VM'                   = { param([string]$Name) $null = $Name }
        'New-VM'                   = { param([string]$Name, [long]$MemoryStartupBytes, [int]$Generation, [string]$Path, [string]$NewVHDPath, [long]$NewVHDSizeBytes, [string]$SwitchName) $null = $Name, $MemoryStartupBytes, $Generation, $Path, $NewVHDPath, $NewVHDSizeBytes, $SwitchName }
        'Set-VM'                   = { param([string]$Name, [int]$ProcessorCount, [string]$CheckpointType) $null = $Name, $ProcessorCount, $CheckpointType }
        'Set-VMMemory'             = { param([string]$VMName, [bool]$DynamicMemoryEnabled) $null = $VMName, $DynamicMemoryEnabled }
        'Get-VMNetworkAdapter'     = { param([string]$VMName) $null = $VMName }
        'Rename-VMNetworkAdapter'  = { param([object[]]$VMNetworkAdapter, [string]$VMName, [string]$Name, [string]$NewName) $null = $VMNetworkAdapter, $VMName, $Name, $NewName }
        'Add-VMNetworkAdapter'     = { param([string]$VMName, [string]$Name, [string]$SwitchName) $null = $VMName, $Name, $SwitchName }
        'Connect-VMNetworkAdapter' = { param([object[]]$VMNetworkAdapter, [string]$SwitchName, [string[]]$VMName, [string[]]$Name) $null = $VMNetworkAdapter, $SwitchName, $VMName, $Name }
        'Set-VMNetworkAdapterVlan' = { param([string]$VMName, [string]$VMNetworkAdapterName, [switch]$Access, [int]$VlanId, [switch]$Trunk, [string]$AllowedVlanIdList, [int]$NativeVlanId) $null = $VMName, $VMNetworkAdapterName, $Access, $VlanId, $Trunk, $AllowedVlanIdList, $NativeVlanId }
        'Get-VMNetworkAdapterVlan' = { param([string]$VMName) $null = $VMName }
        'Set-VMFirmware'           = { param([string]$VMName, [string]$EnableSecureBoot, [string]$SecureBootTemplate, [object]$FirstBootDevice) $null = $VMName, $EnableSecureBoot, $SecureBootTemplate, $FirstBootDevice }
        'New-VHD'                  = { param([string]$Path, [long]$SizeBytes, [switch]$Dynamic) $null = $Path, $SizeBytes, $Dynamic }
        'Add-VMHardDiskDrive'      = { param([string]$VMName, [string]$Path) $null = $VMName, $Path }
        'Add-VMDvdDrive'           = { param([string]$VMName, [string]$Path) $null = $VMName, $Path }
        'Get-VMDvdDrive'           = { param([string]$VMName) $null = $VMName }
        'Set-VMKeyProtector'       = { param([string]$VMName, [switch]$NewLocalKeyProtector) $null = $VMName, $NewLocalKeyProtector }
        'Enable-VMTPM'             = { param([string]$VMName) $null = $VMName }
        'Checkpoint-VM'            = { param([string[]]$Name, [string]$SnapshotName) $null = $Name, $SnapshotName }
        'Get-VMSnapshot'           = { param([string[]]$VMName) $null = $VMName }
        'Get-Partition'            = { param([char[]]$DriveLetter) $null = $DriveLetter }
        'Get-Disk'                 = { param([uint32[]]$Number) $null = $Number }
        'Get-PhysicalDisk'         = { param([Parameter(ValueFromPipeline)][object]$InputObject) process { $null = $InputObject } }
    }

    foreach ($cmd in $cmdStubs.Keys) {
        if (-not (Get-Command -Name $cmd -ErrorAction SilentlyContinue)) {
            Set-Item -Path ("Function:global:{0}" -f $cmd) -Value $cmdStubs[$cmd]
        }
    }

    $script:OrderLog = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
}

Describe 'Storage Path Validation (Test-LabStoragePath)' {
    It 'blocks empty, relative, UNC, and C: drive paths by default' {
        (Test-LabStoragePath -Path '').IsValid | Should -BeFalse
        (Test-LabStoragePath -Path 'HyperV\Lab').IsValid | Should -BeFalse
        (Test-LabStoragePath -Path '\\server\share').IsValid | Should -BeFalse

        $cRes = Test-LabStoragePath -Path 'C:\HyperV\corp-it-ops-lab'
        $cRes.IsValid | Should -BeFalse
        $cRes.DriveLetter | Should -Be 'C'
        $cRes.Reason | Should -Match 'C:'
    }

    It 'allows D: and E: paths and supports -AllowSystemDrive override' {
        $dRes = Test-LabStoragePath -Path 'D:\HyperV\corp-it-ops-lab\'
        $dRes.IsValid | Should -BeTrue
        $dRes.DriveLetter | Should -Be 'D'
        $dRes.NormalizedPath | Should -Be 'D:\HyperV\corp-it-ops-lab'

        $eRes = Test-LabStoragePath -Path 'e:/HyperV/lab'
        $eRes.IsValid | Should -BeTrue
        $eRes.DriveLetter | Should -Be 'E'

        $cAllowed = Test-LabStoragePath -Path 'C:\HyperV\test' -AllowSystemDrive
        $cAllowed.IsValid | Should -BeTrue
    }
}

Describe 'Phase 1 and Phase 2 VM Inventory Specifications' {
    It 'defines the 2 Phase 1 MVP VMs matching WO-01 (CORP-FS-01 + CORP-PC-001 with vTPM)' {
        $p1 = @(Get-Phase1VmSpec)
        $p1.Count | Should -Be 2

        $fs = $p1 | Where-Object { $_.VmName -eq 'CORP-FS-01' }
        $fs.MemoryGB | Should -Be 4
        $fs.OsDiskGB | Should -Be 60
        $fs.DataDiskGB | Should -Be 40
        $fs.EnableTpm | Should -BeFalse

        $pc = $p1 | Where-Object { $_.VmName -eq 'CORP-PC-001' }
        $pc.MemoryGB | Should -Be 4
        $pc.OsDiskGB | Should -Be 60
        $pc.DataDiskGB | Should -Be 0
        $pc.SecureBoot | Should -Be 'On'
        $pc.EnableTpm | Should -BeTrue
    }

    It 'defines all 8 Phase 2 VMs totaling 27GB RAM with correct VLAN, SecureBoot, and vTPM settings' {
        $p2 = @(Get-Phase2VmSpec)
        $p2.Count | Should -Be 8

        $totalRam = ($p2 | Measure-Object -Property MemoryGB -Sum).Sum
        $totalRam | Should -Be 27
        $totalRam | Should -BeGreaterOrEqual 23
        $totalRam | Should -BeLessOrEqual 29

        $fw = $p2 | Where-Object { $_.VmName -eq 'CORP-FW-01' }
        $fw.SecureBoot | Should -Be 'Off'
        $fw.PrimarySwitchName | Should -Be 'CORP-WAN-NAT'
        $fw.PrimaryAdapterName | Should -Be 'WAN'
        $fw.SecondarySwitchName | Should -Be 'CORP-LAB-TRUNK'
        $fw.SecondaryAdapterName | Should -Be 'LAN'
        $fw.TrunkAllowedVlanIdList | Should -Be '10,20,25,30,40,50,60'

        $docker = $p2 | Where-Object { $_.VmName -eq 'CORP-MGMT-DOCKER' }
        $docker.AccessVlanId | Should -Be 10
        $docker.SecureBoot | Should -Be 'On'
        $docker.SecureBootTemplate | Should -Be 'MicrosoftUEFICertificateAuthority'

        $bk = $p2 | Where-Object { $_.VmName -eq 'CORP-BK-01' }
        $bk.AccessVlanId | Should -Be 10
        $bk.DomainJoined | Should -BeFalse

        $pc = $p2 | Where-Object { $_.VmName -eq 'CORP-PC-001' }
        $pc.AccessVlanId | Should -Be 30
        $pc.EnableTpm | Should -BeTrue
    }

    It 'filters Phase 2 specs by -Stage and rejects unknown -VmNames' {
        $m2Only = @(Get-Phase2VmSpec -Stage M2)
        $m2Only.Count | Should -Be 2
        ($m2Only | ForEach-Object { $_.VmName }) | Should -Contain 'CORP-FW-01'
        ($m2Only | ForEach-Object { $_.VmName }) | Should -Contain 'CORP-TEST-LNX'

        $single = @(Get-Phase2VmSpec -VmNames @('CORP-DB-01'))
        $single.Count | Should -Be 1
        $single[0].AccessVlanId | Should -Be 25

        {
            Get-Phase2VmSpec -VmNames @('CORP-INVALID-01')
        } | Should -Throw '*Unknown Phase 2 VM name*'
    }
}

Describe 'NAT Switch Provisioning and Single-WinNAT Guard (Initialize-LabNatSwitch)' {
    It 'creates internal switch, gateway IP, and NetNat cleanly when absent' {
        Mock -CommandName Get-VMSwitch -MockWith { $null }
        Mock -CommandName New-VMSwitch -MockWith { }
        Mock -CommandName Get-NetAdapter -MockWith {
            [PSCustomObject]@{ Name = 'vEthernet (CORP-P1-NAT)'; ifIndex = 42 }
        }
        Mock -CommandName Get-NetIPAddress -MockWith { @() }
        Mock -CommandName New-NetIPAddress -MockWith { }
        Mock -CommandName Get-NetNat -MockWith { @() }
        Mock -CommandName New-NetNat -MockWith { }
        Mock -CommandName Remove-NetNat -MockWith { }

        $res = Initialize-LabNatSwitch -SwitchName 'CORP-P1-NAT' -GatewayIp '10.10.30.1' -NatName 'CORP-P1-NAT' -NatSubnet '10.10.30.0/24'
        $res.SwitchStatus | Should -Be 'CREATED'
        $res.IpStatus | Should -Be 'CREATED'
        $res.NatStatus | Should -Be 'CREATED'

        Should -Invoke -CommandName New-VMSwitch -Times 1 -Exactly -ParameterFilter { $Name -eq 'CORP-P1-NAT' -and $SwitchType -eq 'Internal' }
        Should -Invoke -CommandName New-NetIPAddress -Times 1 -Exactly -ParameterFilter { $IPAddress -eq '10.10.30.1' -and $PrefixLength -eq 24 -and $InterfaceIndex -eq 42 }
        Should -Invoke -CommandName New-NetNat -Times 1 -Exactly -ParameterFilter { $Name -eq 'CORP-P1-NAT' -and $InternalIPInterfaceAddressPrefix -eq '10.10.30.0/24' }
        Should -Invoke -CommandName Remove-NetNat -Times 0 -Exactly
    }

    It 'skips creation idempotently when switch, IP, and NetNat already match' {
        Mock -CommandName Get-VMSwitch -MockWith { [PSCustomObject]@{ Name = 'CORP-P1-NAT'; SwitchType = 'Internal' } }
        Mock -CommandName New-VMSwitch -MockWith { }
        Mock -CommandName Get-NetAdapter -MockWith { [PSCustomObject]@{ Name = 'vEthernet (CORP-P1-NAT)'; ifIndex = 42 } }
        Mock -CommandName Get-NetIPAddress -MockWith { [PSCustomObject]@{ IPAddress = '10.10.30.1'; PrefixLength = 24 } }
        Mock -CommandName New-NetIPAddress -MockWith { }
        Mock -CommandName Get-NetNat -MockWith { [PSCustomObject]@{ Name = 'CORP-P1-NAT'; InternalIPInterfaceAddressPrefix = '10.10.30.0/24' } }
        Mock -CommandName New-NetNat -MockWith { }

        $res = Initialize-LabNatSwitch -SwitchName 'CORP-P1-NAT' -GatewayIp '10.10.30.1' -NatName 'CORP-P1-NAT' -NatSubnet '10.10.30.0/24'
        $res.SwitchStatus | Should -Be 'EXISTS'
        $res.IpStatus | Should -Be 'EXISTS'
        $res.NatStatus | Should -Be 'EXISTS'

        Should -Invoke -CommandName New-VMSwitch -Times 0 -Exactly
        Should -Invoke -CommandName New-NetIPAddress -Times 0 -Exactly
        Should -Invoke -CommandName New-NetNat -Times 0 -Exactly
    }

    It 'throws on conflicting WinNAT subnet unless -ReplaceExistingNat is specified' {
        Mock -CommandName Get-VMSwitch -MockWith { [PSCustomObject]@{ Name = 'CORP-WAN-NAT'; SwitchType = 'Internal' } }
        Mock -CommandName Get-NetAdapter -MockWith { [PSCustomObject]@{ Name = 'vEthernet (CORP-WAN-NAT)'; ifIndex = 55 } }
        Mock -CommandName Get-NetIPAddress -MockWith { [PSCustomObject]@{ IPAddress = '192.168.150.1'; PrefixLength = 24 } }
        Mock -CommandName Get-NetNat -MockWith { [PSCustomObject]@{ Name = 'CORP-P1-NAT'; InternalIPInterfaceAddressPrefix = '10.10.30.0/24' } }
        Mock -CommandName Remove-NetNat -MockWith { }
        Mock -CommandName New-NetNat -MockWith { }

        {
            Initialize-LabNatSwitch -SwitchName 'CORP-WAN-NAT' -GatewayIp '192.168.150.1' -NatName 'CORP-WAN-NAT' -NatSubnet '192.168.150.0/24'
        } | Should -Throw '*ReplaceExistingNat*'

        Should -Invoke -CommandName Remove-NetNat -Times 0 -Exactly
        Should -Invoke -CommandName New-NetNat -Times 0 -Exactly

        $replaced = Initialize-LabNatSwitch -SwitchName 'CORP-WAN-NAT' -GatewayIp '192.168.150.1' -NatName 'CORP-WAN-NAT' -NatSubnet '192.168.150.0/24' -ReplaceExistingNat
        $replaced.NatStatus | Should -Be 'CREATED'
        $replaced.RemovedNats | Should -Contain 'CORP-P1-NAT'
        Should -Invoke -CommandName Remove-NetNat -Times 1 -Exactly -ParameterFilter { $Name -eq 'CORP-P1-NAT' }
        Should -Invoke -CommandName New-NetNat -Times 1 -Exactly -ParameterFilter { $Name -eq 'CORP-WAN-NAT' }
    }

    It 'performs zero mutating calls when invoked with -WhatIf' {
        Mock -CommandName Get-VMSwitch -MockWith { $null }
        Mock -CommandName New-VMSwitch -MockWith { }
        Mock -CommandName Get-NetAdapter -MockWith { $null }
        Mock -CommandName New-NetIPAddress -MockWith { }
        Mock -CommandName Get-NetNat -MockWith { @() }
        Mock -CommandName New-NetNat -MockWith { }

        $res = Initialize-LabNatSwitch -SwitchName 'CORP-P1-NAT' -GatewayIp '10.10.30.1' -NatName 'CORP-P1-NAT' -NatSubnet '10.10.30.0/24' -WhatIf
        $res.SwitchStatus | Should -Be 'WHATIF'
        $res.NatStatus | Should -Be 'WHATIF'

        Should -Invoke -CommandName New-VMSwitch -Times 0 -Exactly
        Should -Invoke -CommandName New-NetIPAddress -Times 0 -Exactly
        Should -Invoke -CommandName New-NetNat -Times 0 -Exactly
    }
}

Describe 'VM Provisioning Ordering, Locale Safety, and Idempotency (Initialize-LabVm)' {
    BeforeEach {
        $script:OrderLog.Clear()
        $script:VmTempRoot = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("hv_vm_" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:VmTempRoot -Force | Out-Null
        Mock -CommandName Initialize-LabStorageDirectory -MockWith { }
    }

    AfterEach {
        if ($script:VmTempRoot -and (Test-Path -LiteralPath $script:VmTempRoot)) {
            Remove-Item -LiteralPath $script:VmTempRoot -Recurse -Force
        }
    }

    It 'configures firmware and DVD boot order BEFORE enabling vTPM, and renames localized default NIC by name' {
        Mock -CommandName Get-VM -MockWith { $null }
        Mock -CommandName New-VM -MockWith { $null = $script:OrderLog.Add('New-VM') }
        Mock -CommandName Set-VM -MockWith { }
        Mock -CommandName Set-VMMemory -MockWith { }
        Mock -CommandName Get-VMNetworkAdapter -MockWith { [PSCustomObject]@{ Name = '네트워크 어댑터'; SwitchName = 'CORP-P1-NAT' } }
        Mock -CommandName Rename-VMNetworkAdapter -MockWith { }
        Mock -CommandName Set-VMFirmware -MockWith { $null = $script:OrderLog.Add('Set-VMFirmware') }
        Mock -CommandName Add-VMDvdDrive -MockWith { }
        Mock -CommandName Get-VMDvdDrive -MockWith { [PSCustomObject]@{ Path = 'E:\ISO\Win11.iso' } }
        Mock -CommandName Set-LabVmBootDevice -MockWith { $null = $script:OrderLog.Add('Set-LabVmBootDevice') }
        Mock -CommandName Set-VMKeyProtector -MockWith { $null = $script:OrderLog.Add('Set-VMKeyProtector') }
        Mock -CommandName Enable-VMTPM -MockWith { $null = $script:OrderLog.Add('Enable-VMTPM') }

        $res = Initialize-LabVm `
            -VmName 'CORP-PC-001' `
            -StorageRoot 'E:\HyperV\corp-it-ops-lab' `
            -ProcessorCount 2 `
            -MemoryStartupBytes 4GB `
            -OsDiskSizeBytes 60GB `
            -PrimarySwitchName 'CORP-P1-NAT' `
            -SecureBoot 'On' `
            -EnableTpm `
            -IsoPath 'E:\ISO\Win11.iso' `
            -SkipIsoCheck

        $res.Status | Should -Be 'CREATED'
        Should -Invoke -CommandName Rename-VMNetworkAdapter -Times 1 -Exactly -ParameterFilter { $VMName -eq 'CORP-PC-001' -and $Name -eq '네트워크 어댑터' -and $NewName -eq 'LAN' }
        Should -Invoke -CommandName Set-VMMemory -Times 1 -Exactly -ParameterFilter { $DynamicMemoryEnabled -eq $false }
        Should -Invoke -CommandName Set-LabVmBootDevice -Times 1 -Exactly -ParameterFilter { $VmName -eq 'CORP-PC-001' }
        Should -Invoke -CommandName Enable-VMTPM -Times 1 -Exactly -ParameterFilter { $VMName -eq 'CORP-PC-001' }

        $fwLastIdx = $script:OrderLog.LastIndexOf('Set-VMFirmware')
        $bootIdx = $script:OrderLog.IndexOf('Set-LabVmBootDevice')
        $kpIdx = $script:OrderLog.IndexOf('Set-VMKeyProtector')
        $tpmIdx = $script:OrderLog.IndexOf('Enable-VMTPM')
        $fwLastIdx | Should -BeGreaterOrEqual 0
        $bootIdx | Should -BeGreaterThan $fwLastIdx
        $bootIdx | Should -BeLessThan $kpIdx
        $kpIdx | Should -BeLessThan $tpmIdx
    }

    It 'configures CORP-FW-01 dual NICs with 802.1Q trunk and SecureBoot Off' {
        Mock -CommandName Get-VM -MockWith { $null }
        Mock -CommandName New-VM -MockWith { }
        Mock -CommandName Set-VM -MockWith { }
        Mock -CommandName Set-VMMemory -MockWith { }
        Mock -CommandName Get-VMNetworkAdapter -MockWith { [PSCustomObject]@{ Name = 'Network Adapter'; SwitchName = 'CORP-WAN-NAT' } }
        Mock -CommandName Rename-VMNetworkAdapter -MockWith { }
        Mock -CommandName Add-VMNetworkAdapter -MockWith { }
        Mock -CommandName Set-VMNetworkAdapterVlan -MockWith { }
        Mock -CommandName Set-VMFirmware -MockWith { }

        $res = Initialize-LabVm `
            -VmName 'CORP-FW-01' `
            -StorageRoot 'E:\HyperV\corp-it-ops-lab' `
            -ProcessorCount 2 `
            -MemoryStartupBytes 2GB `
            -OsDiskSizeBytes 20GB `
            -PrimarySwitchName 'CORP-WAN-NAT' `
            -PrimaryAdapterName 'WAN' `
            -SecondarySwitchName 'CORP-LAB-TRUNK' `
            -SecondaryAdapterName 'LAN' `
            -TrunkAllowedVlanIdList '10,20,25,30,40,50,60' `
            -TrunkNativeVlanId 1 `
            -TrunkAdapterName 'LAN' `
            -SecureBoot 'Off'

        $res.Status | Should -Be 'CREATED'
        Should -Invoke -CommandName Rename-VMNetworkAdapter -Times 1 -Exactly -ParameterFilter { $VMName -eq 'CORP-FW-01' -and $Name -eq 'Network Adapter' -and $NewName -eq 'WAN' }
        Should -Invoke -CommandName Add-VMNetworkAdapter -Times 1 -Exactly -ParameterFilter { $Name -eq 'LAN' -and $SwitchName -eq 'CORP-LAB-TRUNK' }
        Should -Invoke -CommandName Set-VMNetworkAdapterVlan -Times 1 -Exactly -ParameterFilter { $VMNetworkAdapterName -eq 'LAN' -and $Trunk -and $AllowedVlanIdList -eq '10,20,25,30,40,50,60' -and $NativeVlanId -eq 1 }
        Should -Invoke -CommandName Set-VMFirmware -Times 1 -Exactly -ParameterFilter { $EnableSecureBoot -eq 'Off' }
    }

    It 'skips existing VM by default and reconfigures switch/VLAN when -ReconfigureExistingNetwork is set' {
        Mock -CommandName Get-VM -MockWith { [PSCustomObject]@{ Name = 'CORP-FS-01'; State = 'Off' } }
        Mock -CommandName New-VM -MockWith { }
        Mock -CommandName Get-VMNetworkAdapter -MockWith { [PSCustomObject]@{ Name = 'LAN'; SwitchName = 'CORP-P1-NAT' } }
        Mock -CommandName Connect-VMNetworkAdapter -MockWith { }
        Mock -CommandName Set-VMNetworkAdapterVlan -MockWith { }

        $skipRes = Initialize-LabVm `
            -VmName 'CORP-FS-01' `
            -StorageRoot 'E:\HyperV\corp-it-ops-lab' `
            -ProcessorCount 2 `
            -MemoryStartupBytes 4GB `
            -OsDiskSizeBytes 60GB `
            -PrimarySwitchName 'CORP-LAB-TRUNK' `
            -AccessVlanId 20

        $skipRes.Status | Should -Be 'EXISTS'
        Should -Invoke -CommandName New-VM -Times 0 -Exactly
        Should -Invoke -CommandName Connect-VMNetworkAdapter -Times 0 -Exactly

        $reconfigRes = Initialize-LabVm `
            -VmName 'CORP-FS-01' `
            -StorageRoot 'E:\HyperV\corp-it-ops-lab' `
            -ProcessorCount 2 `
            -MemoryStartupBytes 4GB `
            -OsDiskSizeBytes 60GB `
            -PrimarySwitchName 'CORP-LAB-TRUNK' `
            -AccessVlanId 20 `
            -ReconfigureExistingNetwork

        $reconfigRes.Status | Should -Be 'NETWORK_UPDATED'
        Should -Invoke -CommandName Connect-VMNetworkAdapter -Times 1 -Exactly -ParameterFilter { $VMName -eq 'CORP-FS-01' -and $Name -eq 'LAN' -and $SwitchName -eq 'CORP-LAB-TRUNK' }
        Should -Invoke -CommandName Set-VMNetworkAdapterVlan -Times 1 -Exactly -ParameterFilter { $VMName -eq 'CORP-FS-01' -and $Access -and $VlanId -eq 20 }
    }

    It 'rejects vTPM with SecureBoot Off, detects orphaned VHDX, and performs 0 calls with -WhatIf' {
        {
            Initialize-LabVm `
                -VmName 'CORP-PC-001' `
                -StorageRoot 'E:\HyperV\corp-it-ops-lab' `
                -ProcessorCount 2 `
                -MemoryStartupBytes 4GB `
                -OsDiskSizeBytes 60GB `
                -PrimarySwitchName 'CORP-P1-NAT' `
                -SecureBoot 'Off' `
                -EnableTpm
        } | Should -Throw '*Virtual TPM requires SecureBoot*'

        $orphanDir = Join-Path -Path (Join-Path -Path $script:VmTempRoot -ChildPath 'VHDX') -ChildPath 'CORP-ORPHAN'
        New-Item -ItemType Directory -Path $orphanDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path -Path $orphanDir -ChildPath 'CORP-ORPHAN-OS.vhdx') -Value 'orphan' -Encoding ASCII

        Mock -CommandName Get-VM -MockWith { $null }
        {
            Initialize-LabVm `
                -VmName 'CORP-ORPHAN' `
                -StorageRoot $script:VmTempRoot `
                -ProcessorCount 2 `
                -MemoryStartupBytes 4GB `
                -OsDiskSizeBytes 60GB `
                -PrimarySwitchName 'CORP-P1-NAT'
        } | Should -Throw '*Orphaned OS VHDX*'

        Mock -CommandName New-VM -MockWith { }
        $whatIfRes = Initialize-LabVm `
            -VmName 'CORP-PC-001' `
            -StorageRoot 'E:\HyperV\corp-it-ops-lab' `
            -ProcessorCount 2 `
            -MemoryStartupBytes 4GB `
            -OsDiskSizeBytes 60GB `
            -PrimarySwitchName 'CORP-P1-NAT' `
            -WhatIf
        $whatIfRes.Status | Should -Be 'WHATIF'
        Should -Invoke -CommandName New-VM -Times 0 -Exactly
    }
}

Describe 'End-to-End Provisioners (Phase 1 & Phase 2)' {
    BeforeEach {
        $script:ProvisionLogDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("hv_log_" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:ProvisionLogDir -Force | Out-Null
        Mock -CommandName Initialize-LabStorageDirectory -MockWith { }
    }

    AfterEach {
        if ($script:ProvisionLogDir -and (Test-Path -LiteralPath $script:ProvisionLogDir)) {
            Remove-Item -LiteralPath $script:ProvisionLogDir -Recurse -Force
        }
    }

    It 'Invoke-Phase1HyperVProvision rejects C: before creating any Hyper-V switches or VMs' {
        Mock -CommandName Initialize-LabNatSwitch -MockWith { }
        Mock -CommandName Initialize-LabVm -MockWith { }

        {
            Invoke-Phase1HyperVProvision -StorageRoot 'C:\HyperV\lab' -LogDir $script:ProvisionLogDir
        } | Should -Throw '*C: drive is prohibited*'

        Should -Invoke -CommandName Initialize-LabNatSwitch -Times 0 -Exactly
        Should -Invoke -CommandName Initialize-LabVm -Times 0 -Exactly
    }

    It 'Invoke-Phase1HyperVProvision creates CORP-P1-NAT, provisions 2 VMs, and writes JSON report' {
        Mock -CommandName Get-LabDriveMediaWarning -MockWith { '' }
        Mock -CommandName Initialize-LabNatSwitch -MockWith {
            [PSCustomObject]@{ SwitchName = 'CORP-P1-NAT'; SwitchStatus = 'CREATED'; GatewayIp = '10.10.30.1/24'; IpStatus = 'CREATED'; NatName = 'CORP-P1-NAT'; NatSubnet = '10.10.30.0/24'; NatStatus = 'CREATED'; RemovedNats = @() }
        }
        Mock -CommandName Initialize-LabVm -MockWith {
            param($VmName)
            [PSCustomObject]@{ VmName = $VmName; Status = 'CREATED' }
        }

        $report = Invoke-Phase1HyperVProvision -StorageRoot 'E:\HyperV\corp-it-ops-lab' -LogDir $script:ProvisionLogDir
        $report.vms.Count | Should -Be 2
        Test-Path -LiteralPath $report.logPath | Should -BeTrue
        Should -Invoke -CommandName Initialize-LabNatSwitch -Times 1 -Exactly
        Should -Invoke -CommandName Initialize-LabVm -Times 2 -Exactly
    }

    It 'Invoke-Phase2HyperVProvision provisions M2 subset cleanly and validates External mode adapter' {
        Mock -CommandName Get-LabDriveMediaWarning -MockWith { '' }
        Mock -CommandName Initialize-LabNatSwitch -MockWith {
            [PSCustomObject]@{ SwitchName = 'CORP-WAN-NAT'; SwitchStatus = 'CREATED'; NatStatus = 'CREATED' }
        }
        Mock -CommandName Initialize-LabInternalSwitch -MockWith {
            [PSCustomObject]@{ SwitchName = 'CORP-LAB-TRUNK'; SwitchType = 'Internal'; Status = 'CREATED' }
        }
        Mock -CommandName Initialize-LabVm -MockWith {
            param($VmName)
            [PSCustomObject]@{ VmName = $VmName; Status = 'CREATED' }
        }

        $m2Report = Invoke-Phase2HyperVProvision -StorageRoot 'E:\HyperV\corp-it-ops-lab' -Stage 'M2' -ReplaceExistingNat -LogDir $script:ProvisionLogDir
        $m2Report.vms.Count | Should -Be 2
        $m2Report.totalMemoryGB | Should -Be 3
        Should -Invoke -CommandName Initialize-LabNatSwitch -Times 1 -Exactly -ParameterFilter { $ReplaceExistingNat }
        Should -Invoke -CommandName Initialize-LabInternalSwitch -Times 1 -Exactly -ParameterFilter { $SwitchName -eq 'CORP-LAB-TRUNK' }
        Should -Invoke -CommandName Initialize-LabVm -Times 2 -Exactly

        Mock -CommandName Get-VMSwitch -MockWith { $null }
        {
            Invoke-Phase2HyperVProvision -StorageRoot 'E:\HyperV\corp-it-ops-lab' -Stage 'M2' -WanSwitchMode 'External' -LogDir $script:ProvisionLogDir
        } | Should -Throw '*ExternalNetAdapterName*'
    }
}

Describe 'Hyper-V Management CLI Helpers (manage_lab_hyperv.ps1)' {
    It 'switches CORP-TEST-LNX VLAN to valid Phase 2 VLANs and rejects unknown VLAN IDs' {
        Mock -CommandName Get-VM -MockWith { [PSCustomObject]@{ Name = 'CORP-TEST-LNX'; State = 'Running' } }
        Mock -CommandName Get-VMNetworkAdapter -MockWith { [PSCustomObject]@{ Name = 'LAN'; SwitchName = 'CORP-LAB-TRUNK' } }
        Mock -CommandName Set-VMNetworkAdapterVlan -MockWith { }

        $res = Set-LabVmAccessVlan -VmName 'CORP-TEST-LNX' -VlanId 60
        $res.ZoneName | Should -Be 'GUEST_WIFI'
        $res.Status | Should -Be 'UPDATED'
        Should -Invoke -CommandName Set-VMNetworkAdapterVlan -Times 1 -Exactly -ParameterFilter { $VMName -eq 'CORP-TEST-LNX' -and $VMNetworkAdapterName -eq 'LAN' -and $Access -and $VlanId -eq 60 }

        {
            Set-LabVmAccessVlan -VmName 'CORP-TEST-LNX' -VlanId 999
        } | Should -Throw '*Invalid Phase 2 access VLAN ID*'
    }

    It 'creates standardized <VM>_<Suffix> checkpoints and reports absent VMs' {
        Mock -CommandName Get-VM -MockWith {
            param($Name)
            if ($Name -eq 'CORP-FS-01') {
                return [PSCustomObject]@{ Name = 'CORP-FS-01'; State = 'Off' }
            }
            return $null
        }
        Mock -CommandName Checkpoint-VM -MockWith { }

        $cpRes = @(New-LabCheckpoint -TargetVmNames @('CORP-FS-01', 'CORP-PC-001') -SnapshotSuffix 'P1_clean')
        $cpRes.Count | Should -Be 2
        ($cpRes | Where-Object { $_.VmName -eq 'CORP-FS-01' }).Status | Should -Be 'CREATED'
        ($cpRes | Where-Object { $_.VmName -eq 'CORP-FS-01' }).SnapshotName | Should -Be 'CORP-FS-01_P1_clean'
        ($cpRes | Where-Object { $_.VmName -eq 'CORP-PC-001' }).Status | Should -Be 'MISSING'
        Should -Invoke -CommandName Checkpoint-VM -Times 1 -Exactly -ParameterFilter { $Name -eq 'CORP-FS-01' -and $SnapshotName -eq 'CORP-FS-01_P1_clean' }

        {
            New-LabCheckpoint -TargetVmNames @('CORP-FS-01') -SnapshotSuffix 'bad suffix!'
        } | Should -Throw '*SnapshotSuffix*'
    }

    It 'returns read-only inventory from Get-LabHyperVStatus' {
        Mock -CommandName Get-VMSwitch -MockWith { [PSCustomObject]@{ Name = 'CORP-P1-NAT'; SwitchType = 'Internal' } }
        Mock -CommandName Get-VM -MockWith {
            param($Name)
            if ($Name -eq 'CORP-FS-01') {
                return [PSCustomObject]@{ Name = 'CORP-FS-01'; State = 'Running'; ProcessorCount = 2; MemoryStartup = 4GB }
            }
            return $null
        }
        Mock -CommandName Get-VMNetworkAdapter -MockWith { [PSCustomObject]@{ Name = 'LAN'; SwitchName = 'CORP-P1-NAT' } }
        Mock -CommandName Get-VMNetworkAdapterVlan -MockWith { [PSCustomObject]@{ OperationMode = 'Access'; AccessVlanId = 20 } }
        Mock -CommandName Get-VMSnapshot -MockWith { [PSCustomObject]@{ Name = 'CORP-FS-01_P1_clean' } }

        $status = Get-LabHyperVStatus -Phase 'Phase1'
        $status.Switches.Count | Should -Be 1
        $status.Vms.Count | Should -Be 2
        $fsRow = $status.Vms | Where-Object { $_.VmName -eq 'CORP-FS-01' }
        $fsRow.Present | Should -BeTrue
        $fsRow.MemoryGB | Should -Be 4
        $fsRow.VlanSummary | Should -Match 'Access\(20\)'
        $fsRow.Checkpoints | Should -Contain 'CORP-FS-01_P1_clean'
    }
}
