<#
.SYNOPSIS
    Shared Hyper-V host provisioning and storage validation helpers for corp-it-ops-lab.

.DESCRIPTION
    Dot-sourceable helper library used by phase1-mvp/scripts/provision_hyperv_phase1.ps1,
    phase2-full/scripts/provision_hyperv_phase2.ps1, and tools/manage_lab_hyperv.ps1.
    PowerShell 5.1+ compatible, zero side effects on dot-source, and safe for cross-platform Pester unit tests.
#>

function Test-LabStoragePath {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Path,

        [Parameter()]
        [switch]$AllowSystemDrive
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [PSCustomObject]@{
            IsValid        = $false
            Reason         = 'StorageRoot path must not be empty.'
            DriveLetter    = ''
            NormalizedPath = ''
        }
    }

    $trimmed = $Path.Trim()
    if ($trimmed -notmatch '^([A-Za-z]):[\\/]') {
        return [PSCustomObject]@{
            IsValid        = $false
            Reason         = "StorageRoot must be a drive-qualified Windows path (e.g. D:\HyperV\corp-it-ops-lab): '$Path'"
            DriveLetter    = ''
            NormalizedPath = $trimmed
        }
    }

    $driveLetter = $Matches[1].ToUpperInvariant()
    $normalized = if ($trimmed -match '^[A-Za-z]:[\\/]+$') {
        "${driveLetter}:\"
    }
    else {
        $trimmed.TrimEnd('\', '/')
    }

    if ($driveLetter -eq 'C' -and -not $AllowSystemDrive) {
        return [PSCustomObject]@{
            IsValid        = $false
            Reason         = 'C: drive is prohibited by WO-01/WO-04. Use an SSD path under D:\ or E:\ (override only with -AllowSystemDrive).'
            DriveLetter    = $driveLetter
            NormalizedPath = $normalized
        }
    }

    return [PSCustomObject]@{
        IsValid        = $true
        Reason         = ''
        DriveLetter    = $driveLetter
        NormalizedPath = $normalized
    }
}

function Test-HyperVHostPrerequisite {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter()]
        [switch]$SkipAdminCheck
    )

    $messages = New-Object System.Collections.Generic.List[string]
    $isWindowsHost = ($env:OS -eq 'Windows_NT')
    if (-not $isWindowsHost) {
        $messages.Add('Windows Hyper-V host is required ($env:OS is not Windows_NT).')
    }

    $isAdmin = $false
    if ($isWindowsHost) {
        if ($SkipAdminCheck) {
            $isAdmin = $true
        }
        else {
            try {
                $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                $principal = New-Object Security.Principal.WindowsPrincipal($identity)
                $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            }
            catch {
                $isAdmin = $false
            }
            if (-not $isAdmin) {
                $messages.Add('Administrator privileges are required. Re-run PowerShell as Administrator.')
            }
        }
    }

    $hasHyperV = ($null -ne (Get-Command -Name 'New-VM' -ErrorAction SilentlyContinue)) -and
                 ($null -ne (Get-Command -Name 'New-VMSwitch' -ErrorAction SilentlyContinue))
    if (-not $hasHyperV) {
        $messages.Add('Hyper-V PowerShell module (New-VM / New-VMSwitch) is not available.')
    }

    $hasNetNat = ($null -ne (Get-Command -Name 'New-NetNat' -ErrorAction SilentlyContinue))
    if (-not $hasNetNat) {
        $messages.Add('NetNat PowerShell module (New-NetNat) is not available.')
    }

    $ready = $isWindowsHost -and $isAdmin -and $hasHyperV -and $hasNetNat
    return [PSCustomObject]@{
        IsWindows       = $isWindowsHost
        IsAdmin         = $isAdmin
        HasHyperVModule = $hasHyperV
        HasNetNatModule = $hasNetNat
        Ready           = $ready
        Messages        = $messages.ToArray()
    }
}

function Get-LabDriveMediaWarning {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$DriveLetter
    )

    $letter = $DriveLetter.Trim().TrimEnd(':').ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($letter)) {
        return ''
    }

    if ($null -eq (Get-Command -Name 'Get-Partition' -ErrorAction SilentlyContinue) -or
        $null -eq (Get-Command -Name 'Get-PhysicalDisk' -ErrorAction SilentlyContinue)) {
        return ''
    }

    try {
        $partition = Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $partition) {
            return ''
        }

        $physDisk = $null
        if ($null -ne (Get-Command -Name 'Get-Disk' -ErrorAction SilentlyContinue)) {
            $disk = Get-Disk -Number $partition.DiskNumber -ErrorAction SilentlyContinue
            if ($null -ne $disk) {
                $physDisk = $disk | Get-PhysicalDisk -ErrorAction SilentlyContinue | Select-Object -First 1
            }
        }
        if ($null -eq $physDisk) {
            $physDisk = Get-PhysicalDisk -ErrorAction SilentlyContinue |
                Where-Object { "$($_.DeviceId)" -eq "$($partition.DiskNumber)" } |
                Select-Object -First 1
        }

        if ($null -ne $physDisk -and "$($physDisk.MediaType)" -eq 'HDD') {
            return "주의: ${letter}: 드라이브의 MediaType이 HDD로 감지되었습니다. WO-01/WO-04 권장 사항에 따라 SSD 경로 사용을 권장합니다."
        }
    }
    catch {
        return ''
    }

    return ''
}

function Initialize-LabInternalSwitch {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$SwitchName
    )

    $existing = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ("$($existing.SwitchType)" -ne 'Internal') {
            Write-Warning "Existing VMSwitch '$SwitchName' has SwitchType '$($existing.SwitchType)' instead of 'Internal'."
        }
        return [PSCustomObject]@{
            SwitchName = $SwitchName
            SwitchType = "$($existing.SwitchType)"
            Status     = 'EXISTS'
        }
    }

    if ($PSCmdlet.ShouldProcess($SwitchName, 'Create Hyper-V Internal VMSwitch')) {
        New-VMSwitch -Name $SwitchName -SwitchType Internal | Out-Null
        return [PSCustomObject]@{
            SwitchName = $SwitchName
            SwitchType = 'Internal'
            Status     = 'CREATED'
        }
    }

    return [PSCustomObject]@{
        SwitchName = $SwitchName
        SwitchType = 'Internal'
        Status     = 'WHATIF'
    }
}

function Initialize-LabExternalSwitch {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$SwitchName,

        [Parameter()]
        [string]$NetAdapterName = '',

        [Parameter()]
        [bool]$AllowManagementOS = $true
    )

    $existing = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        return [PSCustomObject]@{
            SwitchName     = $SwitchName
            SwitchType     = "$($existing.SwitchType)"
            NetAdapterName = $NetAdapterName
            Status         = 'EXISTS'
        }
    }

    if ([string]::IsNullOrWhiteSpace($NetAdapterName)) {
        throw "External switch '$SwitchName' requires -ExternalNetAdapterName (or use -WanSwitchMode InternalNat)."
    }

    $hostAdapter = Get-NetAdapter -Name $NetAdapterName -ErrorAction SilentlyContinue
    if ($null -eq $hostAdapter) {
        throw "Host network adapter '$NetAdapterName' was not found. Run Get-NetAdapter to check available physical adapter names."
    }

    if ($PSCmdlet.ShouldProcess($SwitchName, "Create Hyper-V External VMSwitch on '$NetAdapterName'")) {
        New-VMSwitch -Name $SwitchName -NetAdapterName $NetAdapterName -AllowManagementOS $AllowManagementOS | Out-Null
        return [PSCustomObject]@{
            SwitchName     = $SwitchName
            SwitchType     = 'External'
            NetAdapterName = $NetAdapterName
            Status         = 'CREATED'
        }
    }

    return [PSCustomObject]@{
        SwitchName     = $SwitchName
        SwitchType     = 'External'
        NetAdapterName = $NetAdapterName
        Status         = 'WHATIF'
    }
}

function Initialize-LabNatSwitch {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$SwitchName,

        [Parameter(Mandatory)]
        [string]$GatewayIp,

        [Parameter()]
        [int]$PrefixLength = 24,

        [Parameter(Mandatory)]
        [string]$NatName,

        [Parameter(Mandatory)]
        [string]$NatSubnet,

        [Parameter()]
        [switch]$ReplaceExistingNat,

        [Parameter()]
        [int]$AdapterRetryCount = 5,

        [Parameter()]
        [int]$AdapterRetryDelaySeconds = 1
    )

    $switchResult = Initialize-LabInternalSwitch -SwitchName $SwitchName
    $expectedAdapterName = "vEthernet ($SwitchName)"

    $adapter = $null
    $maxAttempts = if ($switchResult.Status -eq 'CREATED') { [Math]::Max(1, $AdapterRetryCount) } else { 1 }
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $adapter = Get-NetAdapter -Name $expectedAdapterName -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $adapter) {
            $adapter = Get-NetAdapter -ErrorAction SilentlyContinue |
                Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['Name'] -and $_.Name -like "*($SwitchName)*" } |
                Select-Object -First 1
        }
        if ($null -ne $adapter) {
            break
        }
        if ($attempt -lt $maxAttempts -and $AdapterRetryDelaySeconds -gt 0) {
            Start-Sleep -Seconds $AdapterRetryDelaySeconds
        }
    }

    $ipStatus = 'SKIPPED'
    if ($null -eq $adapter) {
        if ($switchResult.Status -eq 'WHATIF') {
            $null = $PSCmdlet.ShouldProcess($expectedAdapterName, "Assign gateway IP $GatewayIp/$PrefixLength")
            $ipStatus = 'WHATIF'
        }
        else {
            throw "Virtual adapter '$expectedAdapterName' was not found after creating switch '$SwitchName'."
        }
    }
    else {
        $existingIp = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['IPAddress'] -and $_.IPAddress -eq $GatewayIp -and [int]$_.PrefixLength -eq $PrefixLength } |
            Select-Object -First 1

        if ($null -ne $existingIp) {
            $ipStatus = 'EXISTS'
        }
        elseif ($PSCmdlet.ShouldProcess($adapter.Name, "Assign gateway IP $GatewayIp/$PrefixLength")) {
            New-NetIPAddress -IPAddress $GatewayIp -PrefixLength $PrefixLength -InterfaceIndex $adapter.ifIndex | Out-Null
            $ipStatus = 'CREATED'
        }
        else {
            $ipStatus = 'WHATIF'
        }
    }

    $existingNats = @(Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['InternalIPInterfaceAddressPrefix'] })
    $matchingNat = $existingNats | Where-Object { $_.InternalIPInterfaceAddressPrefix -eq $NatSubnet } | Select-Object -First 1
    $conflictingNats = @($existingNats | Where-Object { $_.InternalIPInterfaceAddressPrefix -ne $NatSubnet })
    $removedNats = New-Object System.Collections.Generic.List[string]

    if ($conflictingNats.Count -gt 0) {
        $conflictSummary = ($conflictingNats | ForEach-Object { "$($_.Name) ($($_.InternalIPInterfaceAddressPrefix))" }) -join ', '
        if (-not $ReplaceExistingNat) {
            throw "Windows 11 Hyper-V WinNAT supports only one active NetNat subnet at a time. Conflicting NetNat found: $conflictSummary. Re-run with -ReplaceExistingNat to replace it, or use -WanSwitchMode External."
        }

        foreach ($conflictNat in $conflictingNats) {
            if ($PSCmdlet.ShouldProcess($conflictNat.Name, "Remove conflicting NetNat ($($conflictNat.InternalIPInterfaceAddressPrefix))")) {
                Remove-NetNat -Name $conflictNat.Name -Confirm:$false
                $removedNats.Add($conflictNat.Name)
            }
        }
    }

    $natStatus = 'EXISTS'
    if ($null -eq $matchingNat) {
        if ($PSCmdlet.ShouldProcess($NatName, "Create NetNat for $NatSubnet")) {
            New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix $NatSubnet | Out-Null
            $natStatus = 'CREATED'
        }
        else {
            $natStatus = 'WHATIF'
        }
    }

    return [PSCustomObject]@{
        SwitchName   = $SwitchName
        SwitchStatus = $switchResult.Status
        GatewayIp    = "$GatewayIp/$PrefixLength"
        IpStatus     = $ipStatus
        NatName      = $NatName
        NatSubnet    = $NatSubnet
        NatStatus    = $natStatus
        RemovedNats  = $removedNats.ToArray()
    }
}

function Test-LabPath {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    try {
        return (Test-Path -LiteralPath $Path -ErrorAction Stop)
    }
    catch {
        if ($_.Exception -is [System.Management.Automation.DriveNotFoundException] -or
            ($null -ne $_.Exception.InnerException -and $_.Exception.InnerException -is [System.Management.Automation.DriveNotFoundException])) {
            return $false
        }
        throw
    }
}

function Join-LabChildPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Parent,

        [Parameter(Mandatory)]
        [string]$Child
    )

    if ($Parent -match '^[A-Za-z]:[\\/]') {
        $cleanParent = $Parent.TrimEnd('\', '/')
        $cleanChild = $Child.TrimStart('\', '/')
        return "$cleanParent\$cleanChild"
    }

    return (Join-Path -Path $Parent -ChildPath $Child)
}

function Initialize-LabStorageDirectory {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-LabPath -Path $Path)) {
        if ($PSCmdlet.ShouldProcess($Path, 'Create Hyper-V storage directory')) {
            New-Item -ItemType Directory -Path $Path -Force | Out-Null
        }
    }
}

function Set-LabVmBootDevice {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$VmName,

        [Parameter(Mandatory)]
        [object]$BootDevice
    )

    if ($PSCmdlet.ShouldProcess($VmName, 'Set Hyper-V first boot device')) {
        Set-VMFirmware -VMName $VmName -FirstBootDevice $BootDevice
    }
}

function Initialize-LabVm {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$VmName,

        [Parameter(Mandatory)]
        [string]$StorageRoot,

        [Parameter(Mandatory)]
        [int]$ProcessorCount,

        [Parameter(Mandatory)]
        [long]$MemoryStartupBytes,

        [Parameter(Mandatory)]
        [long]$OsDiskSizeBytes,

        [Parameter()]
        [long]$DataDiskSizeBytes = 0,

        [Parameter(Mandatory)]
        [string]$PrimarySwitchName,

        [Parameter()]
        [string]$PrimaryAdapterName = 'LAN',

        [Parameter()]
        [string]$SecondarySwitchName = '',

        [Parameter()]
        [string]$SecondaryAdapterName = 'LAN',

        [Parameter()]
        [ValidateSet('On', 'Off')]
        [string]$SecureBoot = 'On',

        [Parameter()]
        [string]$SecureBootTemplate = '',

        [Parameter()]
        [switch]$EnableTpm,

        [Parameter()]
        [int]$AccessVlanId = 0,

        [Parameter()]
        [string]$TrunkAllowedVlanIdList = '',

        [Parameter()]
        [int]$TrunkNativeVlanId = 1,

        [Parameter()]
        [string]$TrunkAdapterName = 'LAN',

        [Parameter()]
        [string]$IsoPath = '',

        [Parameter()]
        [switch]$SkipIsoCheck,

        [Parameter()]
        [switch]$ReconfigureExistingNetwork
    )

    if ($EnableTpm -and $SecureBoot -ne 'On') {
        throw "Virtual TPM requires SecureBoot 'On' (VM: $VmName)."
    }

    if (-not [string]::IsNullOrWhiteSpace($IsoPath) -and -not $SkipIsoCheck) {
        if (-not (Test-LabPath -Path $IsoPath)) {
            throw "ISO file not found for VM '$VmName': $IsoPath"
        }
    }

    $existingVm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
    if ($null -ne $existingVm) {
        if (-not $ReconfigureExistingNetwork) {
            return [PSCustomObject]@{
                VmName                 = $VmName
                Status                 = 'EXISTS'
                PrimarySwitch          = $PrimarySwitchName
                SecondarySwitch        = $SecondarySwitchName
                AccessVlanId           = $AccessVlanId
                TrunkAllowedVlanIdList = $TrunkAllowedVlanIdList
                EnableTpm              = [bool]$EnableTpm
                SecureBoot             = $SecureBoot
                OsVhdxPath             = ''
                DataVhdxPath           = ''
                IsoAttached            = ''
            }
        }

        if ($PSCmdlet.ShouldProcess($VmName, 'Reconfigure switch and VLAN settings on existing VM')) {
            $adapters = @(Get-VMNetworkAdapter -VMName $VmName -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
            if ($adapters.Count -eq 0) {
                throw "Existing VM '$VmName' has no network adapters to reconfigure."
            }

            $primaryNic = $adapters | Where-Object { $_.Name -eq $PrimaryAdapterName } | Select-Object -First 1
            if ($null -eq $primaryNic) {
                $primaryNic = $adapters[0]
            }
            if ($primaryNic.Name -ne $PrimaryAdapterName) {
                Rename-VMNetworkAdapter -VMName $VmName -Name $primaryNic.Name -NewName $PrimaryAdapterName
            }
            Connect-VMNetworkAdapter -VMName $VmName -Name $PrimaryAdapterName -SwitchName $PrimarySwitchName

            if (-not [string]::IsNullOrWhiteSpace($SecondarySwitchName)) {
                $secondaryNic = $adapters | Where-Object { $_.Name -eq $SecondaryAdapterName } | Select-Object -First 1
                if ($null -eq $secondaryNic) {
                    Add-VMNetworkAdapter -VMName $VmName -Name $SecondaryAdapterName -SwitchName $SecondarySwitchName | Out-Null
                }
                else {
                    Connect-VMNetworkAdapter -VMName $VmName -Name $SecondaryAdapterName -SwitchName $SecondarySwitchName
                }
            }

            if ($AccessVlanId -gt 0) {
                Set-VMNetworkAdapterVlan -VMName $VmName -VMNetworkAdapterName $PrimaryAdapterName -Access -VlanId $AccessVlanId
            }
            if (-not [string]::IsNullOrWhiteSpace($TrunkAllowedVlanIdList)) {
                Set-VMNetworkAdapterVlan -VMName $VmName -VMNetworkAdapterName $TrunkAdapterName -Trunk -AllowedVlanIdList $TrunkAllowedVlanIdList -NativeVlanId $TrunkNativeVlanId
            }

            return [PSCustomObject]@{
                VmName                 = $VmName
                Status                 = 'NETWORK_UPDATED'
                PrimarySwitch          = $PrimarySwitchName
                SecondarySwitch        = $SecondarySwitchName
                AccessVlanId           = $AccessVlanId
                TrunkAllowedVlanIdList = $TrunkAllowedVlanIdList
                EnableTpm              = [bool]$EnableTpm
                SecureBoot             = $SecureBoot
                OsVhdxPath             = ''
                DataVhdxPath           = ''
                IsoAttached            = ''
            }
        }

        return [PSCustomObject]@{
            VmName                 = $VmName
            Status                 = 'WHATIF'
            PrimarySwitch          = $PrimarySwitchName
            SecondarySwitch        = $SecondarySwitchName
            AccessVlanId           = $AccessVlanId
            TrunkAllowedVlanIdList = $TrunkAllowedVlanIdList
            EnableTpm              = [bool]$EnableTpm
            SecureBoot             = $SecureBoot
            OsVhdxPath             = ''
            DataVhdxPath           = ''
            IsoAttached            = ''
        }
    }

    $vmConfigRoot = Join-LabChildPath -Parent $StorageRoot -Child 'VMs'
    $vhdxRoot = Join-LabChildPath -Parent $StorageRoot -Child 'VHDX'
    $vhdxDir = Join-LabChildPath -Parent $vhdxRoot -Child $VmName
    $osVhdxPath = Join-LabChildPath -Parent $vhdxDir -Child "$VmName-OS.vhdx"
    $dataVhdxPath = if ($DataDiskSizeBytes -gt 0) { Join-LabChildPath -Parent $vhdxDir -Child "$VmName-Data.vhdx" } else { '' }

    if (Test-LabPath -Path $osVhdxPath) {
        throw "Orphaned OS VHDX already exists at '$osVhdxPath' for absent VM '$VmName'. Remove or move it before provisioning."
    }
    if (-not [string]::IsNullOrWhiteSpace($dataVhdxPath) -and (Test-LabPath -Path $dataVhdxPath)) {
        throw "Orphaned Data VHDX already exists at '$dataVhdxPath' for absent VM '$VmName'. Remove or move it before provisioning."
    }

    if ($PSCmdlet.ShouldProcess($VmName, "Create Gen2 Hyper-V VM under '$StorageRoot'")) {
        Initialize-LabStorageDirectory -Path $vmConfigRoot
        Initialize-LabStorageDirectory -Path $vhdxDir

        New-VM -Name $VmName -MemoryStartupBytes $MemoryStartupBytes -Generation 2 -Path $vmConfigRoot -NewVHDPath $osVhdxPath -NewVHDSizeBytes $OsDiskSizeBytes -SwitchName $PrimarySwitchName | Out-Null
        Set-VM -Name $VmName -ProcessorCount $ProcessorCount -CheckpointType Standard | Out-Null
        Set-VMMemory -VMName $VmName -DynamicMemoryEnabled $false | Out-Null

        # Inspect adapter name dynamically so localized Windows host names work cleanly via string parameters.
        $primaryNic = Get-VMNetworkAdapter -VMName $VmName | Select-Object -First 1
        if ($null -ne $primaryNic -and $primaryNic.Name -ne $PrimaryAdapterName) {
            Rename-VMNetworkAdapter -VMName $VmName -Name $primaryNic.Name -NewName $PrimaryAdapterName
        }

        if (-not [string]::IsNullOrWhiteSpace($SecondarySwitchName)) {
            Add-VMNetworkAdapter -VMName $VmName -Name $SecondaryAdapterName -SwitchName $SecondarySwitchName | Out-Null
        }

        if ($AccessVlanId -gt 0) {
            Set-VMNetworkAdapterVlan -VMName $VmName -VMNetworkAdapterName $PrimaryAdapterName -Access -VlanId $AccessVlanId
        }
        if (-not [string]::IsNullOrWhiteSpace($TrunkAllowedVlanIdList)) {
            Set-VMNetworkAdapterVlan -VMName $VmName -VMNetworkAdapterName $TrunkAdapterName -Trunk -AllowedVlanIdList $TrunkAllowedVlanIdList -NativeVlanId $TrunkNativeVlanId
        }

        # Firmware template/SecureBoot MUST be configured before enabling vTPM.
        if ($SecureBoot -eq 'On' -and -not [string]::IsNullOrWhiteSpace($SecureBootTemplate)) {
            Set-VMFirmware -VMName $VmName -EnableSecureBoot On -SecureBootTemplate $SecureBootTemplate
        }
        else {
            Set-VMFirmware -VMName $VmName -EnableSecureBoot $SecureBoot
        }

        if ($DataDiskSizeBytes -gt 0) {
            New-VHD -Path $dataVhdxPath -SizeBytes $DataDiskSizeBytes -Dynamic | Out-Null
            Add-VMHardDiskDrive -VMName $VmName -Path $dataVhdxPath | Out-Null
        }

        if (-not [string]::IsNullOrWhiteSpace($IsoPath)) {
            Add-VMDvdDrive -VMName $VmName -Path $IsoPath | Out-Null
            $dvdDrive = Get-VMDvdDrive -VMName $VmName | Select-Object -First 1
            if ($null -ne $dvdDrive) {
                Set-LabVmBootDevice -VmName $VmName -BootDevice $dvdDrive
            }
        }

        if ($EnableTpm) {
            Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
            Enable-VMTPM -VMName $VmName
        }

        return [PSCustomObject]@{
            VmName                 = $VmName
            Status                 = 'CREATED'
            PrimarySwitch          = $PrimarySwitchName
            SecondarySwitch        = $SecondarySwitchName
            AccessVlanId           = $AccessVlanId
            TrunkAllowedVlanIdList = $TrunkAllowedVlanIdList
            EnableTpm              = [bool]$EnableTpm
            SecureBoot             = $SecureBoot
            OsVhdxPath             = $osVhdxPath
            DataVhdxPath           = $dataVhdxPath
            IsoAttached            = $IsoPath
        }
    }

    return [PSCustomObject]@{
        VmName                 = $VmName
        Status                 = 'WHATIF'
        PrimarySwitch          = $PrimarySwitchName
        SecondarySwitch        = $SecondarySwitchName
        AccessVlanId           = $AccessVlanId
        TrunkAllowedVlanIdList = $TrunkAllowedVlanIdList
        EnableTpm              = [bool]$EnableTpm
        SecureBoot             = $SecureBoot
        OsVhdxPath             = $osVhdxPath
        DataVhdxPath           = $dataVhdxPath
        IsoAttached            = $IsoPath
    }
}
