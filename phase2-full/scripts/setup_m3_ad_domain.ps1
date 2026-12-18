<#
.SYNOPSIS
    Idempotent Phase 2 M3 (WO-05) Active Directory Domain Services, DNS, NTP, RBAC, and GPO setup script for CORP-DC-01.

.DESCRIPTION
    Configures CORP-DC-01 (10.10.20.10, VLAN 20) in two explicit stages:
      - Promote: Sets static IP (10.10.20.10/24, GW 10.10.20.1), renames host to CORP-DC-01 if needed,
        installs AD-Domain-Services / DNS / GPMC, and promotes the corp.internal forest.
      - ProvisionDirectory: Configures DNS forwarder (1.1.1.1) and external NTP (time.cloudflare.com),
        creates CorpOps OUs, 6 RBAC security groups (G_IT, G_Sales, G_Design, G_Prod, G_WH, G_Admin),
        domain test accounts, svc_backup (in Remote Management Users, outside Domain Admins),
        verifies SoD (it_daily not in Domain Admins), creates and links GPO CORP-Baseline-Workstation,
        and writes structured JSON verification evidence.

.PARAMETER Action
    Execution phase on CORP-DC-01: 'Promote' or 'ProvisionDirectory'.

.PARAMETER ComputerName
    Target NetBIOS computer name for the Domain Controller. Defaults to 'CORP-DC-01'.

.PARAMETER DomainName
    Active Directory DNS domain name. Defaults to 'corp.internal'.

.PARAMETER DomainNetbiosName
    Active Directory NetBIOS domain name. Defaults to 'CORP'.

.PARAMETER IpAddress
    Static IPv4 address for CORP-DC-01. Defaults to '10.10.20.10'.

.PARAMETER PrefixLength
    IPv4 subnet prefix length. Defaults to 24.

.PARAMETER DefaultGateway
    Default gateway IPv4 address. Defaults to '10.10.20.1'.

.PARAMETER ExternalDnsForwarder
    External DNS forwarder IPv4 address. Defaults to '1.1.1.1'.

.PARAMETER NtpPeerList
    External NTP manual peer list for w32tm. Defaults to 'time.cloudflare.com,0x8'.

.PARAMETER SafeModePassword
    Directory Services Restore Mode (DSRM) password as SecureString (required for -Action Promote).

.PARAMETER DefaultUserPassword
    Password as SecureString assigned to standard domain test accounts (required for -Action ProvisionDirectory).

.PARAMETER ServiceAccountPassword
    Password as SecureString assigned to svc_backup (required for -Action ProvisionDirectory).

.PARAMETER LogDir
    Directory to save JSON verification evidence. Defaults to phase2-full\evidence\ad_setup.

.EXAMPLE
    .\setup_m3_ad_domain.ps1 -Action Promote -SafeModePassword $dsrmPw

.EXAMPLE
    .\setup_m3_ad_domain.ps1 -Action ProvisionDirectory -DefaultUserPassword $userPw -ServiceAccountPassword $svcPw
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Promote', 'ProvisionDirectory')]
    [string]$Action,

    [Parameter()]
    [string]$ComputerName = 'CORP-DC-01',

    [Parameter()]
    [string]$DomainName = 'corp.internal',

    [Parameter()]
    [string]$DomainNetbiosName = 'CORP',

    [Parameter()]
    [string]$IpAddress = '10.10.20.10',

    [Parameter()]
    [ValidateRange(1, 32)]
    [int]$PrefixLength = 24,

    [Parameter()]
    [string]$DefaultGateway = '10.10.20.1',

    [Parameter()]
    [string]$ExternalDnsForwarder = '1.1.1.1',

    [Parameter()]
    [string]$NtpPeerList = 'time.cloudflare.com,0x8',

    [Parameter()]
    [SecureString]$SafeModePassword,

    [Parameter()]
    [SecureString]$DefaultUserPassword,

    [Parameter()]
    [SecureString]$ServiceAccountPassword,

    [Parameter()]
    [string]$LogDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($LogDir)) {
    $LogDir = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'evidence') 'ad_setup'
}

function Set-DcNetworkBaseline {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$Ip,

        [Parameter(Mandatory)]
        [int]$Prefix,

        [Parameter(Mandatory)]
        [string]$Gateway,

        [Parameter(Mandatory)]
        [string[]]$DnsServers
    )

    $nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Sort-Object ifIndex | Select-Object -First 1
    if ($null -eq $nic) {
        throw 'No active (Up) network adapter found on host.'
    }

    if ($PSCmdlet.ShouldProcess($nic.Name, "Configure static IPv4 $Ip/$Prefix (GW=$Gateway, DNS=$($DnsServers -join ','))")) {
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled -ErrorAction SilentlyContinue

        $existingIps = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        $hasTargetIp = $false
        foreach ($addr in $existingIps) {
            if ($addr.IPAddress -eq $Ip -and [int]$addr.PrefixLength -eq $Prefix) {
                $hasTargetIp = $true
            }
            else {
                Remove-NetIPAddress -InputObject $addr -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
        if (-not $hasTargetIp) {
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $Ip -PrefixLength $Prefix -DefaultGateway $Gateway | Out-Null
        }

        $existingRoutes = @(Get-NetRoute -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
        $hasTargetGw = $false
        foreach ($route in $existingRoutes) {
            if ($route.NextHop -eq $Gateway) {
                $hasTargetGw = $true
            }
            else {
                Remove-NetRoute -InputObject $route -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
        if (-not $hasTargetGw) {
            New-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -NextHop $Gateway | Out-Null
        }

        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DnsServers
        Get-NetConnectionProfile -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
        Enable-NetFirewallRule -Name 'FPS-ICMP4-ERQ-In', 'FPS-SMB-In-TCP' -ErrorAction SilentlyContinue
        Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
    }
}

function Initialize-LabAdOu {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$OuName,

        [Parameter(Mandatory)]
        [string]$ParentPath
    )

    $targetDn = "OU=$OuName,$ParentPath"
    $existing = $null
    try {
        $existing = Get-ADOrganizationalUnit -Identity $targetDn -ErrorAction Stop
    }
    catch {
        $existing = $null
    }
    if ($null -eq $existing) {
        if ($PSCmdlet.ShouldProcess($targetDn, 'Create Active Directory OU')) {
            New-ADOrganizationalUnit -Name $OuName -Path $ParentPath -ProtectedFromAccidentalDeletion:$true | Out-Null
            Write-Verbose "[CREATED] OU: $targetDn"
        }
    }
    else {
        Write-Verbose "[OK] OU exists: $targetDn"
    }
    return $targetDn
}

function Set-LabAdSecurityGroup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$GroupName,

        [Parameter(Mandatory)]
        [string]$OuPath,

        [Parameter(Mandatory)]
        [string]$Description
    )

    $existing = Get-ADGroup -Filter "SamAccountName -eq '$GroupName'" -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        if ($PSCmdlet.ShouldProcess($GroupName, "Create AD Global Security group in $OuPath")) {
            New-ADGroup -Name $GroupName -SamAccountName $GroupName -GroupScope Global -GroupCategory Security -Path $OuPath -Description $Description | Out-Null
            Write-Output "[CREATED] AD Group: $GroupName"
        }
    }
    else {
        Write-Output "[OK] AD Group exists: $GroupName"
    }
}

function Set-LabAdAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$SamAccountName,

        [Parameter(Mandatory)]
        [string]$DisplayName,

        [Parameter(Mandatory)]
        [string]$OuPath,

        [Parameter(Mandatory)]
        [string]$DnsDomainName,

        [Parameter(Mandatory)]
        [SecureString]$AccountSecret,

        [Parameter()]
        [string[]]$MemberOfGroups = @()
    )

    $existing = Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -ErrorAction SilentlyContinue
    $upn = "${SamAccountName}@${DnsDomainName}"
    if ($null -eq $existing) {
        if ($PSCmdlet.ShouldProcess($SamAccountName, "Create AD user in $OuPath")) {
            New-ADUser `
                -Name $SamAccountName `
                -SamAccountName $SamAccountName `
                -UserPrincipalName $upn `
                -DisplayName $DisplayName `
                -Path $OuPath `
                -AccountPassword $AccountSecret `
                -Enabled $true `
                -PasswordNeverExpires $true `
                -ChangePasswordAtLogon $false | Out-Null
            Write-Output "[CREATED] AD User: $upn"
        }
    }
    else {
        if ($PSCmdlet.ShouldProcess($SamAccountName, 'Reconcile existing AD user password and flags')) {
            Set-ADAccountPassword -Identity $SamAccountName -Reset -NewPassword $AccountSecret
            Set-ADUser -Identity $SamAccountName -Enabled $true -PasswordNeverExpires $true -ChangePasswordAtLogon $false -DisplayName $DisplayName
            Write-Output "[OK] AD User reconciled: $upn"
        }
    }

    foreach ($grp in $MemberOfGroups) {
        $members = @(Get-ADGroupMember -Identity $grp -ErrorAction SilentlyContinue | ForEach-Object { $_.SamAccountName })
        if ($members -notcontains $SamAccountName) {
            if ($PSCmdlet.ShouldProcess("${grp}:${SamAccountName}", 'Add user to AD group')) {
                Add-ADGroupMember -Identity $grp -Members $SamAccountName
                Write-Output "[ADDED] $SamAccountName -> $grp"
            }
        }
    }
}

function Set-LabBaselineGpo {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$GpoName,

        [Parameter(Mandatory)]
        [string]$TargetDn
    )

    $gpo = $null
    try {
        $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    }
    catch {
        $gpo = $null
    }
    if ($null -eq $gpo) {
        if ($PSCmdlet.ShouldProcess($GpoName, 'Create baseline GPO')) {
            $gpo = New-GPO -Name $GpoName -Comment 'Baseline GPO verified via gpresult /r in Phase 2 WO-05'
            Write-Output "[CREATED] GPO: $GpoName"
        }
    }
    else {
        Write-Output "[OK] GPO exists: $GpoName"
    }

    if ($PSCmdlet.ShouldProcess($GpoName, 'Set HKLM\SOFTWARE\CorpItOpsLab\BaselineVersion registry setting')) {
        Set-GPRegistryValue `
            -Name $GpoName `
            -Key 'HKLM\SOFTWARE\CorpItOpsLab' `
            -ValueName 'BaselineVersion' `
            -Type String `
            -Value 'M3-1.0' | Out-Null
    }

    $inheritance = Get-GPInheritance -Target $TargetDn
    $linked = @($inheritance.GpoLinks | Where-Object { $_.DisplayName -eq $GpoName })
    if ($linked.Count -eq 0) {
        if ($PSCmdlet.ShouldProcess("$GpoName -> $TargetDn", 'Link GPO to domain root')) {
            New-GPLink -Name $GpoName -Target $TargetDn -LinkEnabled Yes | Out-Null
            Write-Output "[LINKED] GPO '$GpoName' -> $TargetDn"
        }
    }
    else {
        Write-Output "[OK] GPO already linked: $GpoName -> $TargetDn"
    }
}

function Invoke-AdPromotion {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$TargetComputerName,

        [Parameter(Mandatory)]
        [string]$TargetDomainName,

        [Parameter(Mandatory)]
        [string]$TargetNetbiosName,

        [Parameter(Mandatory)]
        [string]$TargetIp,

        [Parameter(Mandatory)]
        [int]$TargetPrefix,

        [Parameter(Mandatory)]
        [string]$TargetGateway,

        [Parameter(Mandatory)]
        [string]$ForwarderDns,

        [Parameter()]
        [SecureString]$DsrmPassword
    )

    Set-DcNetworkBaseline -Ip $TargetIp -Prefix $TargetPrefix -Gateway $TargetGateway -DnsServers @($ForwarderDns)

    if ($env:COMPUTERNAME -ne $TargetComputerName) {
        if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Rename computer to '$TargetComputerName' and restart")) {
            Rename-Computer -NewName $TargetComputerName -Force -Restart
            Write-Output "[REBOOT_REQUIRED] Renamed host to $TargetComputerName; re-run with -Action Promote after reboot."
        }
        return
    }

    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if ([int]$cs.DomainRole -ge 4) {
        Write-Output "[OK] Already promoted as Domain Controller ($($cs.Domain))."
        return
    }

    if ($null -eq $DsrmPassword) {
        throw 'SafeModePassword (-SafeModePassword) is required to promote the Active Directory forest.'
    }

    if ($PSCmdlet.ShouldProcess($TargetDomainName, 'Install AD-Domain-Services/DNS/GPMC and promote AD forest')) {
        Write-Output "[STEP] Installing Windows Features: AD-Domain-Services, DNS, GPMC..."
        $featRes = Install-WindowsFeature -Name 'AD-Domain-Services', 'DNS', 'GPMC' -IncludeManagementTools
        if (-not $featRes.Success) {
            throw 'Failed to install AD-Domain-Services / DNS / GPMC features.'
        }

        Write-Output "[STEP] Promoting forest '$TargetDomainName' (NetBIOS '$TargetNetbiosName')... VM will reboot automatically."
        Install-ADDSForest `
            -DomainName $TargetDomainName `
            -DomainNetbiosName $TargetNetbiosName `
            -InstallDns:$true `
            -SafeModeAdministratorPassword $DsrmPassword `
            -NoRebootOnCompletion:$false `
            -Force
    }
}

function Invoke-DirectoryProvision {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$TargetDomainName,

        [Parameter(Mandatory)]
        [string]$TargetIp,

        [Parameter(Mandatory)]
        [int]$TargetPrefix,

        [Parameter(Mandatory)]
        [string]$TargetGateway,

        [Parameter(Mandatory)]
        [string]$ForwarderDns,

        [Parameter(Mandatory)]
        [string]$ManualNtpPeers,

        [Parameter(Mandatory)]
        [string]$EvidenceLogDir,

        [Parameter()]
        [SecureString]$UserSecret,

        [Parameter()]
        [SecureString]$ServiceSecret
    )

    if ($null -eq $UserSecret -or $null -eq $ServiceSecret) {
        throw 'Both DefaultUserPassword and ServiceAccountPassword are required for -Action ProvisionDirectory.'
    }

    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if ([int]$cs.DomainRole -lt 4) {
        throw "Host '$env:COMPUTERNAME' is not yet a Domain Controller (DomainRole=$($cs.DomainRole)). Run -Action Promote first."
    }

    Set-DcNetworkBaseline -Ip $TargetIp -Prefix $TargetPrefix -Gateway $TargetGateway -DnsServers @('127.0.0.1')

    Import-Module ActiveDirectory
    Import-Module DnsServer
    Import-Module GroupPolicy

    $adReady = $false
    for ($attempt = 1; $attempt -le 6; $attempt++) {
        try {
            $null = Get-ADDomain -ErrorAction Stop
            $adReady = $true
            break
        }
        catch {
            Start-Sleep -Seconds 5
        }
    }
    if (-not $adReady) {
        throw 'Active Directory Web Services did not respond in time after promotion.'
    }

    $domainDn = ($TargetDomainName.Split('.') | ForEach-Object { "DC=$_" }) -join ','

    if ($PSCmdlet.ShouldProcess($ForwarderDns, 'Configure AD DNS external forwarder')) {
        Set-DnsServerForwarder -IPAddress $ForwarderDns -UseRootHint $true
        Write-Output "[OK] Configured DNS forwarder: $ForwarderDns"
    }

    $ntpStatusLines = @()
    if ($PSCmdlet.ShouldProcess($ManualNtpPeers, 'Configure w32tm external NTP source on PDC Emulator')) {
        & w32tm.exe /config /manualpeerlist:"$ManualNtpPeers" /syncfromflags:manual /reliable:YES /update | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "w32tm /config failed with exit code $LASTEXITCODE"
        }
        Restart-Service -Name 'w32time' -Force
        & w32tm.exe /resync /nowait | Out-Null
        $ntpStatusLines = @(& w32tm.exe /query /status 2>&1 | ForEach-Object { "$_" })
        Write-Output '[OK] Configured w32tm external NTP synchronization.'
    }

    $corpOpsDn = Initialize-LabAdOu -OuName 'CorpOps' -ParentPath $domainDn
    $groupsOuDn = Initialize-LabAdOu -OuName 'CorpGroups' -ParentPath $corpOpsDn
    $usersOuDn = Initialize-LabAdOu -OuName 'CorpUsers' -ParentPath $corpOpsDn
    $svcOuDn = Initialize-LabAdOu -OuName 'CorpServiceAccounts' -ParentPath $corpOpsDn
    $null = Initialize-LabAdOu -OuName 'CorpWorkstations' -ParentPath $corpOpsDn
    $null = Initialize-LabAdOu -OuName 'CorpServers' -ParentPath $corpOpsDn
    Write-Output "[OK] Ensured AD OUs under: $corpOpsDn"

    $groupSpecs = @(
        @{ Name = 'G_IT';     Desc = 'IT Operations daily non-Domain-Admin RBAC group' },
        @{ Name = 'G_Sales';  Desc = 'Overseas Sales RBAC group' },
        @{ Name = 'G_Design'; Desc = 'CAD/CAM Design RBAC group' },
        @{ Name = 'G_Prod';   Desc = 'Production & QC RBAC group' },
        @{ Name = 'G_WH';     Desc = 'Bonded Warehouse RBAC group' },
        @{ Name = 'G_Admin';  Desc = 'HR & Finance RBAC group (SoD isolated from G_IT)' }
    )
    foreach ($gs in $groupSpecs) {
        Set-LabAdSecurityGroup -GroupName $gs.Name -OuPath $groupsOuDn -Description $gs.Desc
    }

    $userSpecs = @(
        @{ Sam = 'prod01';   Display = 'Production Operator 01'; Groups = @('G_Prod') },
        @{ Sam = 'design01'; Display = 'CAD Designer 01';        Groups = @('G_Design') },
        @{ Sam = 'sales01';  Display = 'Overseas Sales 01';      Groups = @('G_Sales') },
        @{ Sam = 'wh01';     Display = 'Warehouse Operator 01';  Groups = @('G_WH') },
        @{ Sam = 'admin01';  Display = 'HR Finance Admin 01';    Groups = @('G_Admin') },
        @{ Sam = 'it_daily'; Display = 'IT Daily Support';       Groups = @('G_IT') }
    )
    foreach ($us in $userSpecs) {
        Set-LabAdAccount `
            -SamAccountName $us.Sam `
            -DisplayName $us.Display `
            -OuPath $usersOuDn `
            -DnsDomainName $TargetDomainName `
            -AccountSecret $UserSecret `
            -MemberOfGroups $us.Groups
    }

    Set-LabAdAccount `
        -SamAccountName 'svc_backup' `
        -DisplayName 'Pull Backup Service Account' `
        -OuPath $svcOuDn `
        -DnsDomainName $TargetDomainName `
        -AccountSecret $ServiceSecret `
        -MemberOfGroups @('Remote Management Users')

    $domainAdminMembers = @(Get-ADGroupMember -Identity 'Domain Admins' -Recursive | ForEach-Object { $_.SamAccountName })
    $itDailyIsDomainAdmin = ($domainAdminMembers -contains 'it_daily')
    if ($itDailyIsDomainAdmin) {
        throw 'SoD violation detected: it_daily must NOT be a member of Domain Admins.'
    }
    Write-Output '[OK] SoD verified: it_daily is excluded from Domain Admins.'

    $gpoName = 'CORP-Baseline-Workstation'
    Set-LabBaselineGpo -GpoName $gpoName -TargetDn $domainDn

    $internalDnsOk = $false
    $externalDnsOk = $false
    try {
        $null = Resolve-DnsName -Name $TargetDomainName -Server '127.0.0.1' -ErrorAction Stop
        $internalDnsOk = $true
    }
    catch {
        $internalDnsOk = $false
    }
    try {
        $null = Resolve-DnsName -Name 'cloudflare.com' -Server '127.0.0.1' -ErrorAction Stop
        $externalDnsOk = $true
    }
    catch {
        $externalDnsOk = $false
    }

    if (-not (Test-Path -LiteralPath $EvidenceLogDir)) {
        New-Item -ItemType Directory -Path $EvidenceLogDir -Force | Out-Null
    }
    $reportPath = Join-Path $EvidenceLogDir ("ad_directory_setup_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
    $report = [PSCustomObject]@{
        timestamp                = (Get-Date).ToString('o')
        computerName             = $env:COMPUTERNAME
        domainName               = $TargetDomainName
        ipAddress                = $TargetIp
        externalDnsForwarder     = $ForwarderDns
        ntpPeerList              = $ManualNtpPeers
        ntpStatus                = $ntpStatusLines
        groups                   = @($groupSpecs | ForEach-Object { $_.Name })
        users                    = @($userSpecs | ForEach-Object { $_.Sam })
        serviceAccount           = 'svc_backup'
        sodItDailyNotDomainAdmin = (-not $itDailyIsDomainAdmin)
        baselineGpo              = $gpoName
        internalDnsResolved      = $internalDnsOk
        externalDnsResolved      = $externalDnsOk
    }
    if ($PSCmdlet.ShouldProcess($reportPath, 'Write AD setup verification JSON')) {
        $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $reportPath -Encoding UTF8
    }

    Write-Output "[OK] AD ProvisionDirectory complete (InternalDNS=$internalDnsOk, ExternalDNS=$externalDnsOk, SoD=True). Log=$reportPath"
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($Action -eq 'Promote') {
            Invoke-AdPromotion `
                -TargetComputerName $ComputerName `
                -TargetDomainName $DomainName `
                -TargetNetbiosName $DomainNetbiosName `
                -TargetIp $IpAddress `
                -TargetPrefix $PrefixLength `
                -TargetGateway $DefaultGateway `
                -ForwarderDns $ExternalDnsForwarder `
                -DsrmPassword $SafeModePassword
        }
        else {
            Invoke-DirectoryProvision `
                -TargetDomainName $DomainName `
                -TargetIp $IpAddress `
                -TargetPrefix $PrefixLength `
                -TargetGateway $DefaultGateway `
                -ForwarderDns $ExternalDnsForwarder `
                -ManualNtpPeers $NtpPeerList `
                -EvidenceLogDir $LogDir `
                -UserSecret $DefaultUserPassword `
                -ServiceSecret $ServiceAccountPassword
        }
        exit 0
    }
    catch {
        Write-Error -Message "AD DS setup ($Action) failed: $($_.Exception.Message)"
        exit 1
    }
}
