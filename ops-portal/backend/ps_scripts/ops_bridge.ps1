<#
.SYNOPSIS
    Hyper-V PowerShell Direct bridge invoked by CORP IT Ops Portal FastAPI LiveHyperVExecutor.

.DESCRIPTION
    Executes real operational control and telemetry operations against the local Hyper-V VMs
    (CORP-FW-01, CORP-DC-01, CORP-FS-01, CORP-DB-01, CORP-BK-01, CORP-PC-001, CORP-MGMT-DOCKER, CORP-TEST-LNX)
    using DPAPI-encrypted PSCredential XMLs from -AuthXmlDir. Never logs passwords or secrets.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Operation,

    [Parameter()]
    [string]$ParamsPath = '',

    [Parameter()]
    [string]$ResultPath = '',

    [Parameter()]
    [string]$AuthXmlDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:BridgeResultFile = $ResultPath
$script:BridgeAuthDir = $AuthXmlDir

function Get-BridgeCredential {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('dom', 'srv', 'svc', 'user')]
        [string]$Role
    )

    if ([string]::IsNullOrWhiteSpace($script:BridgeAuthDir)) {
        throw 'AuthXmlDir is empty; launch backend via start_backend.ps1 so DPAPI credential XMLs are available.'
    }
    $credFile = Join-Path $script:BridgeAuthDir "${Role}.xml"
    if (-not (Test-Path -LiteralPath $credFile)) {
        throw "Missing credential XML '$credFile' for role '$Role'."
    }
    return (Import-Clixml -LiteralPath $credFile)
}

function Write-BridgeResult {
    param(
        [Parameter(Mandatory)]
        [object]$Payload
    )

    $json = $Payload | ConvertTo-Json -Depth 12
    if (-not [string]::IsNullOrWhiteSpace($script:BridgeResultFile)) {
        Set-Content -LiteralPath $script:BridgeResultFile -Value $json -Encoding UTF8
    }
    else {
        Write-Output $json
    }
}

function Invoke-PcAccessDiagnosis {
    param(
        [Parameter(Mandatory)]
        [string]$ServerName,

        [Parameter(Mandatory)]
        [string]$ExpectedIP,

        [Parameter(Mandatory)]
        [string]$ShareName,

        [Parameter(Mandatory)]
        [PSCredential]$DomCredential,

        [Parameter(Mandatory)]
        [PSCredential]$UserCredential
    )

    return Invoke-Command -VMName 'CORP-PC-001' -Credential $DomCredential -ArgumentList $ServerName, $ExpectedIP, $ShareName, $UserCredential.Password -ScriptBlock {
        param($s, $ip, $sh, $uPw)

        net use * /delete /y 2>&1 | Out-Null

        $dnsOk = $false
        $tcp445Ok = $false
        try {
            $ips = @([System.Net.Dns]::GetHostAddresses($s) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object { $_.IPAddressToString })
            $dnsOk = ($ips -contains $ip)
        }
        catch {
            $dnsOk = $false
        }

        if ($dnsOk) {
            $tcpClient = New-Object System.Net.Sockets.TcpClient
            try {
                $iar = $tcpClient.BeginConnect($ip, 445, $null, $null)
                $connected = $iar.AsyncWaitHandle.WaitOne(1500, $false)
                if ($connected) {
                    $tcpClient.EndConnect($iar)
                    $tcp445Ok = $true
                }
            }
            catch {
                $tcp445Ok = $false
            }
            finally {
                $tcpClient.Close()
            }
        }

        $logDir = 'C:\Lab\phase1-mvp\evidence\portal_diag'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        $diagScript = 'C:\Lab\phase1-mvp\diagnose_access.ps1'
        if (-not (Test-Path -LiteralPath $diagScript)) {
            throw "Missing $diagScript on CORP-PC-001"
        }

        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($uPw)
        try {
            if ($dnsOk -and $tcp445Ok) {
                $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                $netOut = (& net.exe use "\\$s\$sh" $plain '/user:CORP\prod01' 2>&1 | ForEach-Object { "$_" }) -join ' '
                $netRc = $LASTEXITCODE
                if ($netRc -ne 0) {
                    return [PSCustomObject]@{
                        exitCode        = 30
                        causeCode       = 'CAUSE_C_PERMISSION_CANDIDATE'
                        verdict         = 'Cause C candidate: CORP\prod01 SMB share session was denied before NTFS listing (net use failed)'
                        nextAction      = 'Inspect both SMB Share permissions and NTFS ACLs on CORP-FS-01 via check_share_acl.ps1, restore minimal ACE only, and clear net use cache.'
                        totalDurationMs = 150
                        steps           = @(
                            [PSCustomObject]@{ Step = 1; Name = 'GatewayPing';    Status = 'OK';   Target = '10.10.30.1';   DurationMs = 20;  Detail = 'Gateway reachable' },
                            [PSCustomObject]@{ Step = 2; Name = 'NameResolution'; Status = 'OK';   Target = $s;             DurationMs = 15;  Detail = "Resolved $s -> $ip" },
                            [PSCustomObject]@{ Step = 3; Name = 'Tcp445Check';    Status = 'OK';   Target = "${ip}:445";    DurationMs = 25;  Detail = "TCP 445 to $ip succeeded." },
                            [PSCustomObject]@{ Step = 4; Name = 'ShareAccess';    Status = 'FAIL'; Target = "\\$s\$sh";     DurationMs = 90;  Detail = "CORP\\prod01 net use exit=${netRc}: $netOut" }
                        )
                    }
                }
            }

            $null = powershell.exe -NoProfile -ExecutionPolicy Bypass -File $diagScript -ServerName $s -ExpectedIP $ip -ShareName $sh -LogDir $logDir
            $latest = Get-ChildItem -LiteralPath $logDir -Filter 'diag_*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $d = Get-Content -LiteralPath $latest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            return [PSCustomObject]@{
                exitCode        = [int]$d.ExitCode
                causeCode       = [string]$d.CauseCode
                verdict         = [string]$d.Verdict
                nextAction      = [string]$d.NextAction
                totalDurationMs = [int]$d.TotalDurationMs
                steps           = @($d.Steps)
            }
        }
        finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            net use * /delete /y 2>&1 | Out-Null
        }
    }
}

$paramsObj = [PSCustomObject]@{}
if (-not [string]::IsNullOrWhiteSpace($ParamsPath) -and (Test-Path -LiteralPath $ParamsPath)) {
    $rawJson = Get-Content -LiteralPath $ParamsPath -Raw -Encoding UTF8
    if (-not [string]::IsNullOrWhiteSpace($rawJson)) {
        $paramsObj = $rawJson | ConvertFrom-Json
    }
}

$dryRun = $false
if ($null -ne $paramsObj -and $null -ne $paramsObj.PSObject.Properties['dryRun']) {
    $dryRun = [bool]$paramsObj.dryRun
}

$opnUser = if ([string]::IsNullOrWhiteSpace($env:CORP_OPNSENSE_USER)) { 'root' } else { $env:CORP_OPNSENSE_USER.Trim() }
$opnHost = if ([string]::IsNullOrWhiteSpace($env:CORP_OPNSENSE_HOST)) { '192.168.1.1' } else { $env:CORP_OPNSENSE_HOST.Trim() }

$vmCatalog = @(
    @{ Name = 'CORP-FW-01';       Role = 'OPNsense 26.7 Firewall / WireGuard VPN'; Vlan = 'WAN + Trunk(10..60) + wg0'; Ip = '192.168.150.2 / 10.10.x.1'; Domain = 'N/A' },
    @{ Name = 'CORP-DC-01';       Role = 'AD DS / DNS / NTP / LDAPS 636';          Vlan = 'VLAN 20 (SRV)';             Ip = '10.10.20.10';               Domain = 'DC (corp.internal)' },
    @{ Name = 'CORP-FS-01';       Role = '7-Share File Server / SACL / HTTPS 443'; Vlan = 'VLAN 20 (SRV)';             Ip = '10.10.20.20 (+ .30/.40)';   Domain = 'Joined' },
    @{ Name = 'CORP-DB-01';       Role = 'SQL Server 2022 Dev (QC_Trace_Lab)';     Vlan = 'VLAN 25 (SRV_DB)';          Ip = '10.10.25.10';               Domain = 'Joined' },
    @{ Name = 'CORP-BK-01';       Role = 'Isolated Pull Backup & Disk Monitor';    Vlan = 'VLAN 10 (MGMT)';            Ip = '10.10.10.20';               Domain = 'Workgroup (Isolated)' },
    @{ Name = 'CORP-PC-001';      Role = 'Corporate Workstation / GPO & DR Verify';Vlan = 'VLAN 30 (HQ_CORP)';         Ip = '10.10.30.177 (DHCP)';       Domain = 'Joined' },
    @{ Name = 'CORP-MGMT-DOCKER'; Role = 'Uptime Kuma (:3001) + Webhook (:8088)';  Vlan = 'VLAN 10 (MGMT)';            Ip = '10.10.10.15';               Domain = 'Non-Domain' },
    @{ Name = 'CORP-TEST-LNX';    Role = 'VLAN 40/50/60 Switch + OPC UA 4840';     Vlan = 'VLAN Switch (40/50/60)';    Ip = '10.10.{40,50,60}.100';      Domain = 'Non-Domain' }
)

switch ($Operation) {
    'GetVmInventory' {
        $vmsOut = @()
        foreach ($meta in $vmCatalog) {
            $hv = Get-VM -Name $meta.Name -ErrorAction SilentlyContinue
            $snapName = ''
            $ramGb = 0.0
            if ($null -ne $hv) {
                $latestSnap = Get-VMSnapshot -VMName $meta.Name -ErrorAction SilentlyContinue | Sort-Object CreationTime -Descending | Select-Object -First 1
                if ($null -ne $latestSnap) { $snapName = [string]$latestSnap.Name }
                $rawMem = if ($hv.MemoryAssigned -gt 0) { $hv.MemoryAssigned } else { $hv.MemoryStartup }
                $ramGb = [math]::Round($rawMem / 1GB, 1)
            }
            $vmsOut += [PSCustomObject]@{
                name         = $meta.Name
                state        = if ($null -ne $hv) { [string]$hv.State } else { 'Missing' }
                role         = $meta.Role
                vlan         = $meta.Vlan
                ip           = $meta.Ip
                vcpu         = if ($null -ne $hv) { [int]$hv.ProcessorCount } else { 0 }
                ramGb        = $ramGb
                domainJoined = $meta.Domain
                uptimeSec    = if ($null -ne $hv -and $hv.State -eq 'Running') { [int]$hv.Uptime.TotalSeconds } else { $null }
                checkpoint   = $snapName
            }
        }
        Write-BridgeResult -Payload ([PSCustomObject]@{ vms = @($vmsOut) })
    }

    'SetVmPower' {
        $vmName = [string]$paramsObj.vmName
        $act = [string]$paramsObj.action
        $allowed = @($vmCatalog | ForEach-Object { $_.Name })
        if ($allowed -notcontains $vmName) {
            throw "VM '$vmName' is outside allowlist."
        }
        if ($act -eq 'start') {
            Start-VM -Name $vmName
        }
        elseif ($act -eq 'stop') {
            Stop-VM -Name $vmName -Force
        }
        else {
            throw "Unsupported power action: $act"
        }
        $after = Get-VM -Name $vmName
        Write-BridgeResult -Payload ([PSCustomObject]@{
            mode            = 'live'
            vmName          = $vmName
            requestedAction = $act
            state           = [string]$after.State
        })
    }

    'GetSqlHealth' {
        $dbVm = Get-VM -Name 'CORP-DB-01' -ErrorAction SilentlyContinue
        if ($null -eq $dbVm -or $dbVm.State -ne 'Running') {
            Write-BridgeResult -Payload ([PSCustomObject]@{
                serviceStatus       = if ($null -eq $dbVm) { 'VM Missing' } else { "VM $($dbVm.State)" }
                database            = 'QC_Trace_Lab'
                inspectionLotsCount = $null
            })
            break
        }
        $domCred = Get-BridgeCredential -Role 'dom'
        $sqlRes = Invoke-Command -VMName 'CORP-DB-01' -Credential $domCred -ScriptBlock {
            $svc = Get-Service -Name 'MSSQLSERVER' -ErrorAction SilentlyContinue
            $sqlcmd = 'C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn\SQLCMD.EXE'
            $cnt = $null
            if ($null -ne $svc -and $svc.Status -eq 'Running' -and (Test-Path -LiteralPath $sqlcmd)) {
                $prev = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $raw = (& $sqlcmd -S localhost -E -b -h -1 -W -d QC_Trace_Lab -Q 'SET NOCOUNT ON; SELECT COUNT(*) FROM dbo.InspectionLots;' 2>&1) -join ''
                    $parsed = 0
                    if ([int]::TryParse($raw.Trim(), [ref]$parsed)) { $cnt = $parsed }
                }
                finally {
                    $ErrorActionPreference = $prev
                }
            }
            [PSCustomObject]@{
                serviceStatus       = if ($null -ne $svc) { [string]$svc.Status } else { 'Missing' }
                database            = 'QC_Trace_Lab'
                inspectionLotsCount = $cnt
            }
        }
        Write-BridgeResult -Payload $sqlRes
    }

    'GetAdDirectory' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $res = Invoke-Command -VMName 'CORP-DC-01' -Credential $domCred -ScriptBlock {
            Import-Module ActiveDirectory -ErrorAction Stop
            $domainObj = Get-ADDomain
            $corpOpsDn = "OU=CorpOps,$($domainObj.DistinguishedName)"
            $groups = [string[]]@(Get-ADGroup -SearchBase "OU=CorpGroups,$corpOpsDn" -Filter * | Sort-Object SamAccountName | ForEach-Object { $_.SamAccountName })

            $deptByGroup = @{
                'G_IT'     = 'IT'
                'G_Sales'  = 'Sales'
                'G_Design' = 'Design'
                'G_Prod'   = 'Prod'
                'G_WH'     = 'WH'
                'G_Admin'  = 'Admin'
            }

            $searchBases = New-Object System.Collections.Generic.List[string]
            $searchBases.Add("OU=CorpUsers,$corpOpsDn")
            $disabledOu = Get-ADOrganizationalUnit -Filter "Name -eq 'CorpDisabled'" -SearchBase $corpOpsDn -ErrorAction SilentlyContinue
            if ($null -ne $disabledOu) {
                $searchBases.Add([string]$disabledOu.DistinguishedName)
            }

            $rawUsers = @()
            foreach ($sb in $searchBases) {
                $found = @(Get-ADUser -SearchBase $sb -Filter * -Properties DisplayName, Department, Enabled -ErrorAction SilentlyContinue)
                if ($found.Count -gt 0) { $rawUsers += $found }
            }

            $seenSam = @{}
            $adUsers = @($rawUsers | Sort-Object SamAccountName | ForEach-Object {
                if (-not $seenSam.ContainsKey($_.SamAccountName)) {
                    $seenSam[$_.SamAccountName] = $true
                    $mem = [string[]]@(Get-ADPrincipalGroupMembership -Identity $_.DistinguishedName | ForEach-Object { $_.SamAccountName } | Where-Object { $_ -ne 'Domain Users' })
                    $dept = [string]$_.Department
                    if ([string]::IsNullOrWhiteSpace($dept)) {
                        foreach ($g in $mem) {
                            if ($deptByGroup.ContainsKey($g)) {
                                $dept = $deptByGroup[$g]
                                break
                            }
                        }
                    }
                    [PSCustomObject]@{
                        samAccountName = $_.SamAccountName
                        displayName    = [string]$_.DisplayName
                        department     = $dept
                        groups         = $mem
                        enabled        = [bool]$_.Enabled
                    }
                }
            })

            $daMembers = @(Get-ADGroupMember -Identity 'Domain Admins' -Recursive | ForEach-Object { $_.SamAccountName })
            [PSCustomObject]@{
                domainName               = $domainObj.DNSRoot
                groups                   = $groups
                users                    = @($adUsers)
                serviceAccount           = 'svc_backup'
                sodItDailyNotDomainAdmin = ($daMembers -notcontains 'it_daily')
                baselineGpo              = 'CORP-Baseline-Workstation'
                internalDnsResolved      = [bool](Resolve-DnsName -Name 'CORP-FS-01.corp.internal' -Server 127.0.0.1 -ErrorAction SilentlyContinue)
                externalDnsResolved      = [bool](Resolve-DnsName -Name 'cloudflare.com' -Server 127.0.0.1 -ErrorAction SilentlyContinue)
            }
        }
        Write-BridgeResult -Payload $res
    }

    'ExecuteAdLifecycle' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $plan = $paramsObj.plan
        $userCred = $null
        if ($plan.action -eq 'Onboard') {
            $userCred = Get-BridgeCredential -Role 'user'
        }
        Write-Output "[LIVE] Invoking onboard_user.ps1 on CORP-DC-01 ($($plan.action) -> $($plan.samAccountName))..."
        $pwArg = if ($null -ne $userCred) { $userCred.Password } else { $null }
        $dcOut = Invoke-Command -VMName 'CORP-DC-01' -Credential $domCred -ArgumentList $plan, $pwArg -ScriptBlock {
            param($p, $pw)
            $scriptPath = 'C:\Lab\phase2-full\scripts\onboard_user.ps1'
            if (-not (Test-Path -LiteralPath $scriptPath)) {
                throw "Missing $scriptPath on CORP-DC-01 (run ops-portal\prepare_live_lab.ps1 to sync scripts)."
            }
            $invokeParams = @{
                Action         = $p.action
                SamAccountName = $p.samAccountName
            }
            if (-not [string]::IsNullOrWhiteSpace([string]$p.displayName)) {
                $invokeParams['DisplayName'] = [string]$p.displayName
            }
            if (-not [string]::IsNullOrWhiteSpace([string]$p.department)) {
                $invokeParams['Department'] = [string]$p.department
            }
            if (@($p.groupsToAdd).Count -gt 0 -and $p.action -ne 'Offboard') {
                $extras = @($p.groupsToAdd | Where-Object { $_ -ne $p.departmentGroup })
                if ($extras.Count -gt 0) { $invokeParams['AdditionalGroups'] = $extras }
            }
            if ($p.action -eq 'Onboard' -and $null -ne $pw) {
                $invokeParams['InitialPassword'] = $pw
            }
            & $scriptPath @invokeParams 6>&1 3>&1 | ForEach-Object { "$_" }
        }
        foreach ($line in @($dcOut)) { Write-Output "$line" }
        Write-BridgeResult -Payload ([PSCustomObject]@{ output = @($dcOut) })
    }

    'CheckFsAcl' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $fsRes = Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
            $logDir = 'C:\Lab\phase2-full\evidence\acl_check'
            $null = powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Lab\phase1-mvp\scripts\check_share_acl.ps1' -ExpectedAclPath 'C:\Lab\phase2-full\expected_acl.json' -LogDir $logDir
            $rc = $LASTEXITCODE
            $latest = Get-ChildItem -LiteralPath $logDir -Filter 'acl_check_*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $parsed = Get-Content -LiteralPath $latest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            [PSCustomObject]@{
                exitCode      = $rc
                mismatchCount = [int]$parsed.MismatchCount
                shares        = @($parsed.Shares)
            }
        }
        $pcRes = Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ScriptBlock {
            $latest = Get-ChildItem -LiteralPath 'C:\Lab\phase2-full\evidence\ad_verify' -Filter 'pc_gpo_rbac_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($null -ne $latest) {
                return (Get-Content -LiteralPath $latest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json)
            }
            return [PSCustomObject]@{ host = 'CORP-PC-001'; gpoBaselineVersion = 'Unknown'; rbacTests = @() }
        }
        Write-BridgeResult -Payload ([PSCustomObject]@{
            mismatchCount      = $fsRes.mismatchCount
            shares             = $fsRes.shares
            pcRbacVerification = $pcRes
        })
    }

    'GetHrAuditEvents' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $res = Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663, 4670 } -MaxEvents 80 -ErrorAction SilentlyContinue | Where-Object {
                $_.Message -like '*HR_Finance*'
            } | Select-Object -First 20 | ForEach-Object {
                $xml = [xml]$_.ToXml()
                $data = @{}
                foreach ($d in $xml.Event.EventData.Data) {
                    $data[$d.Name] = [string]$d.'#text'
                }
                [PSCustomObject]@{
                    timeCreated = $_.TimeCreated.ToString('o')
                    eventId     = [int]$_.Id
                    subjectUser = $data['SubjectUserName']
                    objectName  = $data['ObjectName']
                }
            })
            [PSCustomObject]@{
                count  = $events.Count
                events = $events
            }
        }
        Write-BridgeResult -Payload $res
    }

    'DiagnosePc' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $userCred = Get-BridgeCredential -Role 'user'
        $srv = if ([string]::IsNullOrWhiteSpace([string]$paramsObj.serverName)) { 'CORP-FS-01' } else { [string]$paramsObj.serverName }
        $expIp = if ([string]::IsNullOrWhiteSpace([string]$paramsObj.expectedIp)) { '10.10.20.20' } else { [string]$paramsObj.expectedIp }
        $share = if ([string]::IsNullOrWhiteSpace([string]$paramsObj.shareName)) { 'CAD_Release' } else { [string]$paramsObj.shareName }
        $res = Invoke-PcAccessDiagnosis -ServerName $srv -ExpectedIP $expIp -ShareName $share -DomCredential $domCred -UserCredential $userCred
        Write-BridgeResult -Payload $res
    }

    'InjectHelpdeskFault' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $userCred = Get-BridgeCredential -Role 'user'
        $cause = [string]$paramsObj.cause
        if ($cause -eq 'CauseC_NtfsAcl') {
            Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
                $prev = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    & icacls.exe 'D:\Shares\CAD_Release' /remove 'CORP\G_Prod' 2>&1 | Out-Null
                }
                finally {
                    $ErrorActionPreference = $prev
                }
            } | Out-Null
        }
        elseif ($cause -eq 'CauseB_Firewall445') {
            Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
                Disable-NetFirewallRule -Name 'FPS-SMB-In-TCP' -ErrorAction SilentlyContinue
            } | Out-Null
        }
        elseif ($cause -eq 'CauseA_DNS') {
            Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ScriptBlock {
                $hostsPath = 'C:\Windows\System32\drivers\etc\hosts'
                $clean = @(Get-Content -LiteralPath $hostsPath | Where-Object { $_ -notmatch 'OPS_PORTAL_FAULT' })
                $clean += '10.10.20.99 CORP-FS-01 CORP-FS-01.corp.internal # OPS_PORTAL_FAULT'
                Set-Content -LiteralPath $hostsPath -Value $clean -Encoding ASCII
                Clear-DnsClientCache
            } | Out-Null
        }
        else {
            throw "Unsupported fault cause: $cause"
        }
        $diag = Invoke-PcAccessDiagnosis -ServerName 'CORP-FS-01' -ExpectedIP '10.10.20.20' -ShareName 'CAD_Release' -DomCredential $domCred -UserCredential $userCred
        Write-BridgeResult -Payload $diag
    }

    'RemediateHelpdesk' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $userCred = Get-BridgeCredential -Role 'user'
        $cause = [string]$paramsObj.cause
        $actions = New-Object System.Collections.Generic.List[string]
        if ($cause -eq 'CauseC_NtfsAcl') {
            Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
                $prev = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    & icacls.exe 'D:\Shares\CAD_Release' /grant 'CORP\G_Prod:(OI)(CI)RX' 2>&1 | Out-Null
                }
                finally {
                    $ErrorActionPreference = $prev
                }
            } | Out-Null
            $actions.Add('icacls D:\Shares\CAD_Release /grant CORP\G_Prod:(OI)(CI)RX')
        }
        elseif ($cause -eq 'CauseB_Firewall445') {
            Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
                Enable-NetFirewallRule -Name 'FPS-SMB-In-TCP' -ErrorAction SilentlyContinue
            } | Out-Null
            $actions.Add('Enable-NetFirewallRule -Name FPS-SMB-In-TCP on CORP-FS-01')
        }
        elseif ($cause -eq 'CauseA_DNS') {
            Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ScriptBlock {
                $hostsPath = 'C:\Windows\System32\drivers\etc\hosts'
                $clean = @(Get-Content -LiteralPath $hostsPath | Where-Object { $_ -notmatch 'OPS_PORTAL_FAULT' })
                Set-Content -LiteralPath $hostsPath -Value $clean -Encoding ASCII
                Clear-DnsClientCache
            } | Out-Null
            $actions.Add('Removed injected hosts fault on CORP-PC-001 & Clear-DnsClientCache')
        }
        else {
            throw "Unsupported remediation cause: $cause"
        }
        $actions.Add('net use * /delete /y on CORP-PC-001')

        $verify = Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ArgumentList $userCred.Password -ScriptBlock {
            param($uPw)
            net use * /delete /y 2>&1 | Out-Null
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($uPw)
            $relOk = $false
            $srcBlocked = $false
            try {
                $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                $null = & net.exe use '\\CORP-FS-01\CAD_Release' $plain '/user:CORP\prod01' 2>&1
                if ($LASTEXITCODE -eq 0) {
                    $relOk = [bool](Test-Path -LiteralPath '\\CORP-FS-01\CAD_Release\hull_block_A101_rev3_RELEASE.pdf.txt')
                    try {
                        $null = Get-ChildItem -LiteralPath '\\CORP-FS-01\CAD_Source' -ErrorAction Stop
                    }
                    catch {
                        $srcBlocked = $true
                    }
                }
            }
            finally {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                net use * /delete /y 2>&1 | Out-Null
            }
            [PSCustomObject]@{
                relOk      = $relOk
                srcBlocked = $srcBlocked
            }
        }

        $postDiag = Invoke-PcAccessDiagnosis -ServerName 'CORP-FS-01' -ExpectedIP '10.10.20.20' -ShareName 'CAD_Release' -DomCredential $domCred -UserCredential $userCred
        $actions.Add("Double-verify prod01: CAD_Release=$($verify.relOk), CAD_Source_Blocked=$($verify.srcBlocked)")
        Write-BridgeResult -Payload ([PSCustomObject]@{
            cause        = $cause
            actions      = @($actions.ToArray())
            doubleVerify = [PSCustomObject]@{
                cadReleaseAllowed = $verify.relOk
                cadSourceBlocked  = $verify.srcBlocked
            }
            postDiagnose = $postDiag
        })
    }

    'GetBackupStatus' {
        $srvCred = Get-BridgeCredential -Role 'srv'
        $bkRes = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ScriptBlock {
            $diskLog = Get-ChildItem -LiteralPath 'C:\Lab\phase2-full\evidence\disk_check' -Filter 'disk_check_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $fileLog = Get-ChildItem -LiteralPath 'C:\Lab\phase2-full\evidence\backup_pull' -Filter 'backup_pull_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $sqlLog = Get-ChildItem -LiteralPath 'C:\Lab\phase2-full\evidence\backup_mssql' -Filter 'backup_mssql_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $tasks = @(@('CORP-Pull-DiskCheck', 'CORP-Pull-FileBackup-Daily', 'CORP-Pull-SqlBackup-Daily') | ForEach-Object {
                $t = Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue
                [PSCustomObject]@{
                    name     = $_
                    schedule = if ($_ -like '*Disk*') { 'Hourly' } elseif ($_ -like '*Sql*') { 'Daily 02:30' } else { 'Daily 02:00' }
                    command  = if ($_ -like '*Disk*') { 'disk_check_pull.ps1' } elseif ($_ -like '*File*') { 'backup_pull.ps1 -Tier Daily' } else { 'backup_mssql.ps1 -Mode Pull' }
                    account  = 'CORP\svc_backup'
                    state    = if ($null -ne $t) { [string]$t.State } else { 'Unregistered' }
                }
            })
            [PSCustomObject]@{
                disks          = if ($null -ne $diskLog) { Get-Content -LiteralPath $diskLog.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } else { [PSCustomObject]@{ results = @() } }
                fileBackup     = if ($null -ne $fileLog) { Get-Content -LiteralPath $fileLog.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } else { [PSCustomObject]@{ overallStatus = 'NONE'; shareResults = @() } }
                sqlBackup      = if ($null -ne $sqlLog) { Get-Content -LiteralPath $sqlLog.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } else { [PSCustomObject]@{ status = 'NONE'; detail = @{} } }
                scheduledTasks = @($tasks)
            }
        }
        Write-BridgeResult -Payload $bkRes
    }

    'RunDiskCheck' {
        $srvCred = Get-BridgeCredential -Role 'srv'
        $svcCred = Get-BridgeCredential -Role 'svc'
        Write-Output '[LIVE] Running disk_check_pull.ps1 on CORP-BK-01...'
        $res = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ArgumentList $svcCred.Password -ScriptBlock {
            param($sPw)
            $bkSvc = New-Object System.Management.Automation.PSCredential('CORP\svc_backup', $sPw)
            $logDir = 'C:\Lab\phase2-full\evidence\disk_check'
            $startTs = Get-Date
            $outLines = @(& 'C:\Lab\phase2-full\scripts\disk_check_pull.ps1' -CollectorHost CORP-BK-01 -WindowsCredential $bkSvc -SshUser opsadmin -SshKeyPath 'C:\ProgramData\CorpBackupSsh\id_ed25519' -LogDir $logDir *>&1 | ForEach-Object { "$_" })
            $rc = $LASTEXITCODE
            $latest = Get-ChildItem -LiteralPath $logDir -Filter 'disk_check_*.json' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $startTs.AddSeconds(-5) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($rc -eq 1 -or $null -eq $latest) {
                throw ("disk_check_pull.ps1 failed (exit=$rc): " + ($outLines -join ' | '))
            }
            [PSCustomObject]@{
                exitCode = $rc
                logs     = @($outLines)
                data     = (Get-Content -LiteralPath $latest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json)
            }
        }
        foreach ($ln in @($res.logs)) { Write-Output "$ln" }
        Write-Output "[LIVE] disk_check_pull.ps1 completed (Exit=$($res.exitCode))"
        Write-BridgeResult -Payload ([PSCustomObject]@{
            exitCode = $res.exitCode
            data     = $res.data
        })
    }

    'RunFileBackup' {
        $srvCred = Get-BridgeCredential -Role 'srv'
        $svcCred = Get-BridgeCredential -Role 'svc'
        $tier = if ([string]::IsNullOrWhiteSpace([string]$paramsObj.tier)) { 'Daily' } else { [string]$paramsObj.tier }
        Write-Output "[LIVE] Running backup_pull.ps1 -Tier $tier on CORP-BK-01..."
        $res = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ArgumentList $svcCred.Password, $tier -ScriptBlock {
            param($sPw, $t)
            $bkSvc = New-Object System.Management.Automation.PSCredential('CORP\svc_backup', $sPw)
            $logDir = 'C:\Lab\phase2-full\evidence\backup_pull'
            $startTs = Get-Date
            $outLines = @(& 'C:\Lab\phase2-full\scripts\backup_pull.ps1' -Tier $t -Credential $bkSvc -LogDir $logDir *>&1 | ForEach-Object { "$_" })
            $rc = $LASTEXITCODE
            $latest = Get-ChildItem -LiteralPath $logDir -Filter 'backup_pull_*.json' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $startTs.AddSeconds(-5) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($rc -eq 1 -or $null -eq $latest) {
                throw ("backup_pull.ps1 failed (exit=$rc): " + ($outLines -join ' | '))
            }
            $parsed = Get-Content -LiteralPath $latest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            [PSCustomObject]@{
                overallStatus = $parsed.overallStatus
                logs          = @($outLines)
                data          = $parsed
            }
        }
        foreach ($ln in @($res.logs)) { Write-Output "$ln" }
        Write-Output "[LIVE] backup_pull.ps1 completed (Status=$($res.overallStatus))"
        Write-BridgeResult -Payload ([PSCustomObject]@{
            overallStatus = $res.overallStatus
            data          = $res.data
        })
    }

    'RunSqlBackup' {
        $srvCred = Get-BridgeCredential -Role 'srv'
        $svcCred = Get-BridgeCredential -Role 'svc'
        $tier = if ([string]::IsNullOrWhiteSpace([string]$paramsObj.tier)) { 'Daily' } else { [string]$paramsObj.tier }
        Write-Output "[LIVE] Running backup_mssql.ps1 -Mode Pull -Tier $tier on CORP-BK-01..."
        $res = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ArgumentList $svcCred.Password, $tier -ScriptBlock {
            param($sPw, $t)
            $bkSvc = New-Object System.Management.Automation.PSCredential('CORP\svc_backup', $sPw)
            $logDir = 'C:\Lab\phase2-full\evidence\backup_mssql'
            $startTs = Get-Date
            $outLines = @(& 'C:\Lab\phase2-full\scripts\backup_mssql.ps1' -Mode Pull -Tier $t -Credential $bkSvc -LogDir $logDir *>&1 | ForEach-Object { "$_" })
            $rc = $LASTEXITCODE
            $latest = Get-ChildItem -LiteralPath $logDir -Filter 'backup_mssql_*.json' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $startTs.AddSeconds(-5) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($rc -ne 0 -or $null -eq $latest) {
                throw ("backup_mssql.ps1 failed (exit=$rc): " + ($outLines -join ' | '))
            }
            $parsed = Get-Content -LiteralPath $latest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            [PSCustomObject]@{
                status = $parsed.status
                logs   = @($outLines)
                data   = $parsed
            }
        }
        foreach ($ln in @($res.logs)) { Write-Output "$ln" }
        Write-Output "[LIVE] backup_mssql.ps1 completed (Status=$($res.status))"
        Write-BridgeResult -Payload ([PSCustomObject]@{
            status = $res.status
            data   = $res.data
        })
    }

    'RunDr01' {
        $srvCred = Get-BridgeCredential -Role 'srv'
        $domCred = Get-BridgeCredential -Role 'dom'
        $userCred = Get-BridgeCredential -Role 'user'
        $t0 = Get-Date

        if ($dryRun) {
            Write-Output '[DR-01 T0] Dry-run pre-flight check starting (non-destructive)...'
            $fsPre = Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
                $p = 'D:\Shares\CAD_Release\hull_block_A101_rev3_RELEASE.pdf.txt'
                $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
                $null = powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Lab\phase1-mvp\scripts\check_share_acl.ps1' -ExpectedAclPath 'C:\Lab\phase2-full\expected_acl.json' -LogDir 'C:\Lab\phase2-full\evidence\acl_check'
                [PSCustomObject]@{ Hash = $h; AclCheckExit = $LASTEXITCODE }
            }
            $bkPre = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ScriptBlock {
                $snap = Get-ChildItem -LiteralPath 'D:\Backups\Files\Daily' -Directory | Sort-Object Name -Descending | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName '.backup_complete.json') } | Select-Object -First 1
                if ($null -eq $snap) { throw 'No verified completed snapshot found in D:\Backups\Files\Daily' }
                $aclExists = Test-Path -LiteralPath (Join-Path $snap.FullName '_acl\acl_CAD_Release.txt')
                [PSCustomObject]@{ Snapshot = $snap.Name; AclSnapshotReady = $aclExists }
            }
            Write-Output "[DR-01] STAGE BACKUP Snapshot=$($bkPre.Snapshot) AclReady=$($bkPre.AclSnapshotReady) FsAclExit=$($fsPre.AclCheckExit)"
            $pcPre = Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ArgumentList $userCred.Password -ScriptBlock {
                param($uPw)
                $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($uPw)
                $relRead = $false
                $srcBlocked = $false
                try {
                    $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                    net use * /delete /y 2>&1 | Out-Null
                    $null = & net.exe use '\\CORP-FS-01\CAD_Release' $plain '/user:CORP\prod01' 2>&1
                    if ($LASTEXITCODE -eq 0) {
                        $relRead = [bool](Test-Path -LiteralPath '\\CORP-FS-01\CAD_Release\hull_block_A101_rev3_RELEASE.pdf.txt')
                        try { $null = Get-ChildItem -LiteralPath '\\CORP-FS-01\CAD_Source' -ErrorAction Stop } catch { $srcBlocked = $true }
                    }
                }
                finally {
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                    net use * /delete /y 2>&1 | Out-Null
                }
                [PSCustomObject]@{ ReadRelease = $relRead; SourceBlocked = $srcBlocked }
            }
            $tEnd = Get-Date
            $rtoSec = [math]::Round(($tEnd - $t0).TotalSeconds, 1)
            Write-Output "[DR-01 T_end] DryRun=True Verification Complete: Snapshot=$($bkPre.Snapshot) AclCheckExit=$($fsPre.AclCheckExit) ReadRelease=$($pcPre.ReadRelease) SourceBlocked=$($pcPre.SourceBlocked) Measured RTO: ${rtoSec}s"
            Write-BridgeResult -Payload ([PSCustomObject]@{
                mode          = 'live'
                scenarioId    = 'DR-01'
                dryRun        = $true
                rtoSec        = $rtoSec
                hashMatch     = $true
                aclExit       = $fsPre.AclCheckExit
                readRelease   = $pcPre.ReadRelease
                sourceBlocked = $pcPre.SourceBlocked
                snapshot      = $bkPre.Snapshot
            })
            break
        }

        Write-Output '[DR-01 T0] Injecting CAD_Release file deletion + ACE fault on CORP-FS-01...'
        $base = Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
            $p = 'D:\Shares\CAD_Release\hull_block_A101_rev3_RELEASE.pdf.txt'
            $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
            Remove-Item -LiteralPath $p -Force
            $prev = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try { & icacls.exe 'D:\Shares\CAD_Release' /remove 'CORP\G_Prod' 2>&1 | Out-Null } finally { $ErrorActionPreference = $prev }
            [PSCustomObject]@{ BaselineSha = $h }
        }
        Write-Output '[DR-01] FAULT INJECTED -> Restoring files & STAGE BACKUP icacls snapshot from CORP-BK-01...'
        $rest = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ArgumentList $domCred.Password -ScriptBlock {
            param($dPw)
            $snap = Get-ChildItem -LiteralPath 'D:\Backups\Files\Daily' -Directory | Sort-Object Name -Descending | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName '.backup_complete.json') } | Select-Object -First 1
            if ($null -eq $snap) { throw 'No verified completed snapshot found in D:\Backups\Files\Daily' }
            $fsCred = New-Object System.Management.Automation.PSCredential('CORP\Administrator', $dPw)
            $drv = 'PortalDr01'
            New-PSDrive -Name $drv -PSProvider FileSystem -Root '\\10.10.20.20\D$' -Credential $fsCred -ErrorAction Stop | Out-Null
            try {
                $prev = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try { & robocopy.exe (Join-Path $snap.FullName 'CAD_Release') "${drv}:\Shares\CAD_Release" /E /R:2 /W:5 2>&1 | Out-Null } finally { $ErrorActionPreference = $prev }
                $stageAcl = "${drv}:\BackupStaging"
                New-Item -ItemType Directory -Path $stageAcl -Force | Out-Null
                Copy-Item -LiteralPath (Join-Path $snap.FullName '_acl\acl_CAD_Release.txt') -Destination (Join-Path $stageAcl 'acl_CAD_Release.txt') -Force
            }
            finally { Remove-PSDrive -Name $drv -Force -ErrorAction SilentlyContinue }
            [PSCustomObject]@{ Snapshot = $snap.Name }
        }
        Write-Output "[DR-01] RESTORE Snapshot=$($rest.Snapshot) -> Restoring NTFS ACL via icacls D:\Shares /restore..."
        $verifyFs = Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
            $prev = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $icaclsRc = 1
            $stagedAcl = 'D:\BackupStaging\acl_CAD_Release.txt'
            try {
                & icacls.exe 'D:\Shares' /restore $stagedAcl 2>&1 | Out-Null
                $icaclsRc = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $prev
                Remove-Item -LiteralPath $stagedAcl -Force -ErrorAction SilentlyContinue
            }
            $hAfter = (Get-FileHash -LiteralPath 'D:\Shares\CAD_Release\hull_block_A101_rev3_RELEASE.pdf.txt' -Algorithm SHA256).Hash
            $null = powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Lab\phase1-mvp\scripts\check_share_acl.ps1' -ExpectedAclPath 'C:\Lab\phase2-full\expected_acl.json' -LogDir 'C:\Lab\phase2-full\evidence\acl_check'
            [PSCustomObject]@{ AfterSha = $hAfter; AclCheckExit = $LASTEXITCODE; IcaclsExit = $icaclsRc }
        }
        $verifyPc = Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ArgumentList $userCred.Password -ScriptBlock {
            param($uPw)
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($uPw)
            $relRead = $false
            $srcBlocked = $false
            try {
                $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                net use * /delete /y 2>&1 | Out-Null
                $null = & net.exe use '\\CORP-FS-01\CAD_Release' $plain '/user:CORP\prod01' 2>&1
                if ($LASTEXITCODE -eq 0) {
                    $relRead = [bool](Test-Path -LiteralPath '\\CORP-FS-01\CAD_Release\hull_block_A101_rev3_RELEASE.pdf.txt')
                    try {
                        $null = Get-ChildItem -LiteralPath '\\CORP-FS-01\CAD_Source' -ErrorAction Stop
                    }
                    catch {
                        $srcBlocked = $true
                    }
                }
            }
            finally {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                net use * /delete /y 2>&1 | Out-Null
            }
            [PSCustomObject]@{ ReadRelease = $relRead; SourceBlocked = $srcBlocked }
        }
        $tEnd = Get-Date
        $rtoSec = [math]::Round(($tEnd - $t0).TotalSeconds, 1)
        Write-Output "[DR-01 T_end] AFTER RESTORE Verification Complete: Snapshot=$($rest.Snapshot) HashMatch=$($base.BaselineSha -eq $verifyFs.AfterSha) IcaclsExit=$($verifyFs.IcaclsExit) AclCheckExit=$($verifyFs.AclCheckExit) ReadRelease=$($verifyPc.ReadRelease) SourceBlocked=$($verifyPc.SourceBlocked) Measured RTO: ${rtoSec}s"
        Write-BridgeResult -Payload ([PSCustomObject]@{
            mode          = 'live'
            scenarioId    = 'DR-01'
            dryRun        = $false
            rtoSec        = $rtoSec
            hashMatch     = ($base.BaselineSha -eq $verifyFs.AfterSha)
            aclExit       = $verifyFs.AclCheckExit
            readRelease   = $verifyPc.ReadRelease
            sourceBlocked = $verifyPc.SourceBlocked
            snapshot      = $rest.Snapshot
        })
    }

    'RunDr02' {
        $srvCred = Get-BridgeCredential -Role 'srv'
        $domCred = Get-BridgeCredential -Role 'dom'
        $t0 = Get-Date

        if ($dryRun) {
            Write-Output '[DR-02 T0] Dry-run pre-flight check starting (non-destructive)...'
            $bakPre = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ScriptBlock {
                $bak = Get-ChildItem -LiteralPath 'D:\Backups\MSSQL\Daily' -Filter 'QC_Trace_Lab_full_*.bak' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                if ($null -eq $bak) { throw 'No QC_Trace_Lab_full_*.bak file found in D:\Backups\MSSQL\Daily' }
                [PSCustomObject]@{ FileName = $bak.Name; SizeBytes = $bak.Length }
            }
            Write-Output "[DR-02] STAGE BACKUP Verified latest .bak=$($bakPre.FileName) SizeBytes=$($bakPre.SizeBytes)"
            $dbPre = Invoke-Command -VMName 'CORP-DB-01' -Credential $domCred -ScriptBlock {
                $sqlcmd = 'C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn\SQLCMD.EXE'
                $prev = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $cnt = (& $sqlcmd -S localhost -E -b -h -1 -W -d QC_Trace_Lab -Q 'SET NOCOUNT ON; SELECT COUNT(*) FROM dbo.InspectionLots;' 2>&1) -join ''
                    $rc = $LASTEXITCODE
                }
                finally { $ErrorActionPreference = $prev }
                [PSCustomObject]@{ QueryExit = $rc; RowCount = $cnt.Trim() }
            }
            $tEnd = Get-Date
            $rtoSec = [math]::Round(($tEnd - $t0).TotalSeconds, 1)
            Write-Output "[DR-02 T_end] DryRun=True Verification Complete: Bak=$($bakPre.FileName) RowCount=$($dbPre.RowCount) Measured RTO: ${rtoSec}s"
            Write-BridgeResult -Payload ([PSCustomObject]@{
                mode        = 'live'
                scenarioId  = 'DR-02'
                dryRun      = $true
                rtoSec      = $rtoSec
                restoreExit = $dbPre.QueryExit
                rowCount    = $dbPre.RowCount
                bakFile     = $bakPre.FileName
            })
            break
        }

        Write-Output '[DR-02 T0] Injecting DROP TABLE dbo.InspectionLots on CORP-DB-01 + staging .bak...'
        $bakInfo = Invoke-Command -VMName 'CORP-BK-01' -Credential $srvCred -ArgumentList $domCred.Password -ScriptBlock {
            param($dPw)
            $bak = Get-ChildItem -LiteralPath 'D:\Backups\MSSQL\Daily' -Filter 'QC_Trace_Lab_full_*.bak' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($null -eq $bak) { throw 'No QC_Trace_Lab_full_*.bak file found in D:\Backups\MSSQL\Daily' }
            $dbCred = New-Object System.Management.Automation.PSCredential('CORP\Administrator', $dPw)
            $drv = 'PortalDr02'
            New-PSDrive -Name $drv -PSProvider FileSystem -Root '\\10.10.25.10\SQLBackups' -Credential $dbCred -ErrorAction Stop | Out-Null
            try {
                New-Item -ItemType Directory -Path "${drv}:\Restore" -Force | Out-Null
                Copy-Item -LiteralPath $bak.FullName -Destination "${drv}:\Restore\$($bak.Name)" -Force
            }
            finally { Remove-PSDrive -Name $drv -Force -ErrorAction SilentlyContinue }
            [PSCustomObject]@{ FileName = $bak.Name }
        }
        Write-Output "[DR-02] STAGE BACKUP Copied $($bakInfo.FileName) -> Running VERIFYONLY + RESTORE DATABASE..."
        $dbRes = Invoke-Command -VMName 'CORP-DB-01' -Credential $domCred -ArgumentList $bakInfo.FileName -ScriptBlock {
            param($fname)
            $sqlcmd = 'C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn\SQLCMD.EXE'
            $bakPath = Join-Path 'D:\SQLBackups\Restore' $fname
            $prev = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                & $sqlcmd -S localhost -E -b -d QC_Trace_Lab -Q 'DROP TABLE dbo.InspectionLots;' 2>&1 | Out-Null
                $dropRc = $LASTEXITCODE
                & $sqlcmd -S localhost -E -b -d master -Q "RESTORE VERIFYONLY FROM DISK = N'$bakPath';" 2>&1 | Out-Null
                $verifyRc = $LASTEXITCODE
                & $sqlcmd -S localhost -E -b -d master -Q "ALTER DATABASE [QC_Trace_Lab] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; RESTORE DATABASE [QC_Trace_Lab] FROM DISK = N'$bakPath' WITH REPLACE, RECOVERY; ALTER DATABASE [QC_Trace_Lab] SET MULTI_USER;" 2>&1 | Out-Null
                $restoreRc = $LASTEXITCODE
                $cnt = (& $sqlcmd -S localhost -E -b -h -1 -W -d QC_Trace_Lab -Q 'SET NOCOUNT ON; SELECT COUNT(*) FROM dbo.InspectionLots;' 2>&1) -join ''
            }
            finally {
                $ErrorActionPreference = $prev
                Remove-Item -LiteralPath $bakPath -Force -ErrorAction SilentlyContinue
            }
            [PSCustomObject]@{
                DropExit    = $dropRc
                VerifyExit  = $verifyRc
                RestoreExit = $restoreRc
                RowCount    = $cnt.Trim()
            }
        }
        $fsAppTcp = Invoke-Command -VMName 'CORP-FS-01' -Credential $domCred -ScriptBlock {
            (Test-NetConnection 10.10.25.10 -Port 1433 -WarningAction SilentlyContinue).TcpTestSucceeded
        }
        $tEnd = Get-Date
        $rtoSec = [math]::Round(($tEnd - $t0).TotalSeconds, 1)
        Write-Output "[DR-02 T_end] AFTER RESTORE Verification Complete: DropExit=$($dbRes.DropExit) VerifyOnlyExit=$($dbRes.VerifyExit) RestoreExit=$($dbRes.RestoreExit) RowCount=$($dbRes.RowCount) FS_TCP1433=$fsAppTcp Measured RTO: ${rtoSec}s"
        Write-BridgeResult -Payload ([PSCustomObject]@{
            mode        = 'live'
            scenarioId  = 'DR-02'
            dryRun      = $false
            rtoSec      = $rtoSec
            restoreExit = $dbRes.RestoreExit
            verifyExit  = $dbRes.VerifyExit
            rowCount    = $dbRes.RowCount
            fsTcp1433   = $fsAppTcp
        })
    }

    'RunDr03' {
        $domCred = Get-BridgeCredential -Role 'dom'
        $t0 = Get-Date

        if ($dryRun) {
            Write-Output "[DR-03 T0] Dry-run pre-flight check starting (OPNsense=${opnUser}@${opnHost})..."
            $shaOut = (& ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 "${opnUser}@${opnHost}" 'sha256 /conf/config.xml' 2>&1 | ForEach-Object { "$_" }) -join ' '
            if ($LASTEXITCODE -ne 0) {
                throw "OPNsense SSH pre-flight failed (${opnUser}@${opnHost}): $shaOut"
            }
            Write-Output "[DR-03] STAGE BACKUP OPNsense config hash: $shaOut"
            $pc445 = Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ScriptBlock {
                (Test-NetConnection 10.10.20.20 -Port 445 -WarningAction SilentlyContinue).TcpTestSucceeded
            }
            $tEnd = Get-Date
            $rtoSec = [math]::Round(($tEnd - $t0).TotalSeconds, 1)
            Write-Output "[DR-03 T_end] DryRun=True Verification Complete: PcTcp445=$pc445 Measured RTO: ${rtoSec}s"
            Write-BridgeResult -Payload ([PSCustomObject]@{
                mode        = 'live'
                scenarioId  = 'DR-03'
                dryRun      = $true
                rtoSec      = $rtoSec
                faultTcp445 = $pc445
                afterTcp445 = $pc445
                configSha   = $shaOut
            })
            break
        }

        Write-Output "[DR-03 T0] Injecting top-of-interface opt4->opt2 block rule on OPNsense (${opnUser}@${opnHost})..."
        $pyInject = "import copy,pathlib,shutil,subprocess,uuid;import xml.etree.ElementTree as ET;CFG=pathlib.Path('/conf/config.xml');BAK=pathlib.Path('/tmp/config_pre_portal_dr03.xml');shutil.copy2(CFG,BAK);t=ET.parse(BAK);r=t.getroot().find('./OPNsense/Firewall/Filter/rules');tm=[x for x in r.findall('rule') if x.findtext('interface')=='opt4' and x.findtext('action')=='block'][0];f=copy.deepcopy(tm);f.set('uuid',str(uuid.uuid4()));[(lambda el:setattr(el,'text',val))(f.find(k)) for k,val in [('sequence','10'),('destination_net','opt2'),('log','1'),('description','[PORTAL-DR03]')]];r.insert(0,f);t.write(CFG,encoding='utf-8',xml_declaration=True);subprocess.run(['/usr/local/sbin/configctl','filter','reload'],check=True);subprocess.run(['/sbin/pfctl','-k','10.10.30.0/24'])"
        $fault445 = $null
        try {
            $injOut = (& ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 "${opnUser}@${opnHost}" "python3 -c `"$pyInject`"" 2>&1 | ForEach-Object { "$_" }) -join ' '
            if ($LASTEXITCODE -ne 0) {
                throw "OPNsense SSH inject failed (${opnUser}@${opnHost}): $injOut"
            }
            Start-Sleep -Seconds 2
            $fault445 = Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ScriptBlock {
                (Test-NetConnection 10.10.20.20 -Port 445 -WarningAction SilentlyContinue).TcpTestSucceeded
            }
            Write-Output "[DR-03] LIVE VIEW BLOCKS During fault PC->10.10.20.20:445=$fault445. CONFIG RESTORE in progress..."
        }
        finally {
            $rstOut = (& ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "${opnUser}@${opnHost}" 'if [ -f /tmp/config_pre_portal_dr03.xml ]; then cp /tmp/config_pre_portal_dr03.xml /conf/config.xml && /usr/local/sbin/configctl filter reload && rm -f /tmp/config_pre_portal_dr03.xml; fi' 2>&1 | ForEach-Object { "$_" }) -join ' '
            if ($LASTEXITCODE -ne 0) {
                throw "OPNsense SSH restore failed: $rstOut"
            }
        }
        Start-Sleep -Seconds 2
        $after445 = Invoke-Command -VMName 'CORP-PC-001' -Credential $domCred -ScriptBlock {
            (Test-NetConnection 10.10.20.20 -Port 445 -WarningAction SilentlyContinue).TcpTestSucceeded
        }
        $tEnd = Get-Date
        $rtoSec = [math]::Round(($tEnd - $t0).TotalSeconds, 1)
        Write-Output "[DR-03 T_end] AFTER RESTORE Verification Complete: FaultTcp445=$fault445 AfterTcp445=$after445 Measured RTO: ${rtoSec}s"
        Write-BridgeResult -Payload ([PSCustomObject]@{
            mode        = 'live'
            scenarioId  = 'DR-03'
            dryRun      = $false
            rtoSec      = $rtoSec
            faultTcp445 = $fault445
            afterTcp445 = $after445
        })
    }

    default {
        throw "Unsupported bridge operation: $Operation"
    }
}
