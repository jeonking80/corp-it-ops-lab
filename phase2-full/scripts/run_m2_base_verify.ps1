<#
.SYNOPSIS
    Phase 2 OPNsense 7-VLAN, DHCP Option 6, WireGuard Split Tunnel, and M2_BASE Firewall Matrix Automated Runner

.DESCRIPTION
    Automates WO-04 Phase 2 M2_BASE verification from the Windows 11 Hyper-V host using CORP-TEST-LNX (Alpine):
    1. Deploys test_connectivity.sh and fw_test_matrix.csv to CORP-TEST-LNX over the temporary management NIC.
    2. Cycles CORP-TEST-LNX's LAN adapter through VLANs 10, 20, 25, 30, 40, 50, and 60 on CORP-LAB-TRUNK.
    3. Validates Dnsmasq DHCP lease + Option 6 DNS assignment on VLANs 30, 40, 50 (10.10.20.10) and 60 (1.1.1.1).
    4. Runs test_connectivity.sh --stage M2_BASE for every matrix src_host across all 7 VLANs.
    5. Tests live WireGuard handshakes and Split Tunnel profiles (sales_vpn & admin_vpn) by moving CORP-TEST-LNX
       temporarily onto CORP-WAN-NAT without writing WireGuard secrets to the host disk.
    6. Collects all M2_BASE CSV/JSON evidence back to phase2-full/evidence/fw_matrix, computes summary totals,
       and executes tools/mask_check.ps1.

.PARAMETER TestVmName
    Name of the Hyper-V lightweight Linux test VM. Defaults to 'CORP-TEST-LNX'.

.PARAMETER TestVmAdapterName
    Name of the data VMNetworkAdapter switched across VLANs and WAN. Defaults to 'LAN'.

.PARAMETER TestVmSshHost
    Management IP address of CORP-TEST-LNX reachable via SSH batch mode (e.g., 192.168.1.169).

.PARAMETER TestVmSshUser
    SSH username on CORP-TEST-LNX. Defaults to 'root'.

.PARAMETER OpnsenseSshHost
    OPNsense management IP address. Defaults to '192.168.1.1'.

.PARAMETER OpnsenseSshUser
    SSH username on OPNsense. Defaults to 'root'.

.PARAMETER TrunkSwitchName
    Hyper-V Internal trunk switch name. Defaults to 'CORP-LAB-TRUNK'.

.PARAMETER WanSwitchName
    Hyper-V WAN NAT switch name. Defaults to 'CORP-WAN-NAT'.

.PARAMETER WanTestClientIp
    CIDR IP assigned to CORP-TEST-LNX when attached to CORP-WAN-NAT for WireGuard client testing.

.PARAMETER WanGatewayIp
    Default gateway IP on CORP-WAN-NAT. Defaults to '192.168.150.1'.

.PARAMETER EvidenceDir
    Host output directory for collected CSV/JSON evidence. Defaults to phase2-full\evidence\fw_matrix.

.PARAMETER SkipWireGuard
    Skips live WireGuard Split Tunnel and WG_VPN M2_BASE verification.

.PARAMETER WireGuardOnly
    Skips the 7-VLAN loop and re-runs only WireGuard Split Tunnel and WG_VPN M2_BASE verification,
    preserving prior DHCP check results while replacing stale WG_VPN/summary files.

.EXAMPLE
    .\phase2-full\scripts\run_m2_base_verify.ps1 -TestVmSshHost 192.168.1.169
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$TestVmName = 'CORP-TEST-LNX',

    [Parameter()]
    [string]$TestVmAdapterName = 'LAN',

    [Parameter(Mandatory)]
    [string]$TestVmSshHost,

    [Parameter()]
    [string]$TestVmSshUser = 'root',

    [Parameter()]
    [string]$OpnsenseSshHost = '192.168.1.1',

    [Parameter()]
    [string]$OpnsenseSshUser = 'root',

    [Parameter()]
    [string]$TrunkSwitchName = 'CORP-LAB-TRUNK',

    [Parameter()]
    [string]$WanSwitchName = 'CORP-WAN-NAT',

    [Parameter()]
    [string]$WanTestClientIp = '192.168.150.10/24',

    [Parameter()]
    [string]$WanGatewayIp = '192.168.150.1',

    [Parameter()]
    [string]$EvidenceDir = '',

    [Parameter()]
    [switch]$SkipWireGuard,

    [Parameter()]
    [switch]$WireGuardOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ([string]::IsNullOrWhiteSpace($EvidenceDir)) {
    $EvidenceDir = Join-Path (Join-Path (Join-Path $script:RepoRoot 'phase2-full') 'evidence') 'fw_matrix'
}

function Invoke-AlpineBash {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$ScriptText,

        [Parameter()]
        [switch]$AllowNonZero
    )

    $normalized = $ScriptText -replace "`r`n", "`n"
    $sshTarget = "$TestVmSshUser@$TestVmSshHost"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @($normalized | & ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new $sshTarget "tr -d '\r' | bash -s" 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if (-not $AllowNonZero -and $exitCode -ne 0) {
        $joined = $lines -join "`n"
        throw "Remote bash command failed on $sshTarget (exit=$exitCode):`n$joined"
    }

    return [PSCustomObject]@{
        ExitCode = $exitCode
        Lines    = $lines
    }
}

function Copy-FileToAlpine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LocalPath,

        [Parameter(Mandatory)]
        [string]$RemotePath
    )

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& scp.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new $LocalPath "$TestVmSshUser@${TestVmSshHost}:$RemotePath" 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($exitCode -ne 0) {
        throw "scp to $TestVmSshHost failed (exit=$exitCode): $($out -join "`n")"
    }
}

function Send-TextToAlpineFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Content,

        [Parameter(Mandatory)]
        [string]$RemotePath
    )

    $normalized = $Content -replace "`r`n", "`n"
    $sshTarget = "$TestVmSshUser@$TestVmSshHost"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @($normalized | & ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new $sshTarget "umask 077 && mkdir -p /tmp/wg && tr -d '\r' > $RemotePath && chmod 600 $RemotePath" 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($exitCode -ne 0) {
        throw "Failed writing $RemotePath on $sshTarget (exit=$exitCode): $($out -join "`n")"
    }
}

function Set-TestVmNetworkBinding {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$VmName,

        [Parameter(Mandatory)]
        [string]$AdapterName,

        [Parameter(Mandatory)]
        [string]$SwitchName,

        [Parameter()]
        [int]$VlanId = 0
    )

    if (-not $PSCmdlet.ShouldProcess("${VmName}:$AdapterName", "Bind to $SwitchName (VLAN=$VlanId)")) {
        return
    }

    $adapter = Get-VMNetworkAdapter -VMName $VmName -Name $AdapterName -ErrorAction Stop
    if ($adapter.SwitchName -ne $SwitchName) {
        Connect-VMNetworkAdapter -VMName $VmName -Name $AdapterName -SwitchName $SwitchName
    }
    if ($VlanId -gt 0) {
        Set-VMNetworkAdapterVlan -VMName $VmName -VMNetworkAdapterName $AdapterName -Access -VlanId $VlanId
    }
    else {
        Set-VMNetworkAdapterVlan -VMName $VmName -VMNetworkAdapterName $AdapterName -Untagged
    }
}

if (-not (Test-Path -LiteralPath $EvidenceDir)) {
    New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
}

$localTestSh = Join-Path (Join-Path (Join-Path $script:RepoRoot 'phase2-full') 'tests') 'test_connectivity.sh'
$localMatrixCsv = Join-Path (Join-Path (Join-Path $script:RepoRoot 'phase2-full') 'tests') 'fw_test_matrix.csv'
$localTestPs1 = Join-Path (Join-Path (Join-Path $script:RepoRoot 'phase2-full') 'tests') 'test_connectivity.ps1'
$maskCheckPath = Join-Path (Join-Path $script:RepoRoot 'tools') 'mask_check.ps1'

Write-Output "=== Step 1: Bootstrapping $TestVmName ($TestVmSshHost) ==="
$null = Invoke-AlpineBash -ScriptText @"
rm -rf /tmp/lab /tmp/wg
mkdir -p /tmp/lab/evidence
killall udhcpc 2>/dev/null || true
"@
Copy-FileToAlpine -LocalPath $localTestSh -RemotePath '/tmp/lab/test_connectivity.sh'
Copy-FileToAlpine -LocalPath $localMatrixCsv -RemotePath '/tmp/lab/fw_test_matrix.csv'
$null = Invoke-AlpineBash -ScriptText @"
sed -i 's/\r$//' /tmp/lab/test_connectivity.sh /tmp/lab/fw_test_matrix.csv
chmod +x /tmp/lab/test_connectivity.sh
"@

$vlanRuns = @(
    [PSCustomObject]@{ Vlan = 'MGMT';       VlanId = 10; Gateway = '10.10.10.1'; HostIp = '10.10.10.15';  CheckDhcp = $false; ExpectedDns = '' },
    [PSCustomObject]@{ Vlan = 'MGMT';       VlanId = 10; Gateway = '10.10.10.1'; HostIp = '10.10.10.20';  CheckDhcp = $false; ExpectedDns = '' },
    [PSCustomObject]@{ Vlan = 'SRV';        VlanId = 20; Gateway = '10.10.20.1'; HostIp = '10.10.20.10';  CheckDhcp = $false; ExpectedDns = '' },
    [PSCustomObject]@{ Vlan = 'SRV';        VlanId = 20; Gateway = '10.10.20.1'; HostIp = '10.10.20.20';  CheckDhcp = $false; ExpectedDns = '' },
    [PSCustomObject]@{ Vlan = 'SRV_DB';     VlanId = 25; Gateway = '10.10.25.1'; HostIp = '10.10.25.10';  CheckDhcp = $false; ExpectedDns = '' },
    [PSCustomObject]@{ Vlan = 'HQ_CORP';    VlanId = 30; Gateway = '10.10.30.1'; HostIp = '10.10.30.100'; CheckDhcp = $true;  ExpectedDns = '10.10.20.10' },
    [PSCustomObject]@{ Vlan = 'YARD_OT';    VlanId = 40; Gateway = '10.10.40.1'; HostIp = '10.10.40.100'; CheckDhcp = $true;  ExpectedDns = '10.10.20.10' },
    [PSCustomObject]@{ Vlan = 'WH_BONDED';  VlanId = 50; Gateway = '10.10.50.1'; HostIp = '10.10.50.100'; CheckDhcp = $true;  ExpectedDns = '10.10.20.10' },
    [PSCustomObject]@{ Vlan = 'GUEST_WIFI'; VlanId = 60; Gateway = '10.10.60.1'; HostIp = '10.10.60.100'; CheckDhcp = $true;  ExpectedDns = '1.1.1.1' }
)

$dhcpResults = New-Object System.Collections.Generic.List[PSCustomObject]
$wgResults = New-Object System.Collections.Generic.List[PSCustomObject]
$runFailures = 0

if ($WireGuardOnly) {
    $prevSummaries = @(Get-ChildItem -LiteralPath $EvidenceDir -Filter 'm2_base_summary_*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
    if ($prevSummaries.Count -gt 0) {
        $prevData = Get-Content -LiteralPath $prevSummaries[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -ne $prevData.PSObject.Properties['dhcpChecks']) {
            foreach ($dc in @($prevData.dhcpChecks)) {
                $dhcpResults.Add($dc)
            }
        }
    }
    Get-ChildItem -LiteralPath $EvidenceDir -Filter 'fw_result_WG_VPN_M2_BASE_*' -File -ErrorAction SilentlyContinue | Remove-Item -Force
    Get-ChildItem -LiteralPath $EvidenceDir -Filter 'm2_base_summary_*.json' -File -ErrorAction SilentlyContinue | Remove-Item -Force
}

try {
    if (-not $WireGuardOnly) {
        foreach ($entry in $vlanRuns) {
            Write-Output "=== VLAN $($entry.VlanId) ($($entry.Vlan)) | Host=$($entry.HostIp) ==="
            Set-TestVmNetworkBinding -VmName $TestVmName -AdapterName $TestVmAdapterName -SwitchName $TrunkSwitchName -VlanId $entry.VlanId
            Start-Sleep -Seconds 1

            if ($entry.CheckDhcp) {
                $dhcpCmd = Invoke-AlpineBash -AllowNonZero -ScriptText @"
ip link set eth0 down 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip neigh flush dev eth0 2>/dev/null || true
ip link set eth0 up
: > /etc/resolv.conf
udhcpc -q -n -t 6 -T 2 -i eth0 >/dev/null 2>&1 || true
DHCP_IP=`$(ip -4 -o addr show dev eth0 | awk '{print `$4}' | head -n1)
DHCP_DNS=`$(awk '/^nameserver/{print `$2; exit}' /etc/resolv.conf)
echo "DHCP_IP=`${DHCP_IP:-NONE}"
echo "DHCP_DNS=`${DHCP_DNS:-NONE}"
"@
                $dhcpIp = 'NONE'
                $dhcpDns = 'NONE'
                foreach ($line in $dhcpCmd.Lines) {
                    if ($line -match '^DHCP_IP=(.+)$') { $dhcpIp = $Matches[1].Trim() }
                    elseif ($line -match '^DHCP_DNS=(.+)$') { $dhcpDns = $Matches[1].Trim() }
                }
                $ipPrefix = "10.10.$($entry.VlanId)."
                $dhcpOk = ($dhcpIp.StartsWith($ipPrefix)) -and ($dhcpDns -eq $entry.ExpectedDns)
                $dhcpStatus = if ($dhcpOk) { 'PASS' } else { 'FAIL' }
                if (-not $dhcpOk) { $runFailures++ }
                Write-Output "[$dhcpStatus] DHCP VLAN $($entry.VlanId) ($($entry.Vlan)): Lease=$dhcpIp, DNS=$dhcpDns (Expected DNS=$($entry.ExpectedDns))"
                $dhcpResults.Add([PSCustomObject]@{
                        vlan        = $entry.Vlan
                        vlanId      = $entry.VlanId
                        lease       = $dhcpIp
                        dns         = $dhcpDns
                        expectedDns = $entry.ExpectedDns
                        passed      = $dhcpOk
                    })
            }

            $probeRes = Invoke-AlpineBash -AllowNonZero -ScriptText @"
ip link set eth0 down 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip neigh flush dev eth0 2>/dev/null || true
ip link set eth0 up
ip addr add $($entry.HostIp)/24 dev eth0
ip route replace default via $($entry.Gateway) dev eth0
printf 'nameserver 1.1.1.1\n' > /etc/resolv.conf
sleep 1
bash /tmp/lab/test_connectivity.sh --vlan $($entry.Vlan) --src-host $($entry.HostIp) --stage M2_BASE --evidence-dir /tmp/lab/evidence
"@
            foreach ($line in $probeRes.Lines) {
                Write-Output $line
            }
            if ($probeRes.ExitCode -ne 0) {
                $runFailures++
            }
            Start-Sleep -Seconds 2
        }
    }

    if (-not $SkipWireGuard) {
        Write-Output "=== Step 3: WireGuard Split Tunnel & WG_VPN M2_BASE Verification ==="
        Write-Output "Fetching WireGuard client profiles from $OpnsenseSshUser@$OpnsenseSshHost into memory (password prompt may appear)..."
        $wgRawLines = @(& ssh.exe -o StrictHostKeyChecking=accept-new "$OpnsenseSshUser@$OpnsenseSshHost" "cat /tmp/wg-clients/sales_vpn.conf; echo ===WG_SPLIT===; cat /tmp/wg-clients/admin_vpn.conf")
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to fetch WireGuard profiles from $OpnsenseSshUser@$OpnsenseSshHost (exit=$LASTEXITCODE)"
        }

        $wgJoined = ($wgRawLines -join "`n") -replace "`r`n", "`n"
        $splitToken = "===WG_SPLIT==="
        $splitIdx = $wgJoined.IndexOf($splitToken)
        if ($splitIdx -lt 0) {
            throw "Unexpected response when reading WireGuard client profiles from OPNsense."
        }
        $salesConf = $wgJoined.Substring(0, $splitIdx).Trim() + "`n"
        $adminConf = $wgJoined.Substring($splitIdx + $splitToken.Length).Trim() + "`n"
        if ([string]::IsNullOrWhiteSpace($salesConf) -or [string]::IsNullOrWhiteSpace($adminConf) -or ($salesConf -notmatch '\[Interface\]') -or ($adminConf -notmatch '\[Interface\]')) {
            throw "One or both WireGuard client profiles on OPNsense are empty or invalid."
        }

        Send-TextToAlpineFile -Content $salesConf -RemotePath '/tmp/wg/sales_vpn.conf'
        Send-TextToAlpineFile -Content $adminConf -RemotePath '/tmp/wg/admin_vpn.conf'

        Set-TestVmNetworkBinding -VmName $TestVmName -AdapterName $TestVmAdapterName -SwitchName $WanSwitchName -VlanId 0
        Start-Sleep -Seconds 1

        $salesRes = Invoke-AlpineBash -AllowNonZero -ScriptText @"
set -e
if grep -Fq 'AllowedIPs = 10.10.20.0/24' /tmp/wg/sales_vpn.conf; then
  echo 'SALES_SPLIT_TUNNEL_OK=True'
else
  echo 'SALES_SPLIT_TUNNEL_OK=False'
fi
wg-quick down /tmp/wg/wg0.conf >/dev/null 2>&1 || true
ip link set eth0 down 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip neigh flush dev eth0 2>/dev/null || true
ip link set eth0 up
ip addr add $WanTestClientIp dev eth0
ip route replace default via $WanGatewayIp dev eth0
sleep 2
ping -c 1 -W 1 $WanGatewayIp >/dev/null 2>&1 || true
grep -v -i '^DNS[[:space:]]*=' /tmp/wg/sales_vpn.conf | sed 's|^AllowedIPs[[:space:]]*=.*|AllowedIPs = 10.10.99.1/32, 10.10.20.0/24, 10.10.25.0/24, 10.10.10.0/24|' > /tmp/wg/wg0.conf
chmod 600 /tmp/wg/wg0.conf
wg-quick up /tmp/wg/wg0.conf
SALES_PING=False
for i in 1 2 3 4 5 6; do
  if ping -c 1 -W 2 10.10.99.1 >/dev/null 2>&1; then
    SALES_PING=True
    break
  fi
  sleep 1
done
echo "SALES_GW_PING=`${SALES_PING}"
wg show wg0 | grep -v -i key
rc=0
bash /tmp/lab/test_connectivity.sh --vlan WG_VPN --src-host 10.10.99.10 --stage M2_BASE --evidence-dir /tmp/lab/evidence || rc=`$?
wg-quick down /tmp/wg/wg0.conf >/dev/null 2>&1 || true
exit `$rc
"@
        foreach ($line in $salesRes.Lines) {
            Write-Output $line
        }
        $salesSplitOk = ($salesRes.Lines -contains 'SALES_SPLIT_TUNNEL_OK=True')
        $salesPingOk = ($salesRes.Lines -contains 'SALES_GW_PING=True')
        $salesPassed = $salesSplitOk -and $salesPingOk -and ($salesRes.ExitCode -eq 0)
        if (-not $salesPassed) { $runFailures++ }
        $wgResults.Add([PSCustomObject]@{
                peer          = 'sales_vpn'
                tunnelIp      = '10.10.99.10'
                splitTunnelOk = $salesSplitOk
                gatewayPingOk = $salesPingOk
                matrixExit    = $salesRes.ExitCode
                passed        = $salesPassed
            })

        Start-Sleep -Seconds 2

        $adminRes = Invoke-AlpineBash -AllowNonZero -ScriptText @"
set -e
if grep -Fq 'AllowedIPs = 10.10.10.0/24, 10.10.20.0/24, 10.10.25.0/24' /tmp/wg/admin_vpn.conf; then
  echo 'ADMIN_SPLIT_TUNNEL_OK=True'
else
  echo 'ADMIN_SPLIT_TUNNEL_OK=False'
fi
wg-quick down /tmp/wg/wg0.conf >/dev/null 2>&1 || true
grep -v -i '^DNS[[:space:]]*=' /tmp/wg/admin_vpn.conf | sed 's|^\(AllowedIPs[[:space:]]*=.*\)|\1, 10.10.99.1/32|' > /tmp/wg/wg0.conf
chmod 600 /tmp/wg/wg0.conf
wg-quick up /tmp/wg/wg0.conf
ADMIN_PING=False
for i in 1 2 3 4 5 6; do
  if ping -c 1 -W 2 10.10.99.1 >/dev/null 2>&1; then
    ADMIN_PING=True
    break
  fi
  sleep 1
done
echo "ADMIN_GW_PING=`${ADMIN_PING}"
wg show wg0 | grep -v -i key
echo '=== ADMIN_WG_ROUTES ==='
ip route show dev wg0
wg-quick down /tmp/wg/wg0.conf >/dev/null 2>&1 || true
"@
        foreach ($line in $adminRes.Lines) {
            Write-Output $line
        }
        $adminSplitOk = ($adminRes.Lines -contains 'ADMIN_SPLIT_TUNNEL_OK=True')
        $adminPingOk = ($adminRes.Lines -contains 'ADMIN_GW_PING=True')
        $adminPassed = $adminSplitOk -and $adminPingOk -and ($adminRes.ExitCode -eq 0)
        if (-not $adminPassed) { $runFailures++ }
        $wgResults.Add([PSCustomObject]@{
                peer          = 'admin_vpn'
                tunnelIp      = '10.10.99.2'
                splitTunnelOk = $adminSplitOk
                gatewayPingOk = $adminPingOk
                matrixExit    = $null
                passed        = $adminPassed
            })
    }
}
finally {
    Write-Output "=== Restoring $TestVmName network to $TrunkSwitchName VLAN 40 and cleaning /tmp/wg ==="
    try {
        $null = Invoke-AlpineBash -AllowNonZero -ScriptText @"
wg-quick down /tmp/wg/wg0.conf >/dev/null 2>&1 || true
rm -rf /tmp/wg
ip link set eth0 down 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
"@
    }
    catch {
        Write-Warning "Cleanup on $TestVmName encountered: $($_.Exception.Message)"
    }
    Set-TestVmNetworkBinding -VmName $TestVmName -AdapterName $TestVmAdapterName -SwitchName $TrunkSwitchName -VlanId 40
}

Write-Output "=== Step 4: Collecting Evidence & Aggregating M2_BASE Results ==="
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $scpOut = @(& scp.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$TestVmSshUser@${TestVmSshHost}:/tmp/lab/evidence/fw_result_*_M2_BASE_*" $EvidenceDir 2>&1 | ForEach-Object { "$_" })
    $scpExit = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $prevEap
}
if ($scpExit -ne 0) {
    throw "Failed to collect evidence files from ${TestVmSshHost}: $($scpOut -join "`n")"
}

$wanFiles = @(Get-ChildItem -LiteralPath $EvidenceDir -Filter 'fw_result_WAN_M2_BASE_*.json' -File -ErrorAction SilentlyContinue)
if ($wanFiles.Count -eq 0 -and (Test-Path -LiteralPath $localTestPs1)) {
    Write-Output "No existing WAN M2_BASE evidence found; running local WAN probe..."
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $localTestPs1 -SourceVlan WAN -Stage M2_BASE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
}

$caseMap = @{}
$jsonFiles = @(Get-ChildItem -LiteralPath $EvidenceDir -Filter 'fw_result_*_M2_BASE_*.json' -File | Sort-Object Name)
foreach ($jf in $jsonFiles) {
    $parsed = Get-Content -LiteralPath $jf.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($res in @($parsed.results)) {
        $caseMap[$res.case_id] = [PSCustomObject]@{
            case_id  = $res.case_id
            src_vlan = $res.src_vlan
            src_host = $res.src_host
            dst      = $res.dst
            proto    = $res.proto
            port     = $res.port
            expected = $res.expected
            actual   = $res.actual
            status   = $res.status
            file     = $jf.Name
        }
    }
}

$allCases = @($caseMap.Values | Sort-Object case_id)
$passedCases = @($allCases | Where-Object { $_.status -eq 'PASS' }).Count
$failedCases = @($allCases | Where-Object { $_.status -ne 'PASS' }).Count

$summaryObj = [PSCustomObject]@{
    timestamp       = (Get-Date).ToString('o')
    stage           = 'M2_BASE'
    totalCases      = $allCases.Count
    passedCases     = $passedCases
    failedCases     = $failedCases
    dhcpChecks      = @($dhcpResults)
    wireguardChecks = @($wgResults)
    caseStatuses    = $allCases
}
$summaryPath = Join-Path $EvidenceDir ("m2_base_summary_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
$summaryObj | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath -Encoding UTF8

Write-Output ("=== M2_BASE SUMMARY: Cases={0}/{1} Passed ({2} Failed) | DHCP={3}/{4} | WG={5}/{6} ===" -f `
        $passedCases, $allCases.Count, $failedCases, `
        @($dhcpResults | Where-Object { $_.passed }).Count, $dhcpResults.Count, `
        @($wgResults | Where-Object { $_.passed }).Count, $wgResults.Count)
Write-Output "Summary JSON: $summaryPath"

& $maskCheckPath -Path (Join-Path $script:RepoRoot 'phase2-full')
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if ($failedCases -gt 0 -or $runFailures -gt 0) {
    exit 2
}
exit 0
