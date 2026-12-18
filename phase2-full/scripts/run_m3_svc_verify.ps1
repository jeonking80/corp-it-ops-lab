<#
.SYNOPSIS
    Phase 2 M3 (WO-05) OPC UA 4840, remaining VLANs, WireGuard, and -Stage ALL firewall matrix verifier.

.DESCRIPTION
    Automates P2-09 (OPC UA TCP 4840) and the full WO-05 Step 6 (-Stage ALL) firewall verification:
    1. Bootstraps CORP-TEST-LNX over SSH (ensuring Alpine packages bash/python3/iproute2/coreutils/grep/wireguard-tools)
       and uploads test_connectivity.sh and fw_test_matrix.csv.
    2. Places CORP-TEST-LNX on YARD_OT (VLAN 40, 10.10.40.100), starts a TCP 4840 OPC UA listener, runs
       YARD_OT --stage ALL (including reverse DENY checks), invokes CORP-FS-01 SRV (.30) -Stage ALL while 4840
       is listening, and saves opcua_check_<timestamp>.log.
    3. Cycles CORP-TEST-LNX through WH_BONDED (VLAN 50), GUEST_WIFI (VLAN 60), MGMT (.20), and MGMT (.15, excluding
       M4-deferred FW-09 until CORP-MGMT-DOCKER is deployed).
    4. Tests WireGuard sales_vpn (10.10.99.10) and admin_vpn (10.10.99.2) --stage ALL on CORP-WAN-NAT.
    5. Restores CORP-TEST-LNX to VLAN 40, collects fw_result_*_ALL_* evidence from CORP-TEST-LNX and Windows VMs
       (CORP-DC-01, CORP-DB-01, CORP-FS-01, CORP-PC-001), aggregates m3_all_summary_<timestamp>.json, and runs mask_check.

.PARAMETER TestVmName
    Name of the Hyper-V lightweight Linux test VM. Defaults to 'CORP-TEST-LNX'.

.PARAMETER TestVmAdapterName
    Name of the data VMNetworkAdapter switched across VLANs and WAN. Defaults to 'LAN'.

.PARAMETER TestVmSshHost
    Management IP address of CORP-TEST-LNX reachable via SSH batch mode.

.PARAMETER TestVmSshUser
    SSH username on CORP-TEST-LNX. Defaults to 'root'.

.PARAMETER OpnsenseSshHost
    OPNsense management IP address. Defaults to '192.168.1.1'.

.PARAMETER OpnsenseSshUser
    SSH username on OPNsense. Defaults to 'root'.

.PARAMETER DomainCredential
    Domain administrator PSCredential (e.g. CORP\Administrator) used for PowerShell Direct against Windows VMs.

.PARAMETER TrunkSwitchName
    Hyper-V Internal trunk switch name. Defaults to 'CORP-LAB-TRUNK'.

.PARAMETER WanSwitchName
    Hyper-V WAN NAT switch name. Defaults to 'CORP-WAN-NAT'.

.PARAMETER WanTestClientIp
    CIDR IP assigned to CORP-TEST-LNX when attached to CORP-WAN-NAT for WireGuard client testing.

.PARAMETER WanGatewayIp
    Default gateway IP on CORP-WAN-NAT. Defaults to '192.168.150.1'.

.PARAMETER EvidenceDir
    Host output directory for collected CSV/JSON firewall evidence. Defaults to phase2-full\evidence\fw_matrix.

.PARAMETER OpcUaLogDir
    Host output directory for opcua_check_<timestamp>.log. Defaults to phase2-full\evidence.

.PARAMETER SkipWireGuard
    Skips live WireGuard Split Tunnel and WG_VPN -Stage ALL verification.

.PARAMETER WireGuardOnly
    Skips the VLAN loop and re-runs only WireGuard WG_VPN -Stage ALL verification plus evidence aggregation.

.EXAMPLE
    .\phase2-full\scripts\run_m3_svc_verify.ps1 -TestVmSshHost 192.168.1.169 -DomainCredential $domCred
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

    [Parameter(Mandatory)]
    [PSCredential]$DomainCredential,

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
    [string]$OpcUaLogDir = '',

    [Parameter()]
    [switch]$SkipWireGuard,

    [Parameter()]
    [switch]$WireGuardOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$phase2Dir = Join-Path -Path $script:RepoRoot -ChildPath 'phase2-full'
$phase2EvidenceDir = Join-Path -Path $phase2Dir -ChildPath 'evidence'
if ([string]::IsNullOrWhiteSpace($EvidenceDir)) {
    $EvidenceDir = Join-Path -Path $phase2EvidenceDir -ChildPath 'fw_matrix'
}
if ([string]::IsNullOrWhiteSpace($OpcUaLogDir)) {
    $OpcUaLogDir = $phase2EvidenceDir
}

function Invoke-AlpineRemoteScript {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$ScriptText,

        [Parameter(Mandatory)]
        [string]$SshUser,

        [Parameter(Mandatory)]
        [string]$SshHost,

        [Parameter()]
        [ValidateSet('sh', 'bash')]
        [string]$ShellBin = 'bash',

        [Parameter()]
        [switch]$AllowNonZero
    )

    $normalized = $ScriptText -replace "`r`n", "`n"
    $sshTarget = "${SshUser}@${SshHost}"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @($normalized | & ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new $sshTarget "tr -d '\r' | $ShellBin -s" 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if (-not $AllowNonZero -and $exitCode -ne 0) {
        $joined = $lines -join "`n"
        throw "Remote $ShellBin command failed on $sshTarget (exit=$exitCode):`n$joined"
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
        [string]$RemotePath,

        [Parameter(Mandatory)]
        [string]$SshUser,

        [Parameter(Mandatory)]
        [string]$SshHost
    )

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& scp.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new $LocalPath "${SshUser}@${SshHost}:$RemotePath" 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($exitCode -ne 0) {
        throw "scp to $SshHost failed (exit=$exitCode): $($out -join "`n")"
    }
}

function Send-TextToAlpineFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Content,

        [Parameter(Mandatory)]
        [string]$RemotePath,

        [Parameter(Mandatory)]
        [string]$SshUser,

        [Parameter(Mandatory)]
        [string]$SshHost,

        [Parameter()]
        [string]$TargetDir = '/tmp/wg'
    )

    $normalized = $Content -replace "`r`n", "`n"
    $sshTarget = "${SshUser}@${SshHost}"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @($normalized | & ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new $sshTarget "umask 077 && mkdir -p $TargetDir && tr -d '\r' > $RemotePath && chmod 600 $RemotePath" 2>&1 | ForEach-Object { "$_" })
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

foreach ($dirPath in @($EvidenceDir, $OpcUaLogDir)) {
    if (-not (Test-Path -LiteralPath $dirPath)) {
        New-Item -ItemType Directory -Path $dirPath -Force | Out-Null
    }
}

$localTestSh = Join-Path -Path (Join-Path -Path $phase2Dir -ChildPath 'tests') -ChildPath 'test_connectivity.sh'
$localMatrixCsv = Join-Path -Path (Join-Path -Path $phase2Dir -ChildPath 'tests') -ChildPath 'fw_test_matrix.csv'
$localTestPs1 = Join-Path -Path (Join-Path -Path $phase2Dir -ChildPath 'tests') -ChildPath 'test_connectivity.ps1'
$maskCheckPath = Join-Path -Path (Join-Path -Path $script:RepoRoot -ChildPath 'tools') -ChildPath 'mask_check.ps1'

Write-Output "=== Step 1: Bootstrapping $TestVmName ($TestVmSshHost) ==="
$pkgRes = Invoke-AlpineRemoteScript -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'sh' -ScriptText @"
set -e
if ! command -v bash >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 || ! command -v wg >/dev/null 2>&1 || ! command -v ss >/dev/null 2>&1; then
  apk add --no-cache bash python3 iproute2 coreutils grep wireguard-tools
fi
rm -rf /tmp/lab /tmp/wg
mkdir -p /tmp/lab/evidence
killall udhcpc 2>/dev/null || true
echo "ALPINE_PKGS_READY"
"@
foreach ($line in $pkgRes.Lines) {
    Write-Output $line
}

Copy-FileToAlpine -LocalPath $localTestSh -RemotePath '/tmp/lab/test_connectivity.sh' -SshUser $TestVmSshUser -SshHost $TestVmSshHost
Copy-FileToAlpine -LocalPath $localMatrixCsv -RemotePath '/tmp/lab/fw_test_matrix.csv' -SshUser $TestVmSshUser -SshHost $TestVmSshHost
$null = Invoke-AlpineRemoteScript -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'bash' -ScriptText @"
sed -i 's/\r$//' /tmp/lab/test_connectivity.sh /tmp/lab/fw_test_matrix.csv
chmod +x /tmp/lab/test_connectivity.sh
grep -v '^FW-09,' /tmp/lab/fw_test_matrix.csv > /tmp/lab/fw_matrix_no_fw09.csv
"@

$opcUaStubPy = @'
import socket

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('0.0.0.0', 4840))
srv.listen(16)
while True:
    conn, _addr = srv.accept()
    try:
        conn.close()
    except OSError:
        pass
'@
Send-TextToAlpineFile -Content $opcUaStubPy -RemotePath '/tmp/lab/opcua4840.py' -SshUser $TestVmSshUser -SshHost $TestVmSshHost -TargetDir '/tmp/lab'

$wgResults = New-Object System.Collections.Generic.List[PSCustomObject]
$runFailures = 0

try {
    if (-not $WireGuardOnly) {
        Write-Output "=== Step 2A: YARD_OT (VLAN 40 / 10.10.40.100) + OPC UA 4840 + SRV (.30) -Stage ALL ==="
        Set-TestVmNetworkBinding -VmName $TestVmName -AdapterName $TestVmAdapterName -SwitchName $TrunkSwitchName -VlanId 40
        Start-Sleep -Seconds 1

        $yardRes = Invoke-AlpineRemoteScript -AllowNonZero -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'bash' -ScriptText @"
set -e
ip link set eth0 down 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip neigh flush dev eth0 2>/dev/null || true
ip link set eth0 up
ip addr add 10.10.40.100/24 dev eth0
ip route replace default via 10.10.40.1 dev eth0
printf 'nameserver 10.10.20.10\n' > /etc/resolv.conf
sleep 1
if [ -f /tmp/lab/opcua4840.pid ]; then
  kill "`$(cat /tmp/lab/opcua4840.pid)" 2>/dev/null || true
fi
setsid nohup python3 /tmp/lab/opcua4840.py </dev/null >/tmp/lab/opcua4840.log 2>&1 &
echo `$! > /tmp/lab/opcua4840.pid
sleep 1
ss -tln | grep -F ':4840'
bash /tmp/lab/test_connectivity.sh --vlan YARD_OT --src-host 10.10.40.100 --stage ALL --evidence-dir /tmp/lab/evidence
"@
        foreach ($line in $yardRes.Lines) {
            Write-Output $line
        }
        if ($yardRes.ExitCode -ne 0) {
            $runFailures++
        }

        Write-Output "=== SRV (10.10.20.30 via CORP-FS-01) -> YARD_OT:4840 & SRV_DB:1433 (-Stage ALL) ==="
        $srv30Lines = @(
            Invoke-Command -VMName 'CORP-FS-01' -Credential $DomainCredential -ScriptBlock {
                powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Lab\phase2-full\tests\test_connectivity.ps1' -SourceVlan SRV -SourceHost 10.10.20.30 -Stage ALL -LogDir 'C:\Lab\phase2-full\evidence\fw_matrix'
                Write-Output ("SRV30_FW_EXIT=" + $LASTEXITCODE)
            } | ForEach-Object { "$_" }
        )
        foreach ($line in $srv30Lines) {
            Write-Output $line
        }
        if ($srv30Lines -notcontains 'SRV30_FW_EXIT=0') {
            $runFailures++
        }

        $null = Invoke-AlpineRemoteScript -AllowNonZero -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'bash' -ScriptText @"
if [ -f /tmp/lab/opcua4840.pid ]; then
  kill "`$(cat /tmp/lab/opcua4840.pid)" 2>/dev/null || true
  rm -f /tmp/lab/opcua4840.pid
fi
"@

        $opcUaTs = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $opcUaLogPath = Join-Path -Path $OpcUaLogDir -ChildPath "opcua_check_${opcUaTs}.log"
        $opcUaLines = New-Object System.Collections.Generic.List[string]
        $opcUaLines.Add("=== P2-09 OPC UA TCP 4840 Path Verification ($((Get-Date).ToString('o'))) ===")
        $opcUaLines.Add("--- YARD_OT (10.10.40.100) Listener & Reverse DENY Checks ---")
        foreach ($l in $yardRes.Lines) { $opcUaLines.Add($l) }
        $opcUaLines.Add("--- SRV (10.10.20.30 on CORP-FS-01) Forward ALLOW Check (FW-18 / FW-19) ---")
        foreach ($l in $srv30Lines) { $opcUaLines.Add($l) }
        $opcUaLines | Set-Content -LiteralPath $opcUaLogPath -Encoding UTF8
        Write-Output "Saved OPC UA check log: $opcUaLogPath"

        $remainingRuns = @(
            [PSCustomObject]@{ Vlan = 'WH_BONDED';  VlanId = 50; Gateway = '10.10.50.1'; HostIp = '10.10.50.100'; Dns = '10.10.20.10'; MatrixFile = '/tmp/lab/fw_test_matrix.csv' },
            [PSCustomObject]@{ Vlan = 'GUEST_WIFI'; VlanId = 60; Gateway = '10.10.60.1'; HostIp = '10.10.60.100'; Dns = '1.1.1.1';     MatrixFile = '/tmp/lab/fw_test_matrix.csv' },
            [PSCustomObject]@{ Vlan = 'MGMT';       VlanId = 10; Gateway = '10.10.10.1'; HostIp = '10.10.10.20';  Dns = '10.10.20.10'; MatrixFile = '/tmp/lab/fw_test_matrix.csv' },
            [PSCustomObject]@{ Vlan = 'MGMT';       VlanId = 10; Gateway = '10.10.10.1'; HostIp = '10.10.10.15';  Dns = '10.10.20.10'; MatrixFile = '/tmp/lab/fw_matrix_no_fw09.csv' }
        )

        foreach ($entry in $remainingRuns) {
            Write-Output "=== VLAN $($entry.VlanId) ($($entry.Vlan)) | Host=$($entry.HostIp) | -Stage ALL ==="
            Set-TestVmNetworkBinding -VmName $TestVmName -AdapterName $TestVmAdapterName -SwitchName $TrunkSwitchName -VlanId $entry.VlanId
            Start-Sleep -Seconds 1

            $probeRes = Invoke-AlpineRemoteScript -AllowNonZero -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'bash' -ScriptText @"
ip link set eth0 down 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip neigh flush dev eth0 2>/dev/null || true
ip link set eth0 up
ip addr add $($entry.HostIp)/24 dev eth0
ip route replace default via $($entry.Gateway) dev eth0
printf 'nameserver $($entry.Dns)\n' > /etc/resolv.conf
sleep 1
bash /tmp/lab/test_connectivity.sh --matrix $($entry.MatrixFile) --vlan $($entry.Vlan) --src-host $($entry.HostIp) --stage ALL --evidence-dir /tmp/lab/evidence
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
        Write-Output "=== Step 3: WireGuard WG_VPN (-Stage ALL) Verification ==="
        Write-Output "Fetching WireGuard client profiles from $OpnsenseSshUser@$OpnsenseSshHost into memory (password prompt may appear)..."
        $wgRawLines = @(& ssh.exe -o StrictHostKeyChecking=accept-new "$OpnsenseSshUser@$OpnsenseSshHost" "cat /tmp/wg-clients/sales_vpn.conf; echo ===WG_SPLIT===; cat /tmp/wg-clients/admin_vpn.conf")
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to fetch WireGuard profiles from $OpnsenseSshUser@$OpnsenseSshHost (exit=$LASTEXITCODE)"
        }

        $wgJoined = ($wgRawLines -join "`n") -replace "`r`n", "`n"
        $splitToken = '===WG_SPLIT==='
        $splitIdx = $wgJoined.IndexOf($splitToken)
        if ($splitIdx -lt 0) {
            throw 'Unexpected response when reading WireGuard client profiles from OPNsense.'
        }
        $salesConf = $wgJoined.Substring(0, $splitIdx).Trim() + "`n"
        $adminConf = $wgJoined.Substring($splitIdx + $splitToken.Length).Trim() + "`n"
        if ([string]::IsNullOrWhiteSpace($salesConf) -or [string]::IsNullOrWhiteSpace($adminConf) -or ($salesConf -notmatch '\[Interface\]') -or ($adminConf -notmatch '\[Interface\]')) {
            throw 'One or both WireGuard client profiles on OPNsense are empty or invalid.'
        }

        Send-TextToAlpineFile -Content $salesConf -RemotePath '/tmp/wg/sales_vpn.conf' -SshUser $TestVmSshUser -SshHost $TestVmSshHost
        Send-TextToAlpineFile -Content $adminConf -RemotePath '/tmp/wg/admin_vpn.conf' -SshUser $TestVmSshUser -SshHost $TestVmSshHost

        Set-TestVmNetworkBinding -VmName $TestVmName -AdapterName $TestVmAdapterName -SwitchName $WanSwitchName -VlanId 0
        Start-Sleep -Seconds 1

        $salesRes = Invoke-AlpineRemoteScript -AllowNonZero -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'bash' -ScriptText @"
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
bash /tmp/lab/test_connectivity.sh --vlan WG_VPN --src-host 10.10.99.10 --stage ALL --evidence-dir /tmp/lab/evidence || rc=`$?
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

        $adminRes = Invoke-AlpineRemoteScript -AllowNonZero -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'bash' -ScriptText @"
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
rc=0
bash /tmp/lab/test_connectivity.sh --vlan WG_VPN --src-host 10.10.99.2 --stage ALL --evidence-dir /tmp/lab/evidence || rc=`$?
wg-quick down /tmp/wg/wg0.conf >/dev/null 2>&1 || true
exit `$rc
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
                matrixExit    = $adminRes.ExitCode
                passed        = $adminPassed
            })
    }
}
finally {
    Write-Output "=== Restoring $TestVmName network to $TrunkSwitchName VLAN 40 and cleaning /tmp/wg ==="
    Set-TestVmNetworkBinding -VmName $TestVmName -AdapterName $TestVmAdapterName -SwitchName $TrunkSwitchName -VlanId 40
    try {
        $null = Invoke-AlpineRemoteScript -AllowNonZero -SshUser $TestVmSshUser -SshHost $TestVmSshHost -ShellBin 'bash' -ScriptText @"
if [ -f /tmp/lab/opcua4840.pid ]; then
  kill "`$(cat /tmp/lab/opcua4840.pid)" 2>/dev/null || true
  rm -f /tmp/lab/opcua4840.pid
fi
wg-quick down /tmp/wg/wg0.conf >/dev/null 2>&1 || true
rm -rf /tmp/wg
ip link set eth0 down 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip link set eth0 up
ip addr add 10.10.40.100/24 dev eth0
ip route replace default via 10.10.40.1 dev eth0
printf 'nameserver 10.10.20.10\n' > /etc/resolv.conf
"@
    }
    catch {
        Write-Warning "Cleanup on $TestVmName encountered: $($_.Exception.Message)"
    }
}

Write-Output '=== Step 4: Collecting Evidence & Aggregating -Stage ALL Results ==='
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $scpOut = @(& scp.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$TestVmSshUser@${TestVmSshHost}:/tmp/lab/evidence/fw_result_*_ALL_*" $EvidenceDir 2>&1 | ForEach-Object { "$_" })
    $scpExit = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $prevEap
}
if ($scpExit -ne 0) {
    throw "Failed to collect evidence files from ${TestVmSshHost}: $($scpOut -join "`n")"
}

foreach ($winVm in @('CORP-DC-01', 'CORP-DB-01', 'CORP-FS-01', 'CORP-PC-001')) {
    $vmSess = $null
    try {
        $vmSess = New-PSSession -VMName $winVm -Credential $DomainCredential
        $remoteFiles = @(Invoke-Command -Session $vmSess -ScriptBlock {
            Get-ChildItem -Path 'C:\Lab\phase2-full\evidence\fw_matrix\fw_result_*_ALL_*' -File -ErrorAction SilentlyContinue |
                Select-Object -ExpandProperty FullName
        })
        foreach ($rf in $remoteFiles) {
            Copy-Item -Path $rf -Destination $EvidenceDir -FromSession $vmSess -Force
        }
    }
    finally {
        if ($null -ne $vmSess) {
            Remove-PSSession -Session $vmSess
        }
    }
}

$wanFiles = @(Get-ChildItem -LiteralPath $EvidenceDir -Filter 'fw_result_WAN_*.json' -File -ErrorAction SilentlyContinue)
if ($wanFiles.Count -eq 0 -and (Test-Path -LiteralPath $localTestPs1)) {
    Write-Output 'No existing WAN firewall evidence found; running local WAN probe...'
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $localTestPs1 -SourceVlan WAN -Stage ALL -LogDir $EvidenceDir
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
}

$caseMap = @{}
$jsonFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
foreach ($wf in @(Get-ChildItem -LiteralPath $EvidenceDir -Filter 'fw_result_WAN_*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
    $jsonFiles.Add($wf)
}
foreach ($af in @(Get-ChildItem -LiteralPath $EvidenceDir -Filter 'fw_result_*_ALL_*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
    $jsonFiles.Add($af)
}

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

$matrixRows = @(Import-Csv -LiteralPath $localMatrixCsv)
$deferredM4Cases = New-Object System.Collections.Generic.List[string]
$unexpectedMissing = New-Object System.Collections.Generic.List[string]
foreach ($mr in $matrixRows) {
    if (-not $caseMap.ContainsKey($mr.case_id)) {
        if ($mr.case_id -eq 'FW-09') {
            $deferredM4Cases.Add($mr.case_id)
        }
        else {
            $unexpectedMissing.Add($mr.case_id)
        }
    }
}

if ($unexpectedMissing.Count -gt 0) {
    Write-Warning ("Missing expected matrix cases: " + ($unexpectedMissing -join ', '))
    $runFailures++
}

$allCases = @($caseMap.Values | Sort-Object case_id)
$passedCases = @($allCases | Where-Object { $_.status -eq 'PASS' }).Count
$failedCases = @($allCases | Where-Object { $_.status -ne 'PASS' }).Count
$refusedCases = @($allCases | Where-Object { $_.actual -eq 'REFUSED' }).Count

$summaryObj = [PSCustomObject]@{
    timestamp         = (Get-Date).ToString('o')
    stage             = 'ALL'
    matrixTotalCases  = $matrixRows.Count
    verifiedCases     = $allCases.Count
    passedCases       = $passedCases
    failedCases       = $failedCases
    refusedCases      = $refusedCases
    deferredM4Cases   = @($deferredM4Cases)
    unexpectedMissing = @($unexpectedMissing)
    wireguardChecks   = @($wgResults)
    caseStatuses      = $allCases
}
$summaryPath = Join-Path -Path $EvidenceDir -ChildPath ("m3_all_summary_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
$summaryObj | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath -Encoding UTF8

$deferredText = if ($deferredM4Cases.Count -gt 0) { $deferredM4Cases -join ',' } else { 'none' }
Write-Output ("=== M3_ALL SUMMARY: Cases={0}/{1} Passed ({2} Failed, {3} Refused) | DeferredM4={4} | WG={5}/{6} ===" -f `
        $passedCases, $allCases.Count, $failedCases, $refusedCases, $deferredText, `
        @($wgResults | Where-Object { $_.passed }).Count, $wgResults.Count)
Write-Output "Summary JSON: $summaryPath"

& $maskCheckPath -Path $phase2Dir
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if ($failedCases -gt 0 -or $refusedCases -gt 0 -or $runFailures -gt 0) {
    exit 2
}
exit 0
