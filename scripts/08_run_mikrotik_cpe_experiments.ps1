<#
.SYNOPSIS
  08_run_mikrotik_cpe_experiments.ps1
  Orchestrates live MikroTik CHR 7.26rc4 + Debian 13.8 PQC Lab CPE Integration & H4 Validation:
    - Scenario B: Live MikroTik CHR <-> Linux ns-server WireGuard + 256-bit PSK (Noise_IKpsk2)
                  (N=20 fresh handshakes across W1_fiber & W2_rural4g + iperf3 tunnel throughput + CHR CPU)
    - Scenario C (H4): Live MikroTik CHR MSS Clamping under reduced WAN PMTU (1420 B & 1280 B),
                       comparing Normal PMTU Discovery vs. ICMP Frag-Needed PMTU Black-Hole
                       with H4-MSS-Clamp OFF vs. ON (N=15 cold-PMTU handshakes per cell).
    - Full restoration of CHR & Debian baseline state at completion.
#>
$ErrorActionPreference = 'Stop'

$Key = ($env:PQC_SSH_KEY ?? "$HOME\.ssh\id_ed25519_pqclab")
$Deb = ($env:PQC_DEB_SSH ?? "labuser@<DEBIAN_MGMT_IP>")
$Chr = ($env:PQC_CHR_SSH ?? "admin@<CHR_MGMT_IP>")
$LocalScripts = '$PSScriptRoot\..\scripts'
$LocalPilot   = '$PSScriptRoot\..\data\pilot'

function Invoke-Deb([string]$Cmd) {
    & ssh -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no $Deb $Cmd
    if ($LASTEXITCODE -ne 0) { throw "Debian SSH command failed ($LASTEXITCODE): $Cmd" }
}
function Invoke-Chr([string]$Cmd) {
    & ssh -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no $Chr $Cmd
    if ($LASTEXITCODE -ne 0) { throw "MikroTik SSH command failed ($LASTEXITCODE): $Cmd" }
}

Write-Host '=== [0/4] Deploying 08_linux_cpe_wg_h4_runner.py to Debian ===' -ForegroundColor Cyan
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "$LocalScripts\08_linux_cpe_wg_h4_runner.py" "${Deb}:/tmp/08_linux_cpe_wg_h4_runner.py"
Invoke-Deb 'sudo mkdir -p /opt/pqc_lab/scripts /opt/pqc_lab/results/cpe_pilot && sudo mv /tmp/08_linux_cpe_wg_h4_runner.py /opt/pqc_lab/scripts/ && sudo chmod +x /opt/pqc_lab/scripts/08_linux_cpe_wg_h4_runner.py && sudo rm -f /opt/pqc_lab/results/cpe_pilot/cpe_h4_mss_clamping_pilot.json'

Write-Host '=== [1/4] Scenario B: Configuring Live MikroTik CHR <-> Linux WireGuard + 256-bit PSK ===' -ForegroundColor Cyan
# Generate server keypair + 256-bit PSK on Debian
$wgInit = @'
sudo mkdir -p /opt/pqc_lab/wg
wg genkey | sudo tee /opt/pqc_lab/wg/srv_priv.key >/dev/null
sudo cat /opt/pqc_lab/wg/srv_priv.key | wg pubkey | sudo tee /opt/pqc_lab/wg/srv_pub.key >/dev/null
wg genpsk | sudo tee /opt/pqc_lab/wg/shared.psk >/dev/null
echo "SRV_PUB=$(sudo cat /opt/pqc_lab/wg/srv_pub.key)"
echo "PSK=$(sudo cat /opt/pqc_lab/wg/shared.psk)"
'@
$wgInitB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($wgInit -replace "`r`n","`n")))
$wgOut = Invoke-Deb "echo $wgInitB64 | base64 -d | bash"
$srvPub = ($wgOut | Select-String '^SRV_PUB=').ToString().Split('=',2)[1].Trim()
$pskVal = ($wgOut | Select-String '^PSK=').ToString().Split('=',2)[1].Trim()
Write-Host "Server WG Pub: $srvPub"

# Clean any prior wg-pqc on CHR, create fresh wg-pqc interface (MTU 1420, port 51820), get CHR public key
Invoke-Chr '/interface/wireguard/peers/remove [find interface=wg-pqc]; /ip/address/remove [find interface=wg-pqc]; /ip/route/remove [find comment=WG-PQC-Test]; /interface/wireguard/remove [find name=wg-pqc]'
Invoke-Chr '/interface/wireguard/add name=wg-pqc listen-port=51820 mtu=1420'
$chrPubRaw = Invoke-Chr ':put [/interface/wireguard/get wg-pqc public-key]'
$chrPub = ($chrPubRaw | Where-Object { $_.Trim().Length -ge 40 } | Select-Object -First 1).Trim()
Write-Host "CHR WG Pub:    $chrPub"

# Assign tunnel IP 10.99.0.1/30 + peer with 256-bit PSK on CHR (use escaped quotes for base64 keys)
$chrWgPeerCmd = '/ip/address/add address=10.99.0.1/30 interface=wg-pqc comment=WG-PQC; /interface/wireguard/peers/add interface=wg-pqc public-key=\"' + $srvPub + '\" preshared-key=\"' + $pskVal + '\" endpoint-address=10.30.1.2 endpoint-port=51820 allowed-address=10.99.0.2/32'
Invoke-Chr $chrWgPeerCmd

# Configure wg0 inside ns-server (10.99.0.2/30, MTU 1420) + route to 10.10.1.0/24 via wg0?
# Keep 10.10.1.0/24 on veth-srv for normal tests; only route 10.99.0.0/30 via wg0, and add route on ns-client to 10.99.0.0/30 via CHR (default gw 10.10.1.1)!
# Wait: for iperf3 from ns-client (10.10.1.2) -> 10.99.0.2, ns-server needs return route to 10.10.1.2 via wg0 OR we test iperf3 via wg0 with allowed-ips 10.99.0.1/32,10.10.1.0/24 + temporary route on ns-server!
$wgLinux = @"
sudo ip netns exec ns-server ip link del wg0 2>/dev/null || true
sudo ip netns exec ns-server ip link add dev wg0 type wireguard
sudo ip netns exec ns-server ip addr add 10.99.0.2/30 dev wg0
sudo ip netns exec ns-server ip link set dev wg0 mtu 1420
sudo ip netns exec ns-server wg set wg0 listen-port 51820 private-key /opt/pqc_lab/wg/srv_priv.key peer '$chrPub' preshared-key /opt/pqc_lab/wg/shared.psk endpoint 10.20.1.1:51820 allowed-ips 10.99.0.1/32,10.10.1.0/24
sudo ip netns exec ns-server ip link set wg0 up
sudo ip netns exec ns-server ip route replace 10.10.1.0/24 dev wg0
sudo ip netns exec ns-server ping -c 3 -W 2 10.99.0.1
sudo ip netns exec ns-server wg show wg0
"@
$wgLinuxB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($wgLinux -replace "`r`n","`n")))
Invoke-Deb "echo $wgLinuxB64 | base64 -d | bash"

Write-Host '=== [2/4] Running Scenario B Benchmark (WG + 256-bit PSK: N=20 W1 & W2 + iperf3) ===' -ForegroundColor Cyan
# Ensure CHR knows to forward 10.10.1.2 <-> 10.99.0.2 via wg-pqc (10.99.0.0/30 is directly connected on wg-pqc!)
Invoke-Deb "sudo python3 /opt/pqc_lab/scripts/08_linux_cpe_wg_h4_runner.py wg_bench --chr-pub '$chrPub' --psk-path /opt/pqc_lab/wg/shared.psk --n-runs 20"

# Sample CHR CPU load during a 6-second live WireGuard+PSK iperf3 burst (100% lossless baseline throughput & CPU)
$cpuJob = Start-Job -ScriptBlock {
    param($Key, $Deb)
    & ssh -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no $Deb 'sudo ip netns exec ns-server iperf3 -s -B 10.99.0.2 -1 >/dev/null 2>&1 & sleep 0.5; sudo ip netns exec ns-client iperf3 -c 10.99.0.2 -t 6 -J | sudo tee /opt/pqc_lab/results/cpe_pilot/wg_baseline_iperf3.json >/dev/null'
} -ArgumentList $Key, $Deb
Start-Sleep -Seconds 2
$chrCpuSamples = @()
for ($s = 1; $s -le 4; $s++) {
    $res = Invoke-Chr '/system/resource/print'
    $cpuLine = ($res | Select-String 'cpu-load:').ToString().Trim()
    $memLine = ($res | Select-String 'free-memory:').ToString().Trim()
    $chrCpuSamples += "sample_${s}: $cpuLine | $memLine"
    Start-Sleep -Seconds 1
}
Wait-Job $cpuJob | Receive-Job
Remove-Job $cpuJob
$chrCpuSamples | ForEach-Object { Write-Host "  CHR Telemetry -> $_" }
$chrCpuSamples | Set-Content -Encoding utf8 "$LocalPilot\cpe_wg_chr_cpu_telemetry.txt"

# Tear down temporary WireGuard tunnel and restore ns-server route to 10.10.1.0/24 via 10.30.1.1 before Scenario C (H4)!
Write-Host '--- Cleaning up WireGuard tunnel before Scenario C (H4) ---' -ForegroundColor Yellow
Invoke-Chr '/interface/wireguard/peers/remove [find interface=wg-pqc]; /ip/address/remove [find interface=wg-pqc]; /interface/wireguard/remove [find name=wg-pqc]'
Invoke-Deb 'sudo ip netns exec ns-server ip link del wg0 2>/dev/null || true; sudo ip netns exec ns-server ip route replace 10.10.1.0/24 via 10.30.1.1 dev veth-srv; sudo ip netns exec ns-client ping -c 2 -W 2 10.30.1.2'

Write-Host '=== [3/4] Scenario C (H4): MikroTik CHR MSS Clamping @ PMTU 1420 B & 1280 B (Normal vs Black-Hole) ===' -ForegroundColor Cyan
# Note on CHR Black-Hole: drop ICMP Type 3 Code 4 generated by CHR (chain=output) AND forwarded (chain=forward)
# while ns-wan drops ICMP Type 3 Code 4 on OUTPUT & FORWARD.
# When H4-MSS-Clamp is ENABLED on CHR (out-interface=ether2 & in-interface=ether2, new-mss=clamp-to-pmtu),
# CHR rewrites SYN/SYN-ACK MSS to (ether2 MTU - 40) = 1380 B (for 1420) or 1240 B (for 1280) BEFORE oversized segments are ever emitted!

$h4Matrix = @(
    @{ Label='pmtu1420_normal_mssOFF';    Mtu=1420; Blackhole=$false; Clamp=$false },
    @{ Label='pmtu1420_normal_mssON';     Mtu=1420; Blackhole=$false; Clamp=$true  },
    @{ Label='pmtu1420_blackhole_mssOFF'; Mtu=1420; Blackhole=$true;  Clamp=$false },
    @{ Label='pmtu1420_blackhole_mssON';  Mtu=1420; Blackhole=$true;  Clamp=$true  },
    @{ Label='pmtu1280_normal_mssOFF';    Mtu=1280; Blackhole=$false; Clamp=$false },
    @{ Label='pmtu1280_normal_mssON';     Mtu=1280; Blackhole=$false; Clamp=$true  },
    @{ Label='pmtu1280_blackhole_mssOFF'; Mtu=1280; Blackhole=$true;  Clamp=$false },
    @{ Label='pmtu1280_blackhole_mssON';  Mtu=1280; Blackhole=$true;  Clamp=$true  }
)

try {
    foreach ($c in $h4Matrix) {
        $mssVal = $c.Mtu - 40
        $mssRange = "$($mssVal + 1)-65535"
        Write-Host "`n--- Running H4 Cell: $($c.Label) (PMTU=$($c.Mtu), MSS=$mssVal, BlackHole=$($c.Blackhole), MSSClamp=$($c.Clamp)) ---" -ForegroundColor Green
        # Explicit bidirectional MSS Clamping on MikroTik CHR (protects BOTH ServerHello+Cert via SYN & PQ ClientHello via SYN-ACK!)
        if ($c.Clamp) {
            Invoke-Chr "/ip/firewall/mangle/set [find comment=H4-MSS-Clamp-WAN] new-mss=$mssVal tcp-mss=$mssRange disabled=no; /ip/firewall/mangle/set [find comment=H4-MSS-Clamp-Return] new-mss=$mssVal tcp-mss=$mssRange disabled=no"
            $mssState = "ON_explicit_$mssVal"
        } else {
            Invoke-Chr '/ip/firewall/mangle/set [find comment=H4-MSS-Clamp-WAN] disabled=yes; /ip/firewall/mangle/set [find comment=H4-MSS-Clamp-Return] disabled=yes'
            $mssState = 'OFF'
        }

        $bhFlag = if ($c.Blackhole) { '--blackhole' } else { '' }
        # Use N=5 for blackhole OFF (fast fail confirmation, ~25s max per broken suite) and N=15 for all working cells
        $nRuns = if ($c.Blackhole -and -not $c.Clamp) { 5 } else { 15 }
        Invoke-Deb "sudo python3 /opt/pqc_lab/scripts/08_linux_cpe_wg_h4_runner.py h4_bench --label $($c.Label) --wan W2_rural4g --mtu $($c.Mtu) $bhFlag --mss-state $mssState --n-runs $nRuns"
    }
} finally {
    Write-Host '=== [4/4] Restoring Clean Baseline on CHR and Debian ===' -ForegroundColor Yellow
    Invoke-Chr '/ip/firewall/mangle/set [find comment=H4-MSS-Clamp-WAN] new-mss=clamp-to-pmtu !tcp-mss disabled=yes; /ip/firewall/mangle/set [find comment=H4-MSS-Clamp-Return] new-mss=clamp-to-pmtu !tcp-mss disabled=yes'
    Invoke-Deb 'sudo python3 /opt/pqc_lab/scripts/08_linux_cpe_wg_h4_runner.py cleanup'
}

Write-Host '=== Pulling CPE Pilot Results to Local Workspace ===' -ForegroundColor Cyan
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "${Deb}:/opt/pqc_lab/results/cpe_pilot/cpe_wireguard_psk_pilot.json" "$LocalPilot\cpe_wireguard_psk_pilot.json"
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "${Deb}:/opt/pqc_lab/results/cpe_pilot/cpe_h4_mss_clamping_pilot.json" "$LocalPilot\cpe_h4_mss_clamping_pilot.json"
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "${Deb}:/opt/pqc_lab/results/cpe_pilot/wg_baseline_iperf3.json" "$LocalPilot\cpe_wg_baseline_iperf3.json"
Write-Host 'ALL MIKROTIK CPE & H4 EXPERIMENTS COMPLETED!' -ForegroundColor Green
