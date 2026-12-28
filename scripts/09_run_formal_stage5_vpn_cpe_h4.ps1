<#
.SYNOPSIS
  09_run_formal_stage5_vpn_cpe_h4.ps1
  Executes Formal Stage 5 of Idea 1 (IEEE Communications Magazine 2027):
    - 5A: strongSwan 6.2.0 IKEv2 (Classic vs RFC 8784 PPK vs RFC 9370 ML-KEM-768), N=500/cell
          across W1_fiber:1500, W2_rural4g:1420, W3_satellite:1420, W3_satellite:1280 (6,000 SAs)
    - 5B: Live MikroTik CHR 7.26rc4 <-> Linux ns-server WireGuard + 256-bit PSK (Noise_IKpsk2),
          N=500 fresh handshakes across W1_fiber, W2_rural4g, W3_satellite (1,500 handshakes)
    - 5C: Formal H4 Bidirectional MikroTik CHR MSS Clamping @ W2_rural4g (PMTU 1420 & 1280 B),
          Normal PMTU (N=100 OFF vs ON) & PMTU Black-Hole (N=20 OFF vs N=100 ON) (1,920 trials)
    - Pulls ALL formal summaries + ALL formal raw CSVs (Stages 1-5) into data\formal\
#>
$ErrorActionPreference = 'Stop'

$Key = ($env:PQC_SSH_KEY ?? "$HOME\.ssh\id_ed25519_pqclab")
$Deb = ($env:PQC_DEB_SSH ?? "labuser@<DEBIAN_MGMT_IP>")
$Chr = ($env:PQC_CHR_SSH ?? "admin@<CHR_MGMT_IP>")
$LocalFormal = '$PSScriptRoot\..\data\formal'
New-Item -ItemType Directory -Force -Path "$LocalFormal\raw" | Out-Null

function Invoke-Deb([string]$Cmd) {
    & ssh -n -i $Key -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=no -o ServerAliveInterval=30 -o ServerAliveCountMax=20 $Deb $Cmd
    if ($LASTEXITCODE -ne 0) { throw "Debian SSH failed ($LASTEXITCODE): $Cmd" }
}
function Invoke-Chr([string]$Cmd) {
    & ssh -n -i $Key -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=no -o ServerAliveInterval=15 -o ServerAliveCountMax=3 $Chr $Cmd
    if ($LASTEXITCODE -ne 0) { throw "MikroTik SSH failed ($LASTEXITCODE): $Cmd" }
}

Write-Host '=== [5A/3] Formal IPsec IKEv2 (strongSwan 6.2.0, N=500 x 3 configs x 4 cells = 6,000 SAs) ===' -ForegroundColor Cyan
Invoke-Deb 'df -h /; sudo python3 -u /opt/pqc_lab/scripts/07_bench_vpn_ipsec_wg.py --runs 500 --tag formal_ikev2 --out-dir /opt/pqc_lab/data/formal --cells W1_fiber:1500 W2_rural4g:1420 W3_satellite:1420 W3_satellite:1280 --resume'
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "${Deb}:/opt/pqc_lab/data/formal/formal_ikev2_ikev2_summary.json" "$LocalFormal\formal_ikev2_summary.json"
Write-Host 'BLOCK 5A COMPLETED!' -ForegroundColor Green

Write-Host '=== [5B/3] Formal Live MikroTik CHR <-> Linux WireGuard + 256-bit PSK (N=500 x 3 WANs = 1,500 handshakes) ===' -ForegroundColor Cyan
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

Invoke-Chr '/interface/wireguard/peers/remove [find interface=wg-pqc]; /ip/address/remove [find interface=wg-pqc]; /interface/wireguard/remove [find name=wg-pqc]'
Invoke-Chr '/interface/wireguard/add name=wg-pqc listen-port=51820 mtu=1420'
$chrPubRaw = Invoke-Chr ':put [/interface/wireguard/get wg-pqc public-key]'
$chrPub = ($chrPubRaw | Where-Object { $_.Trim().Length -ge 40 } | Select-Object -First 1).Trim()
$chrWgPeerCmd = '/ip/address/add address=10.99.0.1/30 interface=wg-pqc comment=WG-PQC; /interface/wireguard/peers/add interface=wg-pqc public-key=\"' + $srvPub + '\" preshared-key=\"' + $pskVal + '\" endpoint-address=10.30.1.2 endpoint-port=51820 allowed-address=10.99.0.2/32'
Invoke-Chr $chrWgPeerCmd

$wgLinux = @"
sudo ip netns exec ns-server ip link del wg0 2>/dev/null || true
sudo ip netns exec ns-server ip link add dev wg0 type wireguard
sudo ip netns exec ns-server ip addr add 10.99.0.2/30 dev wg0
sudo ip netns exec ns-server ip link set dev wg0 mtu 1420
sudo ip netns exec ns-server wg set wg0 listen-port 51820 private-key /opt/pqc_lab/wg/srv_priv.key peer '$chrPub' preshared-key /opt/pqc_lab/wg/shared.psk endpoint 10.20.1.1:51820 allowed-ips 10.99.0.1/32,10.10.1.0/24
sudo ip netns exec ns-server ip link set wg0 up
sudo ip netns exec ns-server ip route replace 10.10.1.0/24 dev wg0
sudo ip netns exec ns-server ping -c 3 -W 2 10.99.0.1
"@
$wgLinuxB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($wgLinux -replace "`r`n","`n")))
try {
    Invoke-Deb "echo $wgLinuxB64 | base64 -d | bash"
    Invoke-Deb "sudo python3 -u /opt/pqc_lab/scripts/08_linux_cpe_wg_h4_runner.py wg_bench --chr-pub '$chrPub' --psk-path /opt/pqc_lab/wg/shared.psk --profiles W1_fiber W2_rural4g W3_satellite --n-runs 500 --out /opt/pqc_lab/data/formal/formal_wg_psk_summary.json --raw-csv-prefix /opt/pqc_lab/data/formal/raw/formal_wg_psk"
} finally {
    Invoke-Chr '/interface/wireguard/peers/remove [find interface=wg-pqc]; /ip/address/remove [find interface=wg-pqc]; /interface/wireguard/remove [find name=wg-pqc]'
    Invoke-Deb 'sudo ip netns exec ns-server ip link del wg0 2>/dev/null || true; sudo ip netns exec ns-server ip route replace 10.10.1.0/24 via 10.30.1.1 dev veth-srv; sudo ip netns exec ns-client ping -c 2 -W 2 10.30.1.2'
}
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "${Deb}:/opt/pqc_lab/data/formal/formal_wg_psk_summary.json" "$LocalFormal\formal_wg_psk_summary.json"
Write-Host 'BLOCK 5B COMPLETED!' -ForegroundColor Green

Write-Host '=== [5C/3] Formal H4 Bidirectional MikroTik CHR MSS Clamping (W2_rural4g, PMTU 1420 & 1280 B) ===' -ForegroundColor Cyan
Invoke-Deb 'sudo rm -f /opt/pqc_lab/data/formal/formal_h4_mss_clamping.json'
$h4Matrix = @(
    @{ Label='pmtu1420_normal_mssOFF';    Mtu=1420; Blackhole=$false; Clamp=$false; N=100 },
    @{ Label='pmtu1420_normal_mssON';     Mtu=1420; Blackhole=$false; Clamp=$true;  N=100 },
    @{ Label='pmtu1420_blackhole_mssOFF'; Mtu=1420; Blackhole=$true;  Clamp=$false; N=20  },
    @{ Label='pmtu1420_blackhole_mssON';  Mtu=1420; Blackhole=$true;  Clamp=$true;  N=100 },
    @{ Label='pmtu1280_normal_mssOFF';    Mtu=1280; Blackhole=$false; Clamp=$false; N=100 },
    @{ Label='pmtu1280_normal_mssON';     Mtu=1280; Blackhole=$false; Clamp=$true;  N=100 },
    @{ Label='pmtu1280_blackhole_mssOFF'; Mtu=1280; Blackhole=$true;  Clamp=$false; N=20  },
    @{ Label='pmtu1280_blackhole_mssON';  Mtu=1280; Blackhole=$true;  Clamp=$true;  N=100 }
)
try {
    foreach ($c in $h4Matrix) {
        $mssVal = $c.Mtu - 40
        $mssRange = "$($mssVal + 1)-65535"
        Write-Host "--- H4 Formal Cell: $($c.Label) (PMTU=$($c.Mtu), MSS=$mssVal, BH=$($c.Blackhole), Clamp=$($c.Clamp), N=$($c.N)) ---"
        if ($c.Clamp) {
            Invoke-Chr "/ip/firewall/mangle/set [find comment=H4-MSS-Clamp-WAN] new-mss=$mssVal tcp-mss=$mssRange disabled=no; /ip/firewall/mangle/set [find comment=H4-MSS-Clamp-Return] new-mss=$mssVal tcp-mss=$mssRange disabled=no; /ip/firewall/mangle/reset-counters-all"
            $mssState = "ON_explicit_$mssVal"
        } else {
            Invoke-Chr '/ip/firewall/mangle/set [find comment=H4-MSS-Clamp-WAN] disabled=yes; /ip/firewall/mangle/set [find comment=H4-MSS-Clamp-Return] disabled=yes'
            $mssState = 'OFF'
        }
        $bhFlag = if ($c.Blackhole) { '--blackhole' } else { '' }
        Invoke-Deb "sudo python3 -u /opt/pqc_lab/scripts/08_linux_cpe_wg_h4_runner.py h4_bench --label $($c.Label) --wan W2_rural4g --mtu $($c.Mtu) $bhFlag --mss-state $mssState --n-runs $($c.N) --out /opt/pqc_lab/data/formal/formal_h4_mss_clamping.json"
    }
} finally {
    Invoke-Chr '/ip/firewall/mangle/set [find comment=H4-MSS-Clamp-WAN] new-mss=clamp-to-pmtu !tcp-mss disabled=yes; /ip/firewall/mangle/set [find comment=H4-MSS-Clamp-Return] new-mss=clamp-to-pmtu !tcp-mss disabled=yes'
    Invoke-Deb 'sudo python3 /opt/pqc_lab/scripts/08_linux_cpe_wg_h4_runner.py cleanup'
}
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "${Deb}:/opt/pqc_lab/data/formal/formal_h4_mss_clamping.json" "$LocalFormal\formal_h4_mss_clamping.json"

Write-Host '=== Pulling Complete Formal Raw CSV Archive (All Stages 1-5) ===' -ForegroundColor Cyan
Invoke-Deb 'tar -czf /tmp/formal_all_raw_csv.tar.gz -C /opt/pqc_lab/data/formal/raw .'
& scp -i $Key -o BatchMode=yes -o StrictHostKeyChecking=no "${Deb}:/tmp/formal_all_raw_csv.tar.gz" "$LocalFormal\formal_all_raw_csv.tar.gz"
tar -xzf "$LocalFormal\formal_all_raw_csv.tar.gz" -C "$LocalFormal\raw"
Remove-Item "$LocalFormal\formal_all_raw_csv.tar.gz" -Force
Write-Host 'ALL STAGE 5 FORMAL DATA COLLECTED AND ARCHIVED!' -ForegroundColor Green
