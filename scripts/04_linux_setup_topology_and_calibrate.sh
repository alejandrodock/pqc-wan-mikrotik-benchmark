#!/usr/bin/env bash
# ==============================================================================
# Paso 4 (Dentro de VM 1: Debian13-PQC-Lab)
# Construye la topologia aislada de 3 namespaces atravesando MikroTik-CHR-v7
# y ejecuta las pruebas de calibracion cero C1-C4 (Protocolo Pre-Instalacion).
#
# Topologia:
#   ns-client (NIC-LAN 00:15:5d:00:03:01 -> 10.10.1.2/24)
#       |  [vSwitch-LAN]
#   MikroTik-CHR-v7 (ether1: 10.10.1.1/24 | ether2: 10.20.1.1/24)
#       |  [vSwitch-WAN]
#   ns-wan (NIC-WAN 00:15:5d:00:03:02 -> 10.20.1.2/24 | veth-wan -> 10.30.1.1/24)
#       |  [veth pair interno, tc netem aplicado aqui]
#   ns-server (veth-srv -> 10.30.1.2/24)
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Ejecutar como root: sudo bash $0"
  exit 1
fi

MAC_LAN="00:15:5d:00:03:01"
MAC_WAN="00:15:5d:00:03:02"

find_iface_by_mac() {
  local target_mac="$1"
  for p in /sys/class/net/*/address; do
    local mac
    mac=$(cat "$p" 2>/dev/null | tr '[:upper:]' '[:lower:]')
    if [[ "$mac" == "$target_mac" ]]; then
      basename "$(dirname "$p")"
      return 0
    fi
  done
  return 1
}

echo "=== [1/5] Limpiando namespaces previos (si existen) ==="
# Devolver interfaces fisicas al root netns antes de borrar namespaces
if ip netns list | grep -qw ns-client; then
  ip netns exec ns-client ip link set eth-lan netns 1 2>/dev/null || true
  ip netns del ns-client
fi
if ip netns list | grep -qw ns-wan; then
  ip netns exec ns-wan ip link set eth-wan netns 1 2>/dev/null || true
  ip netns del ns-wan
fi
if ip netns list | grep -qw ns-server; then
  ip netns del ns-server
fi
ip link del veth-wan 2>/dev/null || true

echo "=== [2/5] Localizando NIC-LAN ($MAC_LAN) y NIC-WAN ($MAC_WAN) por MAC ==="
IF_LAN=$(find_iface_by_mac "$MAC_LAN") || { echo "ERROR: No se encontro NIC-LAN ($MAC_LAN)"; ip -br link; exit 1; }
IF_WAN=$(find_iface_by_mac "$MAC_WAN") || { echo "ERROR: No se encontro NIC-WAN ($MAC_WAN)"; ip -br link; exit 1; }
echo "Detectadas: NIC-LAN=$IF_LAN | NIC-WAN=$IF_WAN"

echo "=== [3/5] Creando namespaces ns-client, ns-wan y ns-server ==="
ip netns add ns-client
ip netns add ns-wan
ip netns add ns-server

# Mover NICs fisicas a sus namespaces
ip link set "$IF_LAN" netns ns-client name eth-lan
ip link set "$IF_WAN" netns ns-wan name eth-wan

# Crear enlace veth entre ns-wan y ns-server
ip link add veth-wan type veth peer name veth-srv
ip link set veth-wan netns ns-wan
ip link set veth-srv netns ns-server

# Configurar ns-client
ip netns exec ns-client ip link set lo up
ip netns exec ns-client ip link set eth-lan up
ip netns exec ns-client ip addr add 10.10.1.2/24 dev eth-lan
ip netns exec ns-client ip route add default via 10.10.1.1
ip netns exec ns-client sysctl -qw net.ipv4.tcp_no_metrics_save=1
ip netns exec ns-client ethtool -K eth-lan tso off gso off gro off 2>/dev/null || true

# Configurar ns-wan (router emulador WAN)
ip netns exec ns-wan ip link set lo up
ip netns exec ns-wan ip link set eth-wan up
ip netns exec ns-wan ip link set veth-wan up
ip netns exec ns-wan ip addr add 10.20.1.2/24 dev eth-wan
ip netns exec ns-wan ip addr add 10.30.1.1/24 dev veth-wan
ip netns exec ns-wan ip route add 10.10.1.0/24 via 10.20.1.1
ip netns exec ns-wan sysctl -qw net.ipv4.ip_forward=1
ip netns exec ns-wan sysctl -qw net.ipv4.tcp_no_metrics_save=1
ip netns exec ns-wan ethtool -K eth-wan tso off gso off gro off 2>/dev/null || true
ip netns exec ns-wan ethtool -K veth-wan tso off gso off gro off 2>/dev/null || true

# Configurar ns-server (servidor NOC)
ip netns exec ns-server ip link set lo up
ip netns exec ns-server ip link set veth-srv up
ip netns exec ns-server ip addr add 10.30.1.2/24 dev veth-srv
ip netns exec ns-server ip route add default via 10.30.1.1
ip netns exec ns-server sysctl -qw net.ipv4.tcp_no_metrics_save=1
ip netns exec ns-server ethtool -K veth-srv tso off gso off gro off 2>/dev/null || true

echo "=== [4/5] Verificando conectividad extremo a extremo (ns-client -> CHR -> ns-wan -> ns-server) ==="
ip netns exec ns-client ping -c 3 -W 2 10.10.1.1
ip netns exec ns-client ping -c 3 -W 2 10.30.1.2

echo "=== [5/5] Ejecutando Calibraciones Cero (C1, C2, C3, C4) ==="
echo "--- C2: Verificacion Offloading (TSO/GSO/GRO OFF) ---"
for pair in "ns-client:eth-lan" "ns-wan:eth-wan" "ns-wan:veth-wan" "ns-server:veth-srv"; do
  ns="${pair%%:*}"; dev="${pair##*:}"
  echo "[$ns / $dev]"
  ip netns exec "$ns" ethtool -k "$dev" | grep -E "tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload" || true
done

echo "--- C3: Verificacion PMTU 1500 B (ping -M do -s 1472) ---"
ip netns exec ns-client ping -M do -s 1472 -c 3 -W 2 10.30.1.2

echo "--- C1: Rendimiento base atravesando MikroTik CHR (esperado >= 100 Mbps con Trial P1) ---"
pkill -f "iperf3 -s" 2>/dev/null || true
ip netns exec ns-server iperf3 -s -D -B 10.30.1.2
sleep 1
ip netns exec ns-client iperf3 -c 10.30.1.2 -t 5 -f m
pkill -f "iperf3 -s" 2>/dev/null || true

echo "--- C4: Prueba de calibracion tc netem (80 ms RTT + gemodel ~2% rafagas por sentido: p=1.02%, r=50%, 1-h=100%, 1-k=0%) ---"
ip netns exec ns-wan tc qdisc replace dev veth-wan root netem delay 40ms 5ms loss gemodel 1.02% 50% 100% 0%
ip netns exec ns-wan tc qdisc replace dev eth-wan root netem delay 40ms 5ms loss gemodel 1.02% 50% 100% 0%
ip netns exec ns-client ping -c 200 -i 0.02 -q 10.30.1.2 || true
ip netns exec ns-wan tc qdisc del dev veth-wan root
ip netns exec ns-wan tc qdisc del dev eth-wan root

echo "=== TOPOLOGIA Y CALIBRACIONES C1-C4 COMPLETADAS ==="
