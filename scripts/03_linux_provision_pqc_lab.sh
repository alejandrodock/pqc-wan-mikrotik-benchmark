#!/usr/bin/env bash
# ==============================================================================
# Paso 3 (Dentro de VM 1: Debian 13.8.0 Server — sin GUI)
# Instala el stack PQC nativo 2026 (OpenSSL 3.5 LTS, OpenSSH 10, strongSwan 6),
# herramientas de emulacion/captura/estadistica, desactiva offloading y verifica
# el entorno antes de iniciar la calibracion C1-C6.
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Ejecutar como root: sudo bash $0"
  exit 1
fi

echo "=== [1/4] Instalando paquetes nativos Debian 13 (OpenSSL 3.5, OpenSSH 10, strongSwan 6) ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  openssl openssh-server openssh-client \
  strongswan strongswan-swanctl charon-systemd libstrongswan-extra-plugins \
  wireguard-tools iproute2 iptables nftables ethtool \
  tcpdump tshark iperf3 curl git jq \
  python3 python3-pip python3-venv \
  python3-numpy python3-scipy python3-pandas python3-matplotlib python3-seaborn

echo "=== [2/4] Verificando modulo de kernel sch_netem y sysctls de higiene TCP ==="
modprobe sch_netem
lsmod | grep -E "sch_netem|wireguard" || true

cat >/etc/sysctl.d/99-pqc-lab.conf <<'EOF'
# Higiene experimental: no cachear metricas TCP entre handshakes independientes
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.ip_forward = 1
EOF
sysctl --system >/dev/null

echo "=== [3/4] Detectando interfaces de red y desactivando TSO/GSO/GRO ==="
ip -br link
for iface in $(ls /sys/class/net | grep -v '^lo$'); do
  ethtool -K "$iface" tso off gso off gro off 2>/dev/null || true
done

echo "=== [4/4] Generando manifiesto inicial de versiones (environment_manifest.txt) ==="
mkdir -p /opt/pqc_lab/data
{
  echo "timestamp_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel=$(uname -a)"
  echo "debian_version=$(cat /etc/debian_version)"
  echo "openssl=$(openssl version)"
  echo "openssl_providers=$(openssl list -providers | tr '\n' ' ')"
  echo "openssh=$(ssh -V 2>&1)"
  echo "strongswan=$(swanctl --version 2>&1 || ipsec --version 2>&1)"
  echo "wireguard=$(wg --version 2>&1)"
  echo "tc=$(tc -V 2>&1)"
  echo "tshark=$(tshark --version | head -n 1)"
  echo "python3=$(python3 --version)"
} | tee /opt/pqc_lab/data/environment_manifest.txt

echo ""
echo "=== VERIFICACION RAPIDA DE GRUPOS PQC NATIVOS EN OPENSSL 3.5 LTS ==="
openssl list -kem-algorithms | grep -iE "MLKEM|X25519MLKEM" || true
openssl list -signature-algorithms | grep -iE "ML-DSA|MLDSA" || true

echo ""
echo "OK: VM Debian 13 aprovisionada. Siguiente paso: configurar namespaces (ns-client/ns-wan/ns-server) y correr calibraciones C1-C6."
