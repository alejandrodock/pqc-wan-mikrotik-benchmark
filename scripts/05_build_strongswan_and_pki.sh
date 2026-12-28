#!/usr/bin/env bash
# ==============================================================================
# Paso 5 (Dentro de VM 1: Debian13-PQC-Lab)
# 1) Compila e instala la ultima version estable de strongSwan 6.0.x en /usr/local
#    con soporte nativo ML-KEM (--enable-ml --enable-openssl) para RFC 9370.
# 2) Genera la PKI de 3 niveles (Root -> Intermediate -> Leaf) con OpenSSL 3.5.10
#    para ECDSA P-256, ML-DSA-44 (RFC 9881) y ML-DSA-65 (RFC 9881).
# 3) Configura un sshd dedicado en ns-server sin throttling (PerSourcePenalties no).
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Ejecutar como root: sudo bash $0"
  exit 1
fi

echo "=== [1/4] Instalando dependencias de compilacion de strongSwan 6.0.x ==="
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-install-recommends \
  libssl-dev libgmp-dev pkg-config bzip2 ca-certificates

echo "=== [2/4] Descargando y compilando strongSwan 6.2.0 con --enable-ml y --enable-openssl ==="
mkdir -p /opt/pqc_lab/src /opt/pqc_lab/pki /opt/pqc_lab/configs /opt/pqc_lab/data
cd /opt/pqc_lab/src

SS_VER="6.2.0"
LATEST_TAR="strongswan-${SS_VER}.tar.bz2"
SS_DIR="strongswan-${SS_VER}"
echo "Version seleccionada: $SS_DIR"

if [[ ! -x /usr/local/sbin/swanctl ]] || ! /usr/local/sbin/swanctl --version 2>&1 | grep -q "$SS_VER"; then
  if [[ ! -f "$LATEST_TAR" ]]; then
    curl -fsSLO "https://github.com/strongswan/strongswan/releases/download/${SS_VER}/${LATEST_TAR}"
  fi
  rm -rf "$SS_DIR"
  tar -xjf "$LATEST_TAR"
  cd "$SS_DIR"
  ./configure \
    --prefix=/usr/local \
    --sysconfdir=/usr/local/etc \
    --disable-defaults \
    --enable-ikev2 \
    --enable-charon \
    --enable-swanctl \
    --enable-vici \
    --enable-pki \
    --enable-ml \
    --enable-openssl \
    --enable-nonce \
    --enable-random \
    --enable-drbg \
    --enable-pem \
    --enable-pkcs1 \
    --enable-pkcs8 \
    --enable-x509 \
    --enable-pubkey \
    --enable-constraints \
    --enable-revocation \
    --enable-hmac \
    --enable-kdf \
    --enable-sha2 \
    --enable-sha3 \
    --enable-aes \
    --enable-gcm \
    --enable-curve25519 \
    --enable-kernel-netlink \
    --enable-socket-default \
    --enable-updown \
    --enable-files
  make -j"$(nproc)"
  make install
  ldconfig
else
  echo "strongSwan $SS_DIR ya compilado en /usr/local."
fi

echo "=== Verificando ML-KEM en /usr/local/sbin/swanctl ==="
/usr/local/sbin/swanctl --version
# Arrancar temporalmente charon de /usr/local en primer plano rapido o verificar plugins
ls -la /usr/local/lib/ipsec/plugins/ | grep -E "ml|openssl|curve25519|vici"

echo "=== [3/4] Generando PKI de 3 niveles (Root -> Intermediate -> Leaf) con OpenSSL 3.5.10 ==="
PKI_DIR="/opt/pqc_lab/pki"
rm -rf "$PKI_DIR"/*

gen_chain() {
  local name="$1"
  local gen_args="$2"
  local dir="$PKI_DIR/$name"
  mkdir -p "$dir"

  # 1. Root CA
  openssl genpkey $gen_args -out "$dir/root.key"
  openssl req -x509 -new -key "$dir/root.key" -out "$dir/root.crt" -days 3650 \
    -subj "/CN=PQC-Lab-$name-Root-CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

  # 2. Intermediate CA
  openssl genpkey $gen_args -out "$dir/inter.key"
  openssl req -new -key "$dir/inter.key" -out "$dir/inter.csr" \
    -subj "/CN=PQC-Lab-$name-Inter-CA"
  cat >"$dir/inter.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EOF
  openssl x509 -req -in "$dir/inter.csr" -CA "$dir/root.crt" -CAkey "$dir/root.key" \
    -CAcreateserial -out "$dir/inter.crt" -days 1825 -extfile "$dir/inter.ext"

  # 3. Leaf Server Cert (SAN = IP:10.30.1.2, DNS:noc-server.pqc.lab)
  openssl genpkey $gen_args -out "$dir/server.key"
  openssl req -new -key "$dir/server.key" -out "$dir/server.csr" \
    -subj "/CN=noc-server.pqc.lab"
  cat >"$dir/leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=IP:10.30.1.2,DNS:noc-server.pqc.lab
EOF
  openssl x509 -req -in "$dir/server.csr" -CA "$dir/inter.crt" -CAkey "$dir/inter.key" \
    -CAcreateserial -out "$dir/server.crt" -days 365 -extfile "$dir/leaf.ext"

  # Cadena que envia el servidor en TLS 1.3 (Leaf + Intermediate) y cadena completa (3 certs)
  cat "$dir/server.crt" "$dir/inter.crt" > "$dir/chain2.pem"
  cat "$dir/server.crt" "$dir/inter.crt" "$dir/root.crt" > "$dir/chain3.pem"

  # Tamanos exactos DER (lo que realmente viaja en el cable TLS 1.3!)
  local sz_leaf sz_inter sz_root
  sz_leaf=$(openssl x509 -in "$dir/server.crt" -outform DER | wc -c)
  sz_inter=$(openssl x509 -in "$dir/inter.crt" -outform DER | wc -c)
  sz_root=$(openssl x509 -in "$dir/root.crt" -outform DER | wc -c)
  echo "PKI $name | Leaf=${sz_leaf}B | Inter=${sz_inter}B | Root=${sz_root}B | 2-Cert(Wire)=$((sz_leaf+sz_inter))B | 3-Cert(Wire)=$((sz_leaf+sz_inter+sz_root))B"

  # Verificar cadena
  openssl verify -CAfile "$dir/root.crt" -untrusted "$dir/inter.crt" "$dir/server.crt"
}

gen_chain "ecdsa_p256" "-algorithm EC -pkeyopt ec_paramgen_curve:P-256"
gen_chain "mldsa44"    "-algorithm ML-DSA-44"
gen_chain "mldsa65"    "-algorithm ML-DSA-65"

echo "=== [4/4] Configurando sshd dedicado para Experimento 2 (ns-server:2222, sin throttling) ==="
mkdir -p /opt/pqc_lab/ssh
if [[ ! -f /opt/pqc_lab/ssh/ssh_host_ed25519_key ]]; then
  ssh-keygen -t ed25519 -N "" -f /opt/pqc_lab/ssh/ssh_host_ed25519_key
fi
if [[ ! -f /opt/pqc_lab/ssh/client_ed25519 ]]; then
  ssh-keygen -t ed25519 -N "" -f /opt/pqc_lab/ssh/client_ed25519
fi
cp /opt/pqc_lab/ssh/client_ed25519.pub /opt/pqc_lab/ssh/authorized_keys
chmod 600 /opt/pqc_lab/ssh/authorized_keys /opt/pqc_lab/ssh/client_ed25519

cat >/opt/pqc_lab/ssh/sshd_bench.conf <<'EOF'
Port 2222
ListenAddress 10.30.1.2
HostKey /opt/pqc_lab/ssh/ssh_host_ed25519_key
AuthorizedKeysFile /opt/pqc_lab/ssh/authorized_keys
PasswordAuthentication no
PubkeyAuthentication yes
PermitRootLogin prohibit-password
UseDNS no
UsePAM no
MaxStartups 500:30:1000
PerSourcePenalties no
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
LogLevel ERROR
PidFile /run/sshd_pqc_bench.pid
EOF
/usr/sbin/sshd -t -f /opt/pqc_lab/ssh/sshd_bench.conf && echo "SSHD_BENCH_CONFIG_OK"

echo "=== PASO 5 COMPLETADO ==="
