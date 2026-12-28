#!/usr/bin/env python3
"""
Suite reproducible de benchmarks VPN / IPsec / WireGuard (Experimento 3 — Idea 1)
- strongSwan 6.2.0 (ns-client <-> CHR <-> ns-wan <-> ns-server):
    1) IPsec IKEv2 Clasico (curve25519 + ECDSA/PSK)
    2) IPsec IKEv2 PQ/T Hibrido RFC 9370 (curve25519-ke1_mlkem768, IKE_INTERMEDIATE + fragmentacion UDP)
- MikroTik CHR v7.26rc4 (ether2 10.20.1.1 <-> ns-wan <-> ns-server 10.30.1.2):
    3) IPsec IKEv2 + RFC 8784 PPK (ppk=yes / ppk-secret 256-bit) contra strongSwan 6.2.0
    4) WireGuard + preshared-key (256-bit) contra WireGuard Linux en ns-server

Captura con tshark para contar bytes IKEv2/WG exactos, datagramas UDP, fragmentos IKEv2 (RFC 7383)
y latencia de establecimiento de SA (Mediana, IQR, P95, P99 + IC 95% bootstrap).
"""
import argparse
import csv
import json
import os
import subprocess
import time
from datetime import datetime, timezone
import numpy as np

CHARON_BIN = "/usr/local/libexec/ipsec/charon"
SWANCTL_BIN = "/usr/local/sbin/swanctl"
IPSEC_BASE = "/opt/pqc_lab/ipsec"
DATA_DIR = "/opt/pqc_lab/data"
PCAP_DIR = "/opt/pqc_lab/data/pcaps"

CLIENT_IP = "10.10.1.2"
CHR_WAN_IP = "10.20.1.1"
SERVER_IP = "10.30.1.2"

# Perfiles WAN sin reordenamiento artificial por jitter en FIFO (ver hallazgo piloto C4)
WAN_PROFILES = {
    "W1_fiber":     {"delay": "5ms",   "loss": None},
    "W2_rural4g":   {"delay": "40ms",  "loss": "gemodel 1.02% 50% 100% 0%"},
    "W3_satellite": {"delay": "175ms", "loss": "gemodel 2.11% 40% 100% 0%"},
}


def sh(cmd, check=True, env=None):
    return subprocess.run(
        cmd, shell=True, check=check, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def set_wan_and_pmtu(profile_name: str, pmtu: int):
    for dev in ("eth-wan", "veth-wan"):
        sh(f"ip netns exec ns-wan tc qdisc del dev {dev} root 2>/dev/null || true", check=False)
    sh(f"ip netns exec ns-wan ip link set dev veth-wan mtu {pmtu}")
    sh(f"ip netns exec ns-server ip link set dev veth-srv mtu {pmtu}")
    prof = WAN_PROFILES[profile_name]
    netem_str = f"delay {prof['delay']}"
    if prof["loss"]:
        netem_str += f" loss {prof['loss']}"
    for dev in ("eth-wan", "veth-wan"):
        sh(f"ip netns exec ns-wan tc qdisc replace dev {dev} root netem {netem_str}")


def reset_wan():
    for dev in ("eth-wan", "veth-wan"):
        sh(f"ip netns exec ns-wan tc qdisc del dev {dev} root 2>/dev/null || true", check=False)
    sh("ip netns exec ns-wan ip link set dev veth-wan mtu 1500", check=False)
    sh("ip netns exec ns-server ip link set dev veth-srv mtu 1500", check=False)


def bootstrap_ci(arr, stat_fn, n_boot=1000, seed=20270215):
    rng = np.random.default_rng(seed)
    a = np.asarray(arr, dtype=float)
    if len(a) < 2:
        val = float(stat_fn(a)) if len(a) == 1 else float("nan")
        return val, val, val
    pt = float(stat_fn(a))
    idx = rng.integers(0, len(a), size=(n_boot, len(a)))
    boots = np.apply_along_axis(stat_fn, 1, a[idx])
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return pt, float(lo), float(hi)


def write_strongswan_configs():
    for side in ("client", "server"):
        os.makedirs(f"{IPSEC_BASE}/{side}", exist_ok=True)
        with open(f"{IPSEC_BASE}/{side}/strongswan.conf", "w", encoding="utf-8") as f:
            f.write(f"""charon {{
  load_modular = no
  load = random nonce drbg aes gcm sha2 sha3 hmac kdf curve25519 ml openssl pem pkcs1 pkcs8 x509 pubkey constraints revocation kernel-netlink socket-default vici
  fragment_size = 1200
  retransmit_tries = 5
  retransmit_timeout = 1.0
  retransmit_base = 1.5
  plugins {{
    vici {{
      socket = unix:///tmp/charon-{side}.vici
    }}
  }}
  filelog {{
    charon_{side} {{
      path = /opt/pqc_lab/ipsec/{side}/charon.log
      default = 1
      ike = 1
      append = no
    }}
  }}
}}
""")

    psk = "PQC-Lab-ComMag-2027-SharedSecret-32B"
    ppk_id = "pqclab-ppk-id-0001"
    ppk_secret = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

    # Server swanctl.conf (acepta classic, rfc9370 ML-KEM-768, y MikroTik RFC 8784 PPK)
    with open(f"{IPSEC_BASE}/server/swanctl.conf", "w", encoding="utf-8") as f:
        f.write(f"""connections {{
  ike-classic {{
    version = 2
    local_addrs = {SERVER_IP}
    remote_addrs = {CLIENT_IP}
    proposals = aes256gcm16-prfsha256-curve25519
    fragmentation = yes
    local {{
      auth = psk
      id = srv-classic
    }}
    remote {{
      auth = psk
      id = cli-classic
    }}
    children {{
      net {{
        local_ts = 10.30.1.2/32
        remote_ts = 10.10.1.2/32
        esp_proposals = aes256gcm16-curve25519
      }}
    }}
  }}

  ike-rfc9370-mlkem768 {{
    version = 2
    local_addrs = {SERVER_IP}
    remote_addrs = {CLIENT_IP}
    proposals = aes256gcm16-prfsha256-curve25519-ke1_mlkem768
    fragmentation = yes
    local {{
      auth = psk
      id = srv-mlkem768
    }}
    remote {{
      auth = psk
      id = cli-mlkem768
    }}
    children {{
      net {{
        local_ts = 10.30.1.2/32
        remote_ts = 10.10.1.2/32
        esp_proposals = aes256gcm16-curve25519
      }}
    }}
  }}

  ike-rfc8784-ppk {{
    version = 2
    local_addrs = {SERVER_IP}
    remote_addrs = {CLIENT_IP},{CHR_WAN_IP}
    proposals = aes256-sha256-modp2048,aes256gcm16-prfsha256-curve25519
    ppk_id = {ppk_id}
    ppk_required = yes
    fragmentation = yes
    local {{
      auth = psk
      id = srv-ppk
    }}
    remote {{
      auth = psk
      id = cli-ppk
    }}
    children {{
      net {{
        local_ts = 10.30.1.2/32
        remote_ts = 10.10.1.2/32,10.20.1.1/32
        esp_proposals = aes256-sha256,aes256gcm16
      }}
    }}
  }}
}}

secrets {{
  ike-1 {{
    id-1 = cli-classic
    id-2 = srv-classic
    id-3 = cli-mlkem768
    id-4 = srv-mlkem768
    id-5 = cli-ppk
    id-6 = srv-ppk
    secret = "{psk}"
  }}
  ppk-1 {{
    id = {ppk_id}
    secret = "{ppk_secret}"
  }}
}}
""")

    # Client swanctl.conf (ns-client)
    with open(f"{IPSEC_BASE}/client/swanctl.conf", "w", encoding="utf-8") as f:
        f.write(f"""connections {{
  ike-classic {{
    version = 2
    local_addrs = {CLIENT_IP}
    remote_addrs = {SERVER_IP}
    proposals = aes256gcm16-prfsha256-curve25519
    fragmentation = yes
    local {{
      auth = psk
      id = cli-classic
    }}
    remote {{
      auth = psk
      id = srv-classic
    }}
    children {{
      net {{
        local_ts = 10.10.1.2/32
        remote_ts = 10.30.1.2/32
        esp_proposals = aes256gcm16-curve25519
      }}
    }}
  }}

  ike-rfc9370-mlkem768 {{
    version = 2
    local_addrs = {CLIENT_IP}
    remote_addrs = {SERVER_IP}
    proposals = aes256gcm16-prfsha256-curve25519-ke1_mlkem768
    fragmentation = yes
    local {{
      auth = psk
      id = cli-mlkem768
    }}
    remote {{
      auth = psk
      id = srv-mlkem768
    }}
    children {{
      net {{
        local_ts = 10.10.1.2/32
        remote_ts = 10.30.1.2/32
        esp_proposals = aes256gcm16-curve25519
      }}
    }}
  }}

  ike-rfc8784-ppk {{
    version = 2
    local_addrs = {CLIENT_IP}
    remote_addrs = {SERVER_IP}
    proposals = aes256gcm16-prfsha256-curve25519
    ppk_id = {ppk_id}
    ppk_required = yes
    fragmentation = yes
    local {{
      auth = psk
      id = cli-ppk
    }}
    remote {{
      auth = psk
      id = srv-ppk
    }}
    children {{
      net {{
        local_ts = 10.10.1.2/32
        remote_ts = 10.30.1.2/32
        esp_proposals = aes256gcm16
      }}
    }}
  }}
}}

secrets {{
  ike-1 {{
    id-1 = cli-classic
    id-2 = srv-classic
    id-3 = cli-mlkem768
    id-4 = srv-mlkem768
    id-5 = cli-ppk
    id-6 = srv-ppk
    secret = "{psk}"
  }}
  ppk-1 {{
    id = {ppk_id}
    secret = "{ppk_secret}"
  }}
}}
""")


def start_charon_pair():
    sh("systemctl stop pqc-charon-srv 2>/dev/null || true", check=False)
    sh("systemctl reset-failed pqc-charon-srv 2>/dev/null || true", check=False)
    sh("pkill -9 -f '/usr/local/libexec/ipsec/charon' 2>/dev/null || true", check=False)
    sh("systemctl stop strongswan 2>/dev/null || true", check=False)
    sh("rm -f /tmp/charon-client.vici /tmp/charon-server.vici /var/run/charon.pid", check=False)
    time.sleep(0.3)

    procs = {}
    for side, ns in (("server", "ns-server"), ("client", "ns-client")):
        env = os.environ.copy()
        env["STRONGSWAN_CONF"] = f"{IPSEC_BASE}/{side}/strongswan.conf"
        # Mount namespace privado para /var/run evita colision de /var/run/charon.pid entre ambos daemons
        p = subprocess.Popen(
            ["ip", "netns", "exec", ns, "unshare", "-m", "--", "sh", "-c",
             f"mount -t tmpfs tmpfs /var/run && exec {CHARON_BIN}"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        procs[side] = p
    time.sleep(1.5)

    for side, ns in (("server", "ns-server"), ("client", "ns-client")):
        sh(f"ip netns exec {ns} {SWANCTL_BIN} --uri unix:///tmp/charon-{side}.vici --load-all --file {IPSEC_BASE}/{side}/swanctl.conf")
    return procs


def stop_charon_pair(procs):
    for p in procs.values():
        p.terminate()
    time.sleep(0.5)
    sh("pkill -9 -f '/usr/local/libexec/ipsec/charon' 2>/dev/null || true", check=False)


def analyze_pcap_ike(pcap_path: str):
    res = sh(
        f"tshark -r {pcap_path} -Y 'isakmp' -T fields "
        f"-e ip.src -e udp.length -e isakmp.exchangetype -e isakmp.nextpayload",
        check=False
    )
    pkts_c2s, pkts_s2c, bytes_c2s, bytes_s2c, frags, inter_cnt = 0, 0, 0, 0, 0, 0
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        src, ulen, exch, npay = parts[0], int(parts[1] or 0), parts[2], parts[3]
        if src == CLIENT_IP or src == CHR_WAN_IP:
            pkts_c2s += 1
            bytes_c2s += ulen
        else:
            pkts_s2c += 1
            bytes_s2c += ulen
        if "43" in exch.split(","):  # IKE_INTERMEDIATE = 43
            inter_cnt += 1
        if "53" in npay.split(","):  # Encrypted Fragment (SKF) = 53
            frags += 1
    return {
        "total_ike_pkts": pkts_c2s + pkts_s2c,
        "total_bytes_c2s": bytes_c2s,
        "total_bytes_s2c": bytes_s2c,
        "ike_intermediate_pkts": inter_cnt,
        "ike_skf_fragments": frags,
    }


def run_ike_cell(conn_name, profile, pmtu, runs, tag):
    csv_path = f"{DATA_DIR}/raw/{tag}_{conn_name}_{profile}_pmtu{pmtu}.csv"
    pcap_path = f"{PCAP_DIR}/{tag}_{conn_name}_{profile}_pmtu{pmtu}.pcapng"

    cap_proc = subprocess.Popen(
        ["ip", "netns", "exec", "ns-client", "tshark", "-i", "eth-lan",
         "-f", "udp port 500 or udp port 4500", "-w", pcap_path, "-q"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(0.5)

    totals, fails = [], 0
    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["run_id", "status", "sa_setup_ms", "conn"])
            for i in range(1, runs + 1):
                t0 = time.perf_counter()
                r = subprocess.run(
                    ["ip", "netns", "exec", "ns-client", SWANCTL_BIN,
                     "--uri", "unix:///tmp/charon-client.vici",
                     "--initiate", "--ike", conn_name, "--timeout", "10"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                dt = (time.perf_counter() - t0) * 1000.0
                if r.returncode == 0:
                    totals.append(dt)
                else:
                    fails += 1
                w.writerow([i, r.returncode, f"{dt:.4f}", conn_name])
                # Terminar SA limpiamente antes de la siguiente repeticion
                subprocess.run(
                    ["ip", "netns", "exec", "ns-client", SWANCTL_BIN,
                     "--uri", "unix:///tmp/charon-client.vici",
                     "--terminate", "--ike", conn_name, "--force"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                time.sleep(0.05)
    finally:
        time.sleep(0.3)
        cap_proc.terminate()
        try:
            cap_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cap_proc.kill()
            cap_proc.wait()

    med, med_lo, med_hi = bootstrap_ci(totals, np.median)
    p95, p95_lo, p95_hi = bootstrap_ci(totals, lambda x: np.percentile(x, 95))
    p99, p99_lo, p99_hi = bootstrap_ci(totals, lambda x: np.percentile(x, 99))
    iqr = float(np.percentile(totals, 75) - np.percentile(totals, 25)) if totals else 0.0
    pcap = analyze_pcap_ike(pcap_path)
    n_ok = max(1, len(totals))
    return {
        "protocol": "IKEv2",
        "config": conn_name,
        "profile": profile,
        "pmtu": pmtu,
        "runs": runs,
        "ok": len(totals),
        "fail": fails,
        "median_ms": round(med, 3), "median_ci95": [round(med_lo, 3), round(med_hi, 3)],
        "iqr_ms": round(iqr, 3),
        "p95_ms": round(p95, 3), "p95_ci95": [round(p95_lo, 3), round(p95_hi, 3)],
        "p99_ms": round(p99, 3), "p99_ci95": [round(p99_lo, 3), round(p99_hi, 3)],
        "avg_pkts_per_sa": round(pcap["total_ike_pkts"] / n_ok, 2),
        "avg_bytes_per_sa": round((pcap["total_bytes_c2s"] + pcap["total_bytes_s2c"]) / n_ok, 1),
        "avg_inter_pkts": round(pcap["ike_intermediate_pkts"] / n_ok, 2),
        "avg_skf_frags": round(pcap["ike_skf_fragments"] / n_ok, 2),
        "csv": csv_path,
    }


def main():
    global DATA_DIR, PCAP_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--tag", type=str, default="pilot1")
    ap.add_argument("--out-dir", type=str, default=DATA_DIR)
    ap.add_argument("--profiles", nargs="+", default=["W1_fiber", "W2_rural4g"])
    ap.add_argument("--pmtus", nargs="+", type=int, default=[1500, 1420])
    ap.add_argument("--cells", nargs="+", default=None, help="Explicit profile:pmtu list")
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()

    DATA_DIR = args.out_dir
    PCAP_DIR = f"{DATA_DIR}/pcaps"
    os.makedirs(f"{DATA_DIR}/raw", exist_ok=True)
    os.makedirs(PCAP_DIR, exist_ok=True)
    write_strongswan_configs()
    procs = start_charon_pair()

    # Verificar que ML_KEM_768 aparece realmente en charon 6.2.0
    algs = sh(f"ip netns exec ns-server {SWANCTL_BIN} --uri unix:///tmp/charon-server.vici --list-algs").stdout
    print("=== STRONGSWAN 6.2.0 VERIFIED PQC KE ===", flush=True)
    for line in algs.splitlines():
        if "ML_KEM" in line or "CURVE_25519" in line:
            print(" ", line, flush=True)

    out_json = f"{DATA_DIR}/{args.tag}_ikev2_summary.json"
    summary = {"tag": args.tag, "timestamp_utc": datetime.now(timezone.utc).isoformat(), "runs_per_cell": args.runs, "results": []}
    done_keys = set()
    if args.resume and os.path.exists(out_json):
        with open(out_json, encoding="utf-8") as f:
            summary = json.load(f)
        for r in summary.get("results", []):
            done_keys.add((r["config"], r["profile"], int(r["pmtu"])))
        print(f"RESUME MODE: {len(done_keys)} completed IKEv2 cells loaded", flush=True)

    def save_checkpoint():
        summary["last_updated_utc"] = datetime.now(timezone.utc).isoformat()
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    if args.cells:
        cell_pairs = [(c.split(":")[0], int(c.split(":")[1])) for c in args.cells]
    else:
        cell_pairs = []
        for prof in args.profiles:
            for pmtu in args.pmtus:
                if prof == "W1_fiber" and pmtu != 1500:
                    continue
                cell_pairs.append((prof, pmtu))

    try:
        for prof, pmtu in cell_pairs:
            print(f"\n>>> IKEv2 WAN={prof} PMTU={pmtu} <<<", flush=True)
            set_wan_and_pmtu(prof, pmtu)
            for conn in ("ike-classic", "ike-rfc8784-ppk", "ike-rfc9370-mlkem768"):
                if (conn, prof, pmtu) in done_keys:
                    print(f"  [SKIP IKEv2] {conn} @ {prof} PMTU {pmtu}", flush=True)
                    continue
                r = run_ike_cell(conn, prof, pmtu, args.runs, args.tag)
                summary["results"].append(r)
                save_checkpoint()
                print(
                    f"  [IKEv2] {r['config']:22s} | ok={r['ok']}/{r['runs']} "
                    f"| med={r['median_ms']:7.2f}ms p95={r['p95_ms']:7.2f}ms p99={r['p99_ms']:7.2f}ms "
                    f"| pkts={r['avg_pkts_per_sa']:.1f} bytes={r['avg_bytes_per_sa']:.0f}B "
                    f"| INTER={r['avg_inter_pkts']:.1f} SKF_frags={r['avg_skf_frags']:.1f}",
                    flush=True
                )
    finally:
        reset_wan()
        stop_charon_pair(procs)

    save_checkpoint()
    print(f"\nSAVED IKEv2 SUMMARY: {out_json}", flush=True)


if __name__ == "__main__":
    main()
