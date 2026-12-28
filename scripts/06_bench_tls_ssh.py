#!/usr/bin/env python3
"""
Suite reproducible de benchmarks TLS 1.3 (OpenSSL 3.5.10 C nativo) y SSH (OpenSSH 10.0p2)
Idea 1 — IEEE Communications Magazine Special Issue (2027)

Ejecuta sobre la topologia aislada:
  ns-client (10.10.1.2) -> CHR-PQC-Lab (10.10.1.1 / 10.20.1.1) -> ns-wan [tc netem] -> ns-server (10.30.1.2)

Incluye:
- Configuracion controlada de perfiles WAN (W1 Fibra, W2 4G Rural gemodel 2%, W3 Satelital gemodel 5%) y PMTU (1500/1420/1280 B).
- Captura tshark simultanea de muestra por celda para extraer bytes en vuelo (C->S, S->C), segmentos TCP, retransmisiones
  y validacion cruzada C5 (latencia cliente C vs. tshark SYN -> primer Application Data).
- Estadisticos no parametricos (Mediana, IQR, P95, P99 + IC 95% bootstrap).
"""
import argparse
import csv
import json
import os
import subprocess
import time
from datetime import datetime, timezone
import numpy as np

PKI_BASE = "/opt/pqc_lab/pki"
BIN_DIR = "/opt/pqc_lab/bin"
DATA_DIR = "/opt/pqc_lab/data"
PCAP_DIR = "/opt/pqc_lab/data/pcaps"
SERVER_IP = "10.30.1.2"
TLS_PORT = 4443
SSH_PORT = 2222

# Perfiles WAN FIFO estrictos (sin jitter per-packet en netem para evitar reordenamiento espurio en rafagas TCP!)
# Nota metodologica: delay aplicado por sentido en ns-wan (veth-wan + eth-wan -> RTT total = 2x).
WAN_PROFILES = {
    "W1_fiber":     {"delay": "5ms",   "loss": None},
    "W2_rural4g":   {"delay": "40ms",  "loss": "gemodel 1.02% 50% 100% 0%"},
    "W3_satellite": {"delay": "175ms", "loss": "gemodel 2.11% 40% 100% 0%"},
    # Barrido continuo de sensibilidad para Fig. 3 (RTT=80 ms, PMTU=1420 B, perdida en rafagas 0-5%)
    "S_80ms_0pct":  {"delay": "40ms",  "loss": None},
    "S_80ms_1pct":  {"delay": "40ms",  "loss": "gemodel 0.505% 50% 100% 0%"},
    "S_80ms_3pct":  {"delay": "40ms",  "loss": "gemodel 1.546% 50% 100% 0%"},
    "S_80ms_5pct":  {"delay": "40ms",  "loss": "gemodel 2.11% 40% 100% 0%"},
}

SWEEP4_IDS = {
    "tls_classic_x25519_ecdsa",
    "tls_hybrid_rfc10024_ecdsa",
    "tls_fullpq_mldsa44_3cert",
    "tls_fullpq_mldsa65_3cert",
}

# Configuraciones TLS 1.3 (OpenSSL 3.5.10 nativo)
TLS_CONFIGS = [
    # (id, pki_dir, chain_file, groups, resume)
    ("tls_classic_x25519_ecdsa",       "ecdsa_p256", "chain2.pem", "X25519",          0),
    ("tls_hybrid_rfc10024_ecdsa",      "ecdsa_p256", "chain2.pem", "X25519MLKEM768",  0),
    ("tls_fullpq_mldsa44_2cert",       "mldsa44",    "chain2.pem", "X25519MLKEM768",  0),
    ("tls_fullpq_mldsa44_3cert",       "mldsa44",    "chain3.pem", "X25519MLKEM768",  0),
    ("tls_fullpq_mldsa65_2cert",       "mldsa65",    "chain2.pem", "X25519MLKEM768",  0),
    ("tls_fullpq_mldsa65_3cert",       "mldsa65",    "chain3.pem", "X25519MLKEM768",  0),
    ("tls_mitig_mldsa65_resumption",   "mldsa65",    "chain3.pem", "X25519MLKEM768",  1),
]

SSH_CONFIGS = [
    ("ssh_classic_curve25519",  "curve25519-sha256"),
    ("ssh_hybrid_rfc10042",     "mlkem768x25519-sha256"),
]


def sh(cmd, check=True, capture=True):
    return subprocess.run(
        cmd, shell=True, check=check,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True
    )


def set_wan_and_pmtu(profile_name: str, pmtu: int):
    # 0. Garantizar no contaminacion entre celdas (tcp_no_metrics_save=1 + flush cache/metrics)
    for ns in ("ns-client", "ns-server"):
        sh(f"ip netns exec {ns} sysctl -q -w net.ipv4.tcp_no_metrics_save=1", check=False)
        sh(f"ip netns exec {ns} ip tcp_metrics flush 2>/dev/null || true", check=False)
        sh(f"ip netns exec {ns} ip route flush cache 2>/dev/null || true", check=False)

    # 1. Limpiar qdiscs previas
    for dev in ("eth-wan", "veth-wan"):
        sh(f"ip netns exec ns-wan tc qdisc del dev {dev} root 2>/dev/null || true", check=False)

    # 2. Fijar MTU en el enlace cuello de botella (veth-wan / veth-srv) para emular PMTU real en regimen estacionario
    #    ns-client (eth-lan=1500) -> CHR (1500) -> ns-wan (eth-wan=1500 -> veth-wan=pmtu) -> ns-server (veth-srv=pmtu)
    sh(f"ip netns exec ns-wan ip link set dev veth-wan mtu {pmtu}")
    sh(f"ip netns exec ns-server ip link set dev veth-srv mtu {pmtu}")

    # 3. Aplicar tc netem en ambos sentidos sobre ns-wan (FIFO estricto sin reordenamiento artificial)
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


def analyze_pcap_tcp(pcap_path: str, dst_port: int):
    """Extrae metricas de red por flujo TCP usando tshark."""
    dec_opt = f"-d tcp.port=={dst_port},tls " if dst_port == TLS_PORT else ""
    cmd = (
        f"tshark -r {pcap_path} {dec_opt}-Y 'tcp.port=={dst_port}' "
        f"-T fields -e tcp.stream -e frame.time_relative -e ip.src -e frame.len "
        f"-e tcp.len -e tcp.flags.syn -e tcp.flags.ack -e tcp.analysis.retransmission "
        f"-e tls.record.content_type"
    )
    res = sh(cmd, check=False)
    streams = {}
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 9 or not parts[0]:
            continue
        sid = parts[0]
        t = float(parts[1])
        src = parts[2]
        flen = int(parts[3] or 0)
        tlen = int(parts[4] or 0)
        syn = parts[5]
        ack = parts[6]
        retrans = 1 if parts[7] else 0
        tls_ct = parts[8]
        st = streams.setdefault(sid, {
            "t_syn": None, "t_app": None, "bytes_c2s": 0, "bytes_s2c": 0,
            "segs_c2s": 0, "segs_s2c": 0, "retrans": 0
        })
        if syn == "True" and ack == "False" and st["t_syn"] is None:
            st["t_syn"] = t
        if "23" in tls_ct.split(",") and st["t_app"] is None and src == SERVER_IP:
            st["t_app"] = t
        if src != SERVER_IP:
            if tlen > 0:
                st["bytes_c2s"] += tlen
                st["segs_c2s"] += 1
        else:
            if tlen > 0:
                st["bytes_s2c"] += tlen
                st["segs_s2c"] += 1
        st["retrans"] += retrans

    if not streams:
        return {}
    c2s_b = [s["bytes_c2s"] for s in streams.values() if s["bytes_c2s"] > 0]
    s2c_b = [s["bytes_s2c"] for s in streams.values() if s["bytes_s2c"] > 0]
    c2s_s = [s["segs_c2s"] for s in streams.values() if s["segs_c2s"] > 0]
    s2c_s = [s["segs_s2c"] for s in streams.values() if s["segs_s2c"] > 0]
    retrs = [s["retrans"] for s in streams.values()]
    wire_ms = [(s["t_app"] - s["t_syn"]) * 1000.0 for s in streams.values()
               if s["t_syn"] is not None and s["t_app"] is not None]
    return {
        "streams_captured": len(streams),
        "median_bytes_c2s": float(np.median(c2s_b)) if c2s_b else 0.0,
        "median_bytes_s2c": float(np.median(s2c_b)) if s2c_b else 0.0,
        "median_segs_c2s": float(np.median(c2s_s)) if c2s_s else 0.0,
        "median_segs_s2c": float(np.median(s2c_s)) if s2c_s else 0.0,
        "mean_retrans_per_hs": float(np.mean(retrs)) if retrs else 0.0,
        "median_wire_syn_to_appdata_ms": float(np.median(wire_ms)) if wire_ms else None,
    }


def run_tls_cell(cfg, profile, pmtu, runs, tag):
    cid, pki_name, chain_file, groups, resume = cfg
    ca_pem = f"{PKI_BASE}/{pki_name}/root.crt"
    ch_pem = f"{PKI_BASE}/{pki_name}/{chain_file}"
    key_pem = f"{PKI_BASE}/{pki_name}/server.key"
    csv_path = f"{DATA_DIR}/raw/{tag}_{cid}_{profile}_pmtu{pmtu}.csv"
    pcap_path = f"{PCAP_DIR}/{tag}_{cid}_{profile}_pmtu{pmtu}.pcapng"

    # Arrancar servidor C en ns-server (limpiar instancia previa si existiera)
    sh("pkill -9 -f tls_bench_server 2>/dev/null || true", check=False)
    srv_proc = subprocess.Popen(
        ["ip", "netns", "exec", "ns-server", f"{BIN_DIR}/tls_bench_server",
         SERVER_IP, str(TLS_PORT), ch_pem, key_pem, groups],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    ready_line = srv_proc.stdout.readline().strip()
    if not ready_line.startswith("READY"):
        err = srv_proc.stderr.read()
        srv_proc.terminate()
        raise RuntimeError(f"TLS server failed to start ({cid}): {ready_line} | {err}")

    # Captura tshark en ns-client (eth-lan) durante los primeros min(runs, 20) o toda la corrida piloto
    cap_proc = subprocess.Popen(
        ["ip", "netns", "exec", "ns-client", "tshark", "-i", "eth-lan",
         "-f", f"tcp port {TLS_PORT}", "-w", pcap_path, "-q"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(0.5)

    try:
        # Retry up to 5 times ONLY if the unmeasured warmup handshake (rc=2) hits a 10s burst-loss timeout
        for attempt in range(1, 6):
            res = sh(
                f"ip netns exec ns-client {BIN_DIR}/tls_bench_client "
                f"{SERVER_IP} {TLS_PORT} {ca_pem} {groups} {runs} {resume} {csv_path}",
                check=False,
            )
            if res.returncode == 0:
                break
            if res.returncode == 2 and attempt < 5:
                print(f"    [WARN] Warmup timeout on {cid} ({profile} PMTU {pmtu}), retry {attempt}/5...", flush=True)
                time.sleep(1.0)
                continue
            raise RuntimeError(f"tls_bench_client failed rc={res.returncode}: {res.stderr.strip()}")
    finally:
        time.sleep(0.3)
        cap_proc.terminate()
        try:
            cap_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cap_proc.kill()
            cap_proc.wait()
        srv_proc.kill()
        srv_proc.wait()

    # Parsear CSV
    totals, appdatas, hss, tcps, fails, reused_cnt = [], [], [], [], 0, 0
    neg_groups = set()
    with open(csv_path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if int(row["status"]) == 0:
                tcps.append(float(row["tcp_ms"]))
                hss.append(float(row["tls_hs_ms"]))
                totals.append(float(row["total_ms"]))
                if "appdata_ms" in row and row["appdata_ms"]:
                    appdatas.append(float(row["appdata_ms"]))
                reused_cnt += int(row["reused"])
                neg_groups.add(row["negotiated_group"])
            else:
                fails += 1

    med, med_lo, med_hi = bootstrap_ci(totals, np.median)
    p95, p95_lo, p95_hi = bootstrap_ci(totals, lambda x: np.percentile(x, 95))
    p99, p99_lo, p99_hi = bootstrap_ci(totals, lambda x: np.percentile(x, 99))
    iqr = float(np.percentile(totals, 75) - np.percentile(totals, 25)) if totals else 0.0
    app_med = float(np.median(appdatas)) if appdatas else None
    pcap_stats = analyze_pcap_tcp(pcap_path, TLS_PORT)
    wire_med = pcap_stats.get("median_wire_syn_to_appdata_ms")
    c5_delta = round(abs(app_med - wire_med), 3) if (app_med is not None and wire_med is not None) else None

    return {
        "protocol": "TLS1.3",
        "config": cid,
        "profile": profile,
        "pmtu": pmtu,
        "runs": runs,
        "ok": len(totals),
        "fail": fails,
        "reused_pct": round(100.0 * reused_cnt / max(1, len(totals)), 1),
        "negotiated_groups": sorted(list(neg_groups)),
        "median_ms": round(med, 3), "median_ci95": [round(med_lo, 3), round(med_hi, 3)],
        "iqr_ms": round(iqr, 3),
        "p95_ms": round(p95, 3), "p95_ci95": [round(p95_lo, 3), round(p95_hi, 3)],
        "p99_ms": round(p99, 3), "p99_ci95": [round(p99_lo, 3), round(p99_hi, 3)],
        "appdata_median_ms": round(app_med, 3) if app_med is not None else None,
        "c5_delta_ms": c5_delta,
        "pcap": pcap_stats,
        "csv": csv_path,
    }


def run_ssh_cell(cfg, profile, pmtu, runs, tag):
    cid, kex = cfg
    csv_path = f"{DATA_DIR}/raw/{tag}_{cid}_{profile}_pmtu{pmtu}.csv"
    pcap_path = f"{PCAP_DIR}/{tag}_{cid}_{profile}_pmtu{pmtu}.pcapng"

    # Asegurar sshd dedicado corriendo en ns-server
    sh("pkill -f '/opt/pqc_lab/ssh/sshd_bench.conf' 2>/dev/null || true", check=False)
    sh("ip netns exec ns-server /usr/sbin/sshd -f /opt/pqc_lab/ssh/sshd_bench.conf")
    time.sleep(0.3)

    cap_proc = subprocess.Popen(
        ["ip", "netns", "exec", "ns-client", "tshark", "-i", "eth-lan",
         "-f", f"tcp port {SSH_PORT}", "-w", pcap_path, "-q"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(0.5)

    totals, fails = [], 0
    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["run_id", "status", "cli_total_ms", "kex"])
            for i in range(1, runs + 1):
                t0 = time.perf_counter()
                r = subprocess.run(
                    ["ip", "netns", "exec", "ns-client", "ssh",
                     "-o", f"KexAlgorithms={kex}",
                     "-o", "BatchMode=yes",
                     "-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null",
                     "-o", "ConnectTimeout=10",
                     "-i", "/opt/pqc_lab/ssh/client_ed25519",
                     "-p", str(SSH_PORT), f"root@{SERVER_IP}", "exit"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                dt = (time.perf_counter() - t0) * 1000.0
                if r.returncode == 0:
                    totals.append(dt)
                else:
                    fails += 1
                w.writerow([i, r.returncode, f"{dt:.4f}", kex])
                time.sleep(0.01)
    finally:
        time.sleep(0.3)
        cap_proc.terminate()
        cap_proc.wait(timeout=5)
        sh("pkill -f '/opt/pqc_lab/ssh/sshd_bench.conf' 2>/dev/null || true", check=False)

    med, med_lo, med_hi = bootstrap_ci(totals, np.median)
    p95, p95_lo, p95_hi = bootstrap_ci(totals, lambda x: np.percentile(x, 95))
    p99, p99_lo, p99_hi = bootstrap_ci(totals, lambda x: np.percentile(x, 99))
    iqr = float(np.percentile(totals, 75) - np.percentile(totals, 25)) if totals else 0.0
    pcap_stats = analyze_pcap_tcp(pcap_path, SSH_PORT)
    return {
        "protocol": "SSHv2",
        "config": cid,
        "profile": profile,
        "pmtu": pmtu,
        "runs": runs,
        "ok": len(totals),
        "fail": fails,
        "median_ms": round(med, 3), "median_ci95": [round(med_lo, 3), round(med_hi, 3)],
        "iqr_ms": round(iqr, 3),
        "p95_ms": round(p95, 3), "p95_ci95": [round(p95_lo, 3), round(p95_hi, 3)],
        "p99_ms": round(p99, 3), "p99_ci95": [round(p99_lo, 3), round(p99_hi, 3)],
        "pcap": pcap_stats,
        "csv": csv_path,
    }


def main():
    global DATA_DIR, PCAP_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=50, help="Handshakes per cell (50=pilot, 500=formal)")
    ap.add_argument("--tag", type=str, default="pilot")
    ap.add_argument("--out-dir", type=str, default=DATA_DIR, help="Base output directory")
    ap.add_argument("--profiles", nargs="+", default=["W1_fiber", "W2_rural4g"])
    ap.add_argument("--pmtus", nargs="+", type=int, default=[1500, 1420])
    ap.add_argument("--cells", nargs="+", default=None, help="Explicit list of profile:pmtu cells, e.g. W1_fiber:1500 W2_rural4g:1420")
    ap.add_argument("--only", choices=["all", "tls", "ssh"], default="all")
    ap.add_argument("--tls-subset", choices=["all", "sweep4"], default="all")
    ap.add_argument("--resume", action="store_true", help="Skip cells already present in summary JSON")
    args = ap.parse_args()

    DATA_DIR = args.out_dir
    PCAP_DIR = f"{DATA_DIR}/pcaps"
    os.makedirs(f"{DATA_DIR}/raw", exist_ok=True)
    os.makedirs(PCAP_DIR, exist_ok=True)

    out_json = f"{DATA_DIR}/{args.tag}_tls_ssh_summary.json"
    summary = {
        "tag": args.tag,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "runs_per_cell": args.runs,
        "results": [],
    }
    done_keys = set()
    if args.resume and os.path.exists(out_json):
        with open(out_json, encoding="utf-8") as f:
            summary = json.load(f)
        for r in summary.get("results", []):
            done_keys.add((r["protocol"], r["config"], r["profile"], int(r["pmtu"])))
        print(f"RESUME MODE: {len(done_keys)} completed cells loaded from {out_json}", flush=True)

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

    tls_list = [c for c in TLS_CONFIGS if args.tls_subset == "all" or c[0] in SWEEP4_IDS]

    try:
        for prof, pmtu in cell_pairs:
            print(f"\n>>> SETTING WAN={prof} PMTU={pmtu} <<<", flush=True)
            set_wan_and_pmtu(prof, pmtu)

            if args.only in ("all", "tls"):
                for cfg in tls_list:
                    if ("TLS1.3", cfg[0], prof, pmtu) in done_keys:
                        print(f"  [SKIP TLS] {cfg[0]} @ {prof} PMTU {pmtu}", flush=True)
                        continue
                    r = run_tls_cell(cfg, prof, pmtu, args.runs, args.tag)
                    summary["results"].append(r)
                    save_checkpoint()
                    print(
                        f"  [TLS] {r['config']:30s} | ok={r['ok']}/{r['runs']} "
                        f"| med={r['median_ms']:7.2f}ms p95={r['p95_ms']:7.2f}ms p99={r['p99_ms']:7.2f}ms "
                        f"| S2C={r['pcap'].get('median_bytes_s2c',0):.0f}B ({r['pcap'].get('median_segs_s2c',0):.0f} segs) "
                        f"| retr={r['pcap'].get('mean_retrans_per_hs',0):.2f} "
                        f"| C5_delta={r.get('c5_delta_ms')}ms",
                        flush=True
                    )

            if args.only in ("all", "ssh"):
                for cfg in SSH_CONFIGS:
                    if ("SSHv2", cfg[0], prof, pmtu) in done_keys:
                        print(f"  [SKIP SSH] {cfg[0]} @ {prof} PMTU {pmtu}", flush=True)
                        continue
                    r = run_ssh_cell(cfg, prof, pmtu, args.runs, args.tag)
                    summary["results"].append(r)
                    save_checkpoint()
                    print(
                        f"  [SSH] {r['config']:30s} | ok={r['ok']}/{r['runs']} "
                        f"| med={r['median_ms']:7.2f}ms p95={r['p95_ms']:7.2f}ms p99={r['p99_ms']:7.2f}ms "
                        f"| C2S={r['pcap'].get('median_bytes_c2s',0):.0f}B S2C={r['pcap'].get('median_bytes_s2c',0):.0f}B "
                        f"| retr={r['pcap'].get('mean_retrans_per_hs',0):.2f}",
                        flush=True
                    )
    finally:
        reset_wan()

    save_checkpoint()
    print(f"\nSAVED SUMMARY: {out_json}", flush=True)


if __name__ == "__main__":
    main()
