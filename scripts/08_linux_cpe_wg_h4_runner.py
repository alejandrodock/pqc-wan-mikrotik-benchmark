#!/usr/bin/env python3
"""
08_linux_cpe_wg_h4_runner.py
============================
Linux-side runner for MikroTik CHR (7.26rc4) CPE Integration & H4 Validation:
  - Mode 'wg_bench': Benchmarks live MikroTik CHR <-> ns-server WireGuard + 256-bit PSK
    (Noise_IKpsk2) 1-RTT handshake latency, wire bytes/packets, and iperf3 throughput
    under W1_fiber (10 ms RTT, 0% loss) and W2_rural4g (80 ms RTT, 2% burst loss).
  - Mode 'h4_bench': Benchmarks cold-PMTU TLS 1.3 (Classic, Hybrid RFC 10024, Full-PQ ML-DSA-65 3-cert)
    under reduced WAN PMTU (1420 B, 1280 B) with normal PMTU discovery vs. ICMP Frag-Needed
    PMTU Black-Hole, comparing MikroTik CHR MSS Clamping OFF vs. ON.

IEEE Communications Magazine Special Issue (PQC Real-World Deployment, 2027)
"""

import argparse
import json
import math
import os
import statistics
import subprocess
import time
from datetime import datetime, timezone

RESULTS_DIR = "/opt/pqc_lab/results/cpe_pilot"
BIN_DIR = "/opt/pqc_lab/bin"
PKI_DIR = "/opt/pqc_lab/pki"
SERVER_IP = "10.30.1.2"
TLS_PORT = 4443

WAN_PROFILES = {
    "W1_fiber": {
        "rtt_ms": 10,
        "one_way_ms": 5.0,
        "loss_pct": 0.0,
        "netem_args": ["delay", "5ms"],
    },
    "W2_rural4g": {
        "rtt_ms": 80,
        "one_way_ms": 40.0,
        "loss_pct": 2.0,
        # Exact FIFO Gilbert-Elliott burst loss (p=1.02%, r=50%, 1-h=100%, 1-k=0% -> 2.0% mean loss)
        "netem_args": ["delay", "40ms", "loss", "gemodel", "1.02%", "50%", "100%", "0%"],
    },
    "W3_satellite": {
        "rtt_ms": 350,
        "one_way_ms": 175.0,
        "loss_pct": 5.0,
        # Exact FIFO Gilbert-Elliott burst loss (p=2.11%, r=40%, 1-h=100%, 1-k=0% -> 5.0% mean loss)
        "netem_args": ["delay", "175ms", "loss", "gemodel", "2.11%", "40%", "100%", "0%"],
    },
}


def run_cmd(cmd, check=True, timeout=30):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=check,
        timeout=timeout,
    )


def clear_netem():
    for iface in ("eth-wan", "veth-wan"):
        run_cmd(["ip", "netns", "exec", "ns-wan", "tc", "qdisc", "del", "dev", iface, "root"], check=False)


def apply_netem(profile_name):
    clear_netem()
    prof = WAN_PROFILES[profile_name]
    for iface in ("eth-wan", "veth-wan"):
        cmd = ["ip", "netns", "exec", "ns-wan", "tc", "qdisc", "add", "dev", iface, "root", "netem"] + prof["netem_args"]
        run_cmd(cmd, check=True)


def set_wan_mtu(mtu):
    # Keep L2 NIC MTUs at 1500 B across the topology (matching physical Ethernet on CPE/LAN/Server)
    # and enforce a symmetric L3 ISP-core PMTU bottleneck inside ns-wan via route `mtu lock <mtu>`.
    # Thus BOTH ClientHello (C->S) and ServerHello+Cert (S->C) trigger genuine RFC 1191 ICMP Type 3 Code 4
    # (or silent drop under PMTU Black-Hole) whenever TCP MSS exceeds (mtu - 40).
    run_cmd(["ip", "netns", "exec", "ns-wan", "ip", "link", "set", "dev", "eth-wan", "mtu", "1500"], check=False)
    run_cmd(["ip", "netns", "exec", "ns-wan", "ip", "link", "set", "dev", "veth-wan", "mtu", "1500"], check=False)
    run_cmd(["ip", "netns", "exec", "ns-server", "ip", "link", "set", "dev", "veth-srv", "mtu", "1500"], check=False)
    if mtu < 1500:
        run_cmd(["ip", "netns", "exec", "ns-wan", "ip", "route", "replace", "10.10.1.0/24", "via", "10.20.1.1", "dev", "eth-wan", "mtu", "lock", str(mtu)], check=True)
        run_cmd(["ip", "netns", "exec", "ns-wan", "ip", "route", "replace", "10.30.1.0/24", "dev", "veth-wan", "proto", "kernel", "scope", "link", "src", "10.30.1.1", "mtu", "lock", str(mtu)], check=True)
    else:
        run_cmd(["ip", "netns", "exec", "ns-wan", "ip", "route", "replace", "10.10.1.0/24", "via", "10.20.1.1", "dev", "eth-wan"], check=True)
        run_cmd(["ip", "netns", "exec", "ns-wan", "ip", "route", "replace", "10.30.1.0/24", "dev", "veth-wan", "proto", "kernel", "scope", "link", "src", "10.30.1.1"], check=True)


def set_pmtu_blackhole(enable):
    run_cmd(["ip", "netns", "exec", "ns-wan", "iptables", "-F"], check=False)
    if enable:
        run_cmd(
            ["ip", "netns", "exec", "ns-wan", "iptables", "-I", "OUTPUT", "-p", "icmp", "--icmp-type", "fragmentation-needed", "-j", "DROP"],
            check=True,
        )
        run_cmd(
            ["ip", "netns", "exec", "ns-wan", "iptables", "-I", "FORWARD", "-p", "icmp", "--icmp-type", "fragmentation-needed", "-j", "DROP"],
            check=True,
        )


def pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    if len(s) == 1:
        return round(s[0], 3)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 3)
    return round(s[f] * (c - k) + s[c] * (k - f), 3)


def summarize(vals):
    if not vals:
        return {"n": 0, "median_ms": None, "mean_ms": None, "stdev_ms": None, "p95_ms": None, "p99_ms": None, "min_ms": None, "max_ms": None}
    return {
        "n": len(vals),
        "median_ms": round(statistics.median(vals), 3),
        "mean_ms": round(statistics.mean(vals), 3),
        "stdev_ms": round(statistics.stdev(vals), 3) if len(vals) > 1 else 0.0,
        "p95_ms": pct(vals, 95),
        "p99_ms": pct(vals, 99),
        "min_ms": round(min(vals), 3),
        "max_ms": round(max(vals), 3),
    }


def start_tshark(netns, iface, pcap_path, bpf_filter):
    if os.path.exists(pcap_path):
        os.remove(pcap_path)
    proc = subprocess.Popen(
        ["ip", "netns", "exec", netns, "tshark", "-i", iface, "-f", bpf_filter, "-w", pcap_path, "-q"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.8)
    return proc


def stop_tshark(proc):
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    time.sleep(0.3)


def bench_wireguard_psk(chr_pub, psk_path, profiles, n_runs, out_json, raw_csv_prefix=None):
    os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
    os.makedirs(RESULTS_DIR, exist_ok=True)
    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "scenario": "MikroTik CHR 7.26rc4 <-> Linux ns-server WireGuard + 256-bit PSK (Noise_IKpsk2)",
        "n_runs": n_runs,
        "profiles": {},
    }

    for prof_name in profiles:
        apply_netem(prof_name)
        set_wan_mtu(1500)
        set_pmtu_blackhole(False)

        pcap_path = f"/tmp/wg_psk_{prof_name}.pcap"
        ts_proc = start_tshark("ns-server", "veth-srv", pcap_path, "udp port 51820")

        ping_ok = 0
        wall_ms_list = []
        for _ in range(n_runs):
            # Clear initiator WireGuard session state on ns-server to trigger a fresh 1-RTT Noise_IKpsk2 handshake
            run_cmd(["ip", "netns", "exec", "ns-server", "wg", "set", "wg0", "peer", chr_pub, "remove"], check=False)
            run_cmd(
                [
                    "ip", "netns", "exec", "ns-server", "wg", "set", "wg0",
                    "peer", chr_pub,
                    "preshared-key", psk_path,
                    "endpoint", "10.20.1.1:51820",
                    "allowed-ips", "10.99.0.1/32,10.10.1.0/24",
                ],
                check=True,
            )
            t0 = time.perf_counter()
            p = run_cmd(["ip", "netns", "exec", "ns-server", "ping", "-c", "1", "-W", "8", "10.99.0.1"], check=False)
            t1 = time.perf_counter()
            if p.returncode == 0:
                ping_ok += 1
                wall_ms_list.append((t1 - t0) * 1000.0)
            # 0.25 s spacing keeps RouterOS WireGuard initiation rate limiter clean
            time.sleep(0.25)

        stop_tshark(ts_proc)

        tshark_out = run_cmd(
            [
                "tshark", "-r", pcap_path,
                "-Y", "wg.type == 1 || wg.type == 2",
                "-T", "fields",
                "-e", "frame.time_epoch",
                "-e", "wg.type",
                "-e", "frame.len",
                "-e", "ip.flags.mf",
                "-e", "ip.frag_offset",
                "-e", "wg.sender",
                "-e", "wg.receiver",
            ],
            check=True,
        ).stdout.strip()

        init_first_ts = {}
        init_retrans = 0
        hs_wire_ms = []
        type1_lens = []
        type2_lens = []
        ip_frags = 0
        for line in tshark_out.splitlines():
            parts = line.split("\t")
            if len(parts) < 7:
                continue
            ts = float(parts[0])
            wtype = parts[1]
            flen = int(parts[2])
            mf = parts[3]
            foff = parts[4]
            sender = parts[5]
            receiver = parts[6]
            if mf == "1" or (foff and foff != "0"):
                ip_frags += 1
            if wtype == "1":
                type1_lens.append(flen)
                if sender not in init_first_ts:
                    init_first_ts[sender] = ts
                else:
                    init_retrans += 1
            elif wtype == "2":
                type2_lens.append(flen)
                if receiver in init_first_ts:
                    hs_wire_ms.append((ts - init_first_ts[receiver]) * 1000.0)
                    del init_first_ts[receiver]

        # Measure steady-state TCP throughput through the live MikroTik CHR WireGuard+PSK tunnel (ns-client -> CHR wg-pqc -> ns-server wg0)
        srv_proc = subprocess.Popen(
            ["ip", "netns", "exec", "ns-server", "iperf3", "-s", "-B", "10.99.0.2", "-1"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.5)
        tp_res = run_cmd(
            ["ip", "netns", "exec", "ns-client", "iperf3", "-c", "10.99.0.2", "-t", "5", "-J"],
            check=False,
            timeout=25,
        )
        srv_proc.terminate()
        try:
            srv_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            srv_proc.kill()

        tput_mbps = None
        retrans_tcp = None
        if tp_res.returncode == 0 and tp_res.stdout.strip():
            try:
                j = json.loads(tp_res.stdout)
                tput_mbps = round(j["end"]["sum_received"]["bits_per_second"] / 1e6, 2)
                retrans_tcp = j["end"]["sum_sent"].get("retransmits")
            except Exception:
                pass

        final_pcap = os.path.join(RESULTS_DIR, f"wg_psk_{prof_name}.pcap")
        run_cmd(["cp", pcap_path, final_pcap], check=False)

        if raw_csv_prefix:
            raw_csv = f"{raw_csv_prefix}_{prof_name}.csv"
            os.makedirs(os.path.dirname(os.path.abspath(raw_csv)), exist_ok=True)
            with open(raw_csv, "w", encoding="utf-8") as cf:
                cf.write("run_id,wire_hs_ms\n")
                for idx, val in enumerate(hs_wire_ms, 1):
                    cf.write(f"{idx},{val:.4f}\n")

        results["profiles"][prof_name] = {
            "ping_success": ping_ok,
            "ping_completion_pct": round(100.0 * ping_ok / n_runs, 2),
            "wire_handshake_ms": summarize(hs_wire_ms),
            "ping_plus_handshake_wall_ms": summarize(wall_ms_list),
            "type1_frame_bytes": int(statistics.median(type1_lens)) if type1_lens else None,
            "type2_frame_bytes": int(statistics.median(type2_lens)) if type2_lens else None,
            "handshake_total_wire_bytes": (int(statistics.median(type1_lens)) + int(statistics.median(type2_lens))) if (type1_lens and type2_lens) else None,
            "handshake_init_retransmissions": init_retrans,
            "ip_fragments": ip_frags,
            "tunnel_tcp_throughput_mbps": tput_mbps,
            "tunnel_tcp_retransmits": retrans_tcp,
        }
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print(
            f"[WG+PSK {prof_name}] ok={ping_ok}/{n_runs} "
            f"wire_hs_med={results['profiles'][prof_name]['wire_handshake_ms']['median_ms']}ms "
            f"p99={results['profiles'][prof_name]['wire_handshake_ms']['p99_ms']}ms "
            f"bytes={results['profiles'][prof_name]['handshake_total_wire_bytes']}B "
            f"frags={ip_frags} tput={tput_mbps}Mbps",
            flush=True,
        )

    clear_netem()
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"SAVED {out_json}", flush=True)


def parse_tls_pcap_streams(pcap_path):
    res = run_cmd(
        [
            "tshark", "-r", pcap_path,
            "-d", f"tcp.port=={TLS_PORT},tls",
            "-Y", f"tcp.port=={TLS_PORT}",
            "-T", "fields",
            "-e", "tcp.stream",
            "-e", "frame.time_epoch",
            "-e", "ip.src",
            "-e", "tcp.flags.syn",
            "-e", "tcp.flags.ack",
            "-e", "tcp.analysis.retransmission",
            "-e", "tls.record.content_type",
        ],
        check=False,
    )
    streams = {}
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 7 or not parts[0]:
            continue
        sid = parts[0]
        t = float(parts[1])
        src = parts[2]
        syn = parts[3]
        ack = parts[4]
        retrans = 1 if parts[5] else 0
        tls_ct = parts[6]
        st = streams.setdefault(sid, {"t_syn": None, "t_app": None, "retrans": 0})
        if syn == "True" and ack == "False" and st["t_syn"] is None:
            st["t_syn"] = t
        if "23" in tls_ct.split(",") and st["t_app"] is None and src == SERVER_IP:
            st["t_app"] = t
        st["retrans"] += retrans
    wire_ms = [(s["t_app"] - s["t_syn"]) * 1000.0 for s in streams.values() if s["t_syn"] is not None and s["t_app"] is not None]
    retrs_all = [s["retrans"] for s in streams.values()]
    retrs_ok = [s["retrans"] for s in streams.values() if s["t_syn"] is not None and s["t_app"] is not None]
    return {
        "streams_total": len(streams),
        "streams_completed": len(wire_ms),
        "wire_syn_to_appdata_ms": summarize(wire_ms),
        "mean_retrans_completed": round(statistics.mean(retrs_ok), 3) if retrs_ok else None,
        "mean_retrans_all_streams": round(statistics.mean(retrs_all), 3) if retrs_all else None,
    }


def run_cold_pmtu_tls_suite(label, sname, cert_dir, cert_file, groups, n_runs, timeout_s=4.5):
    run_cmd(["pkill", "-9", "-f", "tls_bench_server"], check=False)
    run_cmd(["pkill", "-9", "-f", "tls_bench_client"], check=False)
    time.sleep(0.15)

    srv = subprocess.Popen(
        [
            "ip", "netns", "exec", "ns-server",
            os.path.join(BIN_DIR, "tls_bench_server"),
            SERVER_IP, str(TLS_PORT),
            os.path.join(PKI_DIR, cert_dir, cert_file),
            os.path.join(PKI_DIR, cert_dir, "server.key"),
            groups,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready = srv.stdout.readline().strip()
    if not ready.startswith("READY"):
        srv.kill()
        raise RuntimeError(f"tls_bench_server failed: {ready}")

    pcap_cli = f"/tmp/h4_{label}_{sname}_cli.pcap"
    ts_cli = start_tshark("ns-client", "eth-lan", pcap_cli, f"tcp port {TLS_PORT} or icmp")

    ok = 0
    fail = 0
    wall_ms = []
    for i in range(n_runs):
        # Flush kernel PMTU & TCP metrics caches before EVERY trial so each handshake hits the bottleneck COLD
        run_cmd(["ip", "netns", "exec", "ns-client", "ip", "route", "flush", "cache"], check=False)
        run_cmd(["ip", "netns", "exec", "ns-server", "ip", "route", "flush", "cache"], check=False)
        run_cmd(["ip", "netns", "exec", "ns-client", "ip", "tcp_metrics", "flush"], check=False)
        run_cmd(["ip", "netns", "exec", "ns-server", "ip", "tcp_metrics", "flush"], check=False)

        t0 = time.perf_counter()
        try:
            # runs=0 executes EXACTLY 1 cold TLS 1.3 handshake (the warmup handshake in tls_bench_client.c)
            res = run_cmd(
                [
                    "ip", "netns", "exec", "ns-client",
                    os.path.join(BIN_DIR, "tls_bench_client"),
                    SERVER_IP, str(TLS_PORT),
                    os.path.join(PKI_DIR, cert_dir, "root.crt"),
                    groups,
                    "0",
                    "0",
                    "/tmp/h4_dummy.csv",
                ],
                check=False,
                timeout=timeout_s,
            )
            t1 = time.perf_counter()
            if res.returncode == 0:
                ok += 1
                wall_ms.append((t1 - t0) * 1000.0)
            else:
                fail += 1
        except subprocess.TimeoutExpired:
            fail += 1
            run_cmd(["pkill", "-9", "-f", "tls_bench_client"], check=False)
        time.sleep(0.05)

    stop_tshark(ts_cli)
    srv.kill()
    try:
        srv.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass
    run_cmd(["pkill", "-9", "-f", "tls_bench_server"], check=False)

    pcap_stats = parse_tls_pcap_streams(pcap_cli)
    icmp_cli = run_cmd(
        ["tshark", "-r", pcap_cli, "-Y", "icmp.type == 3 && icmp.code == 4", "-T", "fields", "-e", "frame.number"],
        check=False,
    ).stdout.strip().splitlines()

    return {
        "n_attempted": n_runs,
        "n_ok": ok,
        "n_fail_or_timeout": fail,
        "completion_pct": round(100.0 * ok / n_runs, 2),
        "client_wall_ms": summarize(wall_ms),
        "client_wall_raw_ms": [round(x, 3) for x in wall_ms],
        "wire_syn_to_appdata_ms": pcap_stats["wire_syn_to_appdata_ms"],
        "mean_tcp_retrans_completed": pcap_stats["mean_retrans_completed"],
        "mean_tcp_retrans_all": pcap_stats["mean_retrans_all_streams"],
        "icmp_frag_needed_seen_at_client": len([x for x in icmp_cli if x.strip()]),
    }


def bench_h4_single(label, wan_profile, mtu, blackhole, mss_clamp_state, n_runs, out_json):
    os.makedirs(RESULTS_DIR, exist_ok=True)
    apply_netem(wan_profile)
    set_wan_mtu(mtu)
    set_pmtu_blackhole(blackhole)

    # Capture SYN MSS & ICMP Frag Needed on ns-wan eth-wan (post-CHR WAN link)
    pcap_wan = f"/tmp/h4_{label}_wan.pcap"
    ts_wan = start_tshark("ns-wan", "eth-wan", pcap_wan, f"tcp port {TLS_PORT} or icmp")

    suites = [
        ("tls_classic_x25519_ecdsa", "ecdsa_p256", "chain2.pem", "X25519"),
        ("tls_hybrid_rfc10024_ecdsa", "ecdsa_p256", "chain2.pem", "X25519MLKEM768"),
        ("tls_fullpq_mldsa65_3cert", "mldsa65", "chain3.pem", "X25519MLKEM768"),
    ]

    suite_results = {}
    for sname, cdir, cfile, grp in suites:
        res = run_cold_pmtu_tls_suite(label, sname, cdir, cfile, grp, n_runs=n_runs, timeout_s=4.5)
        suite_results[sname] = res
        print(
            f"[H4 {label} | {sname}] ok={res['n_ok']}/{n_runs} ({res['completion_pct']}%) "
            f"wire_med={res['wire_syn_to_appdata_ms']['median_ms']}ms "
            f"retr_ok={res['mean_tcp_retrans_completed']} icmp_cli={res['icmp_frag_needed_seen_at_client']}",
            flush=True,
        )

    stop_tshark(ts_wan)

    syn_mss_c2s = run_cmd(
        ["tshark", "-r", pcap_wan, "-Y", f"tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.options.mss_val", "-T", "fields", "-e", "tcp.options.mss_val"],
        check=False,
    ).stdout.strip().splitlines()
    syn_mss_s2c = run_cmd(
        ["tshark", "-r", pcap_wan, "-Y", f"tcp.flags.syn == 1 && tcp.flags.ack == 1 && tcp.options.mss_val", "-T", "fields", "-e", "tcp.options.mss_val"],
        check=False,
    ).stdout.strip().splitlines()
    icmp_wan = run_cmd(
        ["tshark", "-r", pcap_wan, "-Y", "icmp.type == 3 && icmp.code == 4", "-T", "fields", "-e", "frame.number"],
        check=False,
    ).stdout.strip().splitlines()

    run_cmd(["cp", pcap_wan, os.path.join(RESULTS_DIR, f"h4_{label}_wan.pcap")], check=False)

    entry = {
        "label": label,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "wan_profile": wan_profile,
        "wan_mtu": mtu,
        "pmtu_blackhole": blackhole,
        "mikrotik_mss_clamp": mss_clamp_state,
        "observed_syn_mss_c2s_on_wan": sorted(list(set(int(x) for x in syn_mss_c2s if x.isdigit()))),
        "observed_synack_mss_s2c_on_wan": sorted(list(set(int(x) for x in syn_mss_s2c if x.isdigit()))),
        "icmp_frag_needed_on_wan": len([x for x in icmp_wan if x.strip()]),
        "suites": suite_results,
    }

    data = {}
    if os.path.exists(out_json):
        with open(out_json, "r", encoding="utf-8") as f:
            data = json.load(f)
    data[label] = entry
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(
        f"UPDATED {out_json} [{label}] syn_c2s={entry['observed_syn_mss_c2s_on_wan']} "
        f"synack_s2c={entry['observed_synack_mss_s2c_on_wan']} icmp_wan={entry['icmp_frag_needed_on_wan']}",
        flush=True,
    )


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)

    pw = sub.add_parser("wg_bench")
    pw.add_argument("--chr-pub", required=True)
    pw.add_argument("--psk-path", required=True)
    pw.add_argument("--profiles", nargs="+", default=["W1_fiber", "W2_rural4g"])
    pw.add_argument("--n-runs", type=int, default=20)
    pw.add_argument("--out", default=os.path.join(RESULTS_DIR, "cpe_wireguard_psk_pilot.json"))
    pw.add_argument("--raw-csv-prefix", default=None, help="Optional prefix to export per-handshake wire_hs_ms raw CSVs")

    ph = sub.add_parser("h4_bench")
    ph.add_argument("--label", required=True)
    ph.add_argument("--wan", default="W2_rural4g")
    ph.add_argument("--mtu", type=int, required=True)
    ph.add_argument("--blackhole", action="store_true")
    ph.add_argument("--mss-state", required=True)
    ph.add_argument("--n-runs", type=int, default=15)
    ph.add_argument("--out", default=os.path.join(RESULTS_DIR, "cpe_h4_mss_clamping_pilot.json"))

    sub.add_parser("cleanup")

    args = p.parse_args()
    if args.mode == "wg_bench":
        bench_wireguard_psk(args.chr_pub, args.psk_path, args.profiles, args.n_runs, args.out, raw_csv_prefix=args.raw_csv_prefix)
    elif args.mode == "h4_bench":
        bench_h4_single(args.label, args.wan, args.mtu, args.blackhole, args.mss_state, args.n_runs, args.out)
    elif args.mode == "cleanup":
        clear_netem()
        set_wan_mtu(1500)
        set_pmtu_blackhole(False)
        print("CLEANUP_OK")


if __name__ == "__main__":
    main()
