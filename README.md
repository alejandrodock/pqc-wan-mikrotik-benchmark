# Post-Quantum Cryptography (PQC) WAN & CPE Benchmarking Testbed

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Standards: NIST FIPS 203 / 204](https://img.shields.io/badge/NIST-FIPS%20203%20%2F%20204-005A9C.svg)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[![Dataset: 39,920 Handshakes](https://img.shields.io/badge/Dataset-39%2C920%20Handshakes-brightgreen.svg)](data/formal/)
[![Stack: OpenSSL 3.5 · OpenSSH 10 · strongSwan 6.2 · RouterOS 7](https://img.shields.io/badge/Stack-OpenSSL%203.5%20%7C%20strongSwan%206.2%20%7C%20CHR%20v7-orange.svg)]()

Reproducible experimental testbed, automation scripts, nonparametric statistical audit pipeline, and raw SHA-256-verified dataset (**39,920 real handshakes**, $N = 500$ per experimental cell) evaluating standardized **Post-Quantum Cryptography (ML-KEM-768, ML-DSA-44/65/87)** across **TLS 1.3**, **SSH**, **IPsec IKEv2 (RFC 9370 & RFC 8784)**, and **WireGuard + 256-bit PSK** over degraded WAN links and commodity **MikroTik RouterOS 7** CPE routers.

---

## Experimental Figures (Generated from 39,920 Live Handshakes)

| Testbed Topology & IW10 Fragmentation | TLS 1.3 Latency Profiles Across WANs |
| :---: | :---: |
| ![Testbed and Fragmentation](figures/fig1_testbed_and_fragmentation.png) | ![TLS Latency Profiles](figures/fig2_tls_latency_profiles.png) |

| Burst Loss & MSS Clamping Recovery (`H4`) | VPN, SSH & MikroTik CPE Comparison (`H2–H3`) |
| :---: | :---: |
| ![Burst Loss & MSS Recovery](figures/fig3_burst_loss_and_mss_recovery.png) | ![VPN SSH CPE Comparison](figures/fig4_vpn_ssh_cpe_comparison.png) |

---

## Key Empirical Findings

| Hypothesis / Experiment | Main Measured Result ($N = 500$ per cell) |
|---|---|
| **H1 — TLS 1.3 IW10 Cliff & PMTU Sensitivity** | Hybrid `X25519MLKEM768` + multi-cert `ML-DSA` chains cross the TCP `IW10` ceiling under constrained PMTU (`1420 → 1280 B`), adding **+1 RTT** (**+49.8 %** median latency jump on `ML-DSA-44 2-cert`; $p_{\text{Holm}} < 10^{-70}$, Cliff's $\delta = 0.66\text{–}0.99$). |
| **H2 — OpenSSH 10 Hybrid KEX (`mlkem768x25519-sha256`)** | Near-zero operational penalty across fiber, rural 4G, and satellite profiles (**+0.0–2.37 %** median overhead, negligible Cliff's $\delta$, **99.6–100 %** completion). |
| **H3 — VPN Tunneling: IPsec RFC 9370 vs. RFC 8784 PPK vs. WireGuard+PSK** | IPsec IKEv2 with `ML-KEM-768` (RFC 9370) adds **+33–49 %** latency and **2.0–2.3 SKF fragments**. In contrast, **WireGuard + 256-bit PSK** (`Noise_IKpsk2`) completes in **324 B / 0 fragments**, achieving **−67 to −79 %** lower handshake latency and **~849–920 Mbps** sustained throughput on a 1-vCPU MikroTik CHR. |
| **Live Interoperability Gap Discovered** | MikroTik RouterOS `7.26rc4` emits `USE_PPK_INT (0x403d, RFC 9867)` and rejects `RFC 8784 (0x4033)`, whereas `strongSwan 6.2.0` only supports `RFC 8784` → deterministic `NO_PROPOSAL_CHOSEN` failure (raw trace in [`data/pilot/cpe_ikev2_ppk_interop_evidence.txt`](data/pilot/cpe_ikev2_ppk_interop_evidence.txt)). |
| **H4 — Operational Mitigations** | TLS Session Resumption slashes P99 latency by **−47.7 %** (rural 4G) and **−43.6 %** (satellite). Bidirectional **MSS clamping** eliminates **100 %** of `ICMP Frag Needed` packets (`200 → 0`), saves **−1 RTT**, and recovers the **1420 B PMTU black-hole cliff from 0 % → 100 %** completion. |

---

## Repository Structure

```text
pqc-wan-mikrotik-benchmark/
├── scripts/    # Hyper-V, Linux netns/tc netem, strongSwan 6.2 build, C TLS bench, Python runners, stats & figure scripts
├── configs/    # Sanitized MikroTik RouterOS 7 baseline configuration (mikrotik_chr_baseline.rsc)
├── data/       # Environment manifest, pilot interop evidence, and 76 raw CSVs + SHA256SUMS_FORMAL.txt (84 files)
├── figures/    # Publication-ready Okabe-Ito vector (.pdf, .eps) and raster (.png) figures
├── LICENSE     # MIT License
└── README.md
```

> **Configuration & Keys Note:** All host management endpoints in PowerShell scripts are parameterized via environment variables (`PQC_SSH_KEY`, `PQC_DEB_SSH`, `PQC_CHR_SSH`). Pre-shared keys inside `07_bench_vpn_ipsec_wg.py` are synthetic offline-lab test fixtures only.

---

## Reproducing the Statistical Analysis & Figures

```bash
# 1. Verify raw dataset integrity (84 SHA-256 checksums)
cd data/formal && sha256sum -c SHA256SUMS_FORMAL.txt

# 2. Recompute nonparametric statistics (Mann-Whitney U, Holm-Bonferroni, Cliff's delta)
python scripts/09_analyze_formal_stats.py

# 3. Regenerate publication figures (PDF / EPS / PNG)
python scripts/10_generate_commag_figures.py
```

---

## Author & License

- **Author:** Ivan Alejandro Mendoza Mendoza (`iamendoza@ieee.org` · ORCID: [`0009-0004-7406-1778`](https://orcid.org/0009-0004-7406-1778))
- **License:** [MIT License](LICENSE)
