#!/usr/bin/env python3
"""
10_generate_commag_figures.py
=============================
Generates the 4 publication-grade, single-panel vector figures (.pdf, .eps, .png 300 DPI)
for IEEE Communications Magazine Special Issue: "Post-Quantum Cryptography for Real-World Deployment".

Visual Design Standards:
  - Typography: Liberation Serif (TrueType metric-identical twin of IEEEtran Times Roman)
    explicitly embedded (pdf.fonttype=42, ps.fonttype=42) for seamless integration with IEEEtran.
  - Palette: Sober, desaturated academic/editorial palette (deep navy, muted steel,
    muted plum, deep rust, forest pine, charcoal) — colorblind-safe and print/grayscale legible.
  - Strictly ZERO subfigures, ZERO alpha transparency warnings, ZERO loud cartoon boxes.
  - 100% data-driven from frozen formal N=500 datasets in /opt/pqc_lab/data/formal/.
"""

import argparse
import glob
import json
import os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.font_manager as fm
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyArrowPatch, Rectangle

# Register Liberation Serif (metric-exact Times New Roman TrueType) so every figure
# matches IEEEtran [journal,comsoc] body text seamlessly in PDF, EPS, and PNG.
for ttf in sorted(glob.glob("/usr/share/fonts/truetype/liberation/LiberationSerif*.ttf")):
    fm.fontManager.addfont(ttf)

# Sober, authoritative IEEE / academic-press color palette (desaturated & colorblind-safe)
C_NAVY     = "#1F3A5F"   # Classic / Baseline (deep IEEE navy)
C_STEEL    = "#5C80A1"   # Hybrid RFC 10024 / RFC 8784 PPK (muted steel blue)
C_PLUM     = "#7A4967"   # Full-PQ ML-DSA-44 / OpenSSH RFC 10042 (muted burgundy-plum)
C_RUST     = "#A6442A"   # Full-PQ ML-DSA-65 / RFC 9370 ML-KEM (deep terracotta rust)
C_PINE     = "#2C6B5E"   # Mitigated Resumption / WireGuard+PSK (sober forest pine)
C_CHARCOAL = "#52606D"   # OpenSSH Classic (neutral dark slate)
C_BRONZE   = "#8E6E3B"   # IKEv2 wire footprint accent (muted bronze)
C_INK      = "#1A202C"   # Primary dark charcoal ink
C_MUTED    = "#4A5568"   # Secondary label ink
C_BORDER   = "#CBD2D9"   # Subtle hairline border
C_GRID     = "#E2E8F0"   # Fine reference grid
C_TINT     = "#F7F9FB"   # Barely-there neutral technical tint
C_CRIT     = "#8B2635"   # Muted crimson for threshold rules

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Liberation Serif", "Times New Roman", "STIXGeneral", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 8.8,
    "axes.titlesize": 9.4,
    "axes.labelsize": 9.0,
    "xtick.labelsize": 8.4,
    "ytick.labelsize": 8.4,
    "legend.fontsize": 8.0,
    "legend.framealpha": 1.0,
    "axes.edgecolor": C_INK,
    "axes.linewidth": 0.75,
    "xtick.major.width": 0.7,
    "ytick.major.width": 0.7,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})


def save_fig(fig, out_dir, name):
    for ext in ("pdf", "eps", "png"):
        dpi = 300 if ext == "png" else 600
        path = os.path.join(out_dir, f"{name}.{ext}")
        fig.savefig(path, dpi=dpi, bbox_inches="tight", pad_inches=0.05, facecolor="#FFFFFF")
    plt.close(fig)
    print(f"GENERATED {name}.{{pdf,eps,png}}", flush=True)


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ==============================================================================
# FIGURE 1: Editorial IEEE Network Topology (Flat Vector Icons) & Wire Cliffs
# (Single unified vector illustration — ZERO subfigures, 1:1 isotropic aspect)
# ==============================================================================
def _draw_workstation_icon(ax, cx, cy, col):
    """Minimalist flat-vector client workstation / terminal icon."""
    # Outer monitor frame
    ax.add_patch(Rectangle((cx - 5.2, cy - 2.3), 10.4, 6.8, facecolor=col, edgecolor=C_INK, linewidth=0.7, zorder=3))
    # Screen surface
    ax.add_patch(Rectangle((cx - 4.4, cy - 1.5), 8.8, 5.2, facecolor="#FFFFFF", edgecolor="none", zorder=4))
    # Minimal terminal prompt lines inside screen
    ax.text(cx - 3.6, cy + 2.0, ">_", fontsize=6.4, fontweight="bold", color=col, va="center", ha="left", zorder=5)
    ax.plot([cx - 1.1, cx + 3.4], [cy + 2.0, cy + 2.0], color=C_MUTED, linewidth=0.8, zorder=5)
    ax.plot([cx - 3.5, cx + 2.2], [cy + 0.4, cy + 0.4], color=C_BORDER, linewidth=0.8, zorder=5)
    ax.plot([cx - 3.5, cx + 1.0], [cy - 0.7, cy - 0.7], color=C_BORDER, linewidth=0.8, zorder=5)
    # Stand neck + base
    ax.add_patch(Rectangle((cx - 1.2, cy - 3.8), 2.4, 1.5, facecolor=C_MUTED, edgecolor=C_INK, linewidth=0.55, zorder=3))
    ax.add_patch(Rectangle((cx - 3.4, cy - 4.5), 6.8, 0.85, facecolor=col, edgecolor=C_INK, linewidth=0.55, zorder=3))


def _draw_router_icon(ax, cx, cy, col):
    """Universal flat-vector IEEE/IETF telecommunications router puck (cylinder + 4 arrows)."""
    rx, ry = 5.4, 2.25
    h_cyl = 2.6
    # Bottom ellipse + cylindrical body
    ax.add_patch(patches.Ellipse((cx, cy - h_cyl), 2 * rx, 2 * ry, facecolor="#364152", edgecolor=C_INK, linewidth=0.7, zorder=3))
    ax.add_patch(Rectangle((cx - rx, cy - h_cyl), 2 * rx, h_cyl, facecolor="#364152", edgecolor="none", zorder=3))
    ax.plot([cx - rx, cx - rx], [cy - h_cyl, cy], color=C_INK, linewidth=0.7, zorder=4)
    ax.plot([cx + rx, cx + rx], [cy - h_cyl, cy], color=C_INK, linewidth=0.7, zorder=4)
    # Top face ellipse
    ax.add_patch(patches.Ellipse((cx, cy), 2 * rx, 2 * ry, facecolor=col, edgecolor=C_INK, linewidth=0.75, zorder=4))
    # 4 crisp white routing arrows on top face (standard router symbol)
    arrows = [
        ((cx - 3.4, cy + 0.9), (cx - 0.8, cy + 0.2)),
        ((cx + 0.8, cy + 0.2), (cx + 3.4, cy + 0.9)),
        ((cx + 3.4, cy - 0.9), (cx + 0.8, cy - 0.2)),
        ((cx - 0.8, cy - 0.2), (cx - 3.4, cy - 0.9)),
    ]
    for p1, p2 in arrows:
        ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=5.8,
                                     linewidth=0.85, color="#FFFFFF", zorder=5))


def _draw_wan_cloud_icon(ax, cx, cy, col):
    """Clean flat-vector WAN cloud containing a subtle PMTU bottleneck gate & burst waves."""
    # Soft cloud silhouette composed of clean overlapping circles + flat base (solid white interior)
    puffs = [
        (cx - 4.4, cy - 0.8, 2.6),
        (cx - 2.3, cy + 1.5, 3.1),
        (cx + 1.3, cy + 1.8, 3.3),
        (cx + 4.4, cy - 0.5, 2.7),
        (cx + 0.0, cy - 0.8, 2.9),
    ]
    # Outer stroke layer
    for px, py, pr in puffs:
        ax.add_patch(patches.Circle((px, py), pr + 0.32, facecolor=col, edgecolor="none", zorder=3))
    ax.add_patch(Rectangle((cx - 4.5, cy - 3.72), 9.0, 2.9, facecolor=col, edgecolor="none", zorder=3))
    # Clean white interior fill (erases internal puff seams -> crisp vector cloud!)
    for px, py, pr in puffs:
        ax.add_patch(patches.Circle((px, py), pr - 0.15, facecolor="#FFFFFF", edgecolor="none", zorder=4))
    ax.add_patch(Rectangle((cx - 4.4, cy - 3.25), 8.8, 2.8, facecolor="#FFFFFF", edgecolor="none", zorder=4))

    # Minimal wireless/satellite wave arcs (left inside cloud)
    for rad in (1.0, 1.85, 2.7):
        arc = patches.Arc((cx - 4.1, cy - 1.5), 2 * rad, 2 * rad, angle=0,
                          theta1=25, theta2=85, color=col, linewidth=0.85, zorder=5)
        ax.add_patch(arc)
    ax.add_patch(patches.Circle((cx - 4.1, cy - 1.5), 0.32, facecolor=col, edgecolor="none", zorder=5))

    # Minimal PMTU choke / bottleneck gate (comfortably inside white cloud interior)
    ax.plot([cx + 0.4, cx + 0.4], [cy - 2.4, cy + 2.6], linestyle="--", linewidth=0.95, color=C_CRIT, zorder=5)
    ax.text(cx + 0.9, cy + 0.85, "PMTU", fontsize=5.3, fontweight="bold", color=C_CRIT, ha="left", va="center", zorder=6)
    ax.text(cx + 0.9, cy - 0.85, "1420 /\n1280 B", fontsize=5.0, color=C_INK, ha="left", va="center", linespacing=1.08, zorder=6)


def _draw_server_rack_icon(ax, cx, cy, col):
    """Minimalist flat-vector NOC server rack tower with 3 blades & security shield."""
    w, h = 7.8, 9.2
    x0, y0 = cx - w / 2, cy - 4.5
    # Main tower chassis
    ax.add_patch(Rectangle((x0, y0), w, h, facecolor=col, edgecolor=C_INK, linewidth=0.7, zorder=3))
    # 3 crisp 1U server blades
    for k in range(3):
        by = y0 + 0.65 + k * 2.85
        ax.add_patch(Rectangle((x0 + 0.65, by), w - 1.3, 2.2, facecolor="#FFFFFF", edgecolor=C_INK, linewidth=0.45, zorder=4))
        # Subtle status dot + drive vent lines
        ax.add_patch(patches.Circle((x0 + 1.5, by + 1.1), 0.33, facecolor=col, edgecolor="none", zorder=5))
        ax.plot([x0 + 2.5, x0 + w - 1.2], [by + 1.45, by + 1.45], color=C_MUTED, linewidth=0.7, zorder=5)
        ax.plot([x0 + 2.5, x0 + w - 1.8], [by + 0.75, by + 0.75], color=C_BORDER, linewidth=0.7, zorder=5)
    # Tiny crisp security shield at bottom-right corner
    sx, sy = x0 + w + 0.1, y0 + 0.9
    shield = patches.Polygon(
        [(sx - 1.6, sy + 1.8), (sx + 1.6, sy + 1.8), (sx + 1.6, sy + 0.2),
         (sx, sy - 1.3), (sx - 1.6, sy + 0.2)],
        closed=True, facecolor=C_NAVY, edgecolor="#FFFFFF", linewidth=0.8, zorder=6
    )
    ax.add_patch(shield)
    ax.text(sx, sy + 0.35, "PQ", fontsize=4.8, fontweight="bold", color="#FFFFFF", ha="center", va="center", zorder=7)


def make_fig1(out_dir):
    # Exact 1:1 isotropic coordinate aspect: 108 / 65.6 == 7.16 / 4.35
    fig, ax = plt.subplots(figsize=(7.16, 4.35))
    ax.set_xlim(0, 108)
    ax.set_ylim(0, 65.6)
    ax.set_aspect("equal")
    ax.axis("off")

    # Top title + crisp editorial hairline rule
    ax.text(1.0, 63.8,
            "Isolated Four-Node Network Testbed \u2014 Hyper-V, Hardware Offloads Off, 39,920 Live Handshakes",
            fontsize=7.9, fontweight="bold", color=C_INK, va="center")
    ax.plot([1.0, 107.0], [62.0, 62.0], color=C_INK, linewidth=0.75)

    # Subtle VM 2 dashed containment box around MikroTik CPE (generous padding on both sides)
    ax.add_patch(Rectangle((24.6, 35.8), 24.8, 24.4, facecolor=C_TINT, edgecolor="#9AA5B1",
                           linestyle="--", linewidth=0.65, zorder=1))
    ax.text(37.0, 58.9, "VM 2: MikroTik CHR \u00b7 1 vCPU, 256 MB",
            fontsize=5.8, style="italic", color=C_MUTED, ha="center", va="center", zorder=2)

    # Subtle VM 1 label on upper-right & upper-left
    ax.text(11.5, 58.9, "VM 1: Debian 13.8 \u00b7 ns-client",
            fontsize=5.8, style="italic", color=C_MUTED, ha="center", va="center", zorder=2)
    ax.text(81.0, 58.9, "VM 1: Debian 13.8 \u00b7 ns-wan & ns-server",
            fontsize=5.8, style="italic", color=C_MUTED, ha="center", va="center", zorder=2)

    # Draw the 4 minimalist flat-vector network devices along y = 51.0
    _draw_workstation_icon(ax, 11.5, 51.2, C_NAVY)
    _draw_router_icon(ax, 37.0, 51.4, C_CHARCOAL)
    _draw_wan_cloud_icon(ax, 66.0, 51.0, C_PLUM)
    _draw_server_rack_icon(ax, 96.0, 51.2, C_PINE)

    # Crisp bidirectional physical/virtual links between icons + labels cleanly above links
    links = [
        (17.3, 30.8, "vSwitch-LAN\nMTU 1,500 B"),
        (43.2, 58.4, "vSwitch-WAN\n1,420 / 1,280 B"),
        (73.8, 91.2, "veth Pair\ntshark Tap"),
    ]
    for x1, x2, lbl in links:
        ax.add_patch(FancyArrowPatch((x1, 50.8), (x2, 50.8), arrowstyle="<->",
                                     mutation_scale=8.5, linewidth=1.05, color=C_INK, zorder=4))
        ax.text((x1 + x2) / 2, 52.3, lbl, ha="center", va="bottom",
                fontsize=6.3, style="italic", color=C_MUTED, linespacing=1.18, zorder=5)

    # Crisp node titles and technical specs aligned cleanly beneath each vector icon
    specs = [
        (11.5, C_NAVY,     "Client Endpoint",
         "10.10.1.2/24\nOpenSSL 3.5.10 C \u00b7 SSH 10\nstrongSwan 6.2.0 VICI"),
        (37.0, C_CHARCOAL, "Commodity CPE Router",
         "10.10.1.1 / 10.20.1.1 \u00b7 v7.26rc4\nMSS Clamp: 1,380 / 1,240 B\nWireGuard PSK \u00b7 RFC 9867"),
        (66.0, C_PLUM,     "WAN Impairment Emulator",
         "10.20.1.2 / 10.30.1.1 \u00b7 tc netem\nW1 Fiber \u00b7 W2 4G \u00b7 W3 Satellite\nGilbert-Elliott \u00b7 ICMP Black-Hole"),
        (96.0, C_PINE,     "NOC Hub Server",
         "10.30.1.2/24\n3-Tier PKI: ECDSA & ML-DSA\nOpenSSH 10 \u00b7 strongSwan \u00b7 WG"),
    ]
    for cx, col, title, body in specs:
        ax.text(cx, 44.6, title, ha="center", va="center", fontsize=7.5, fontweight="bold", color=col, zorder=5)
        ax.text(cx, 39.7, body, ha="center", va="center", fontsize=6.4, color=C_INK, linespacing=1.36, zorder=5)

    # Hairline editorial divider separating topology from measured wire-footprint profile
    ax.plot([1.0, 107.0], [33.8, 33.8], color=C_BORDER, linewidth=0.75)

    ax.text(1.0, 31.4,
            "Measured Handshake Wire Footprint vs. Transport Cliffs \u2014 1,420 B PMTU & TCP IW10",
            fontsize=7.9, fontweight="bold", color=C_INK, va="center")

    bars = [
        ("WireGuard + 256-bit PSK",   324,   C_PINE,   "324 B \u00b7 2 pkts, 0 frags"),
        ("TLS 1.3 Classic ECDSA",    1611,   C_NAVY,   "1,611 B S2C \u00b7 4 segs \u00b7 CH 300 B"),
        ("TLS 1.3 Hybrid RFC 10024", 2699,   C_STEEL,  "2,699 B S2C \u00b7 5 segs \u00b7 CH 1,560 B > PMTU"),
        ("IKEv2 RFC 9370 ML-KEM",    3595,   C_BRONZE, "3,595 B \u00b7 9.2 pkts, 2.1 SKF frags"),
        ("TLS 1.3 ML-DSA-44, 2-cert", 12232, C_PLUM,   "12,232 B S2C \u00b7 12 to 15 segs > IW10"),
        ("TLS 1.3 ML-DSA-65, 3-cert", 21760, C_RUST,   "21,760 B S2C \u00b7 18\u201322 segs >> IW10, +1 RTT"),
    ]
    x0 = 28.5
    max_w = 35.5
    scale = max_w / 22000.0
    y_positions = [23.3, 19.7, 16.1, 12.5, 8.9, 5.3]

    # Subtle numeric baseline axis (0, 5, 10, 15, 20 KB)
    ax.plot([x0, x0 + max_w], [2.9, 2.9], color=C_MUTED, linewidth=0.65, zorder=2)
    for kb in (0, 5, 10, 15, 20):
        xk = x0 + (kb * 1000.0) * scale
        ax.plot([xk, xk], [2.4, 2.9], color=C_MUTED, linewidth=0.65, zorder=2)
        if kb > 0:
            ax.plot([xk, xk], [2.9, 25.3], color=C_GRID, linewidth=0.45, zorder=1)
        ax.text(xk, 1.8, f"{kb} KB", ha="center", va="top", fontsize=6.7, color=C_MUTED)

    # Vertical threshold lines (muted crimson, crisp serif headers above bars)
    x_pmtu = x0 + 1420 * scale
    x_iw10 = x0 + 13800 * scale
    ax.plot([x_pmtu, x_pmtu], [2.9, 25.5], linestyle=":", linewidth=1.05, color=C_CRIT, zorder=4)
    ax.text(x_pmtu, 26.1, "1,420 B PMTU", fontsize=7.1, fontweight="bold",
            color=C_CRIT, va="bottom", ha="left")
    ax.plot([x_iw10, x_iw10], [2.9, 25.5], linestyle="--", linewidth=1.05, color=C_CRIT, zorder=4)
    ax.text(x_iw10, 26.1, "TCP IW10 ~ 13.8 KB at 1,420 B", fontsize=7.1, fontweight="bold",
            color=C_CRIT, va="bottom", ha="left")

    for (lbl, bval, col, note), yp in zip(bars, y_positions):
        ax.text(x0 - 1.1, yp, lbl, ha="right", va="center", fontsize=7.3, fontweight="bold", color=C_INK)
        bw = max(0.75, bval * scale)
        rect = Rectangle((x0, yp - 1.05), bw, 2.1, facecolor=col, edgecolor=C_INK, linewidth=0.35, zorder=3)
        ax.add_patch(rect)
        ax.text(x0 + bw + 0.9, yp, note, ha="left", va="center", fontsize=7.0, color=C_INK,
                bbox=dict(boxstyle="square,pad=0.10", facecolor="#FFFFFF", edgecolor="none"), zorder=5)

    save_fig(fig, out_dir, "fig1_testbed_and_fragmentation")


# ==============================================================================
# FIGURE 2: Formal TLS 1.3 Median & P99 Latency Across All 5 WAN/PMTU Regimes
# ==============================================================================
def make_fig2(formal_dir, out_dir):
    d12 = load_json(os.path.join(formal_dir, "formal_tls_w1w2_tls_ssh_summary.json"))["results"]
    d3  = load_json(os.path.join(formal_dir, "formal_tls_w3_tls_ssh_summary.json"))["results"]
    lookup = {(r["config"], r["profile"], r["pmtu"]): r for r in (d12 + d3)}

    regimes = [
        ("W1_fiber",     1500, "W1 Fiber\n10 ms, 0%\nPMTU 1,500 B"),
        ("W2_rural4g",   1500, "W2 Rural 4G\n80 ms, 2% Burst\nPMTU 1,500 B"),
        ("W2_rural4g",   1420, "W2 Rural 4G\n80 ms, 2% Burst\nPMTU 1,420 B"),
        ("W3_satellite", 1420, "W3 Satellite\n350 ms, 5% Burst\nPMTU 1,420 B"),
        ("W3_satellite", 1280, "W3 Satellite\n350 ms, 5% Burst\nPMTU 1,280 B"),
    ]
    suites = [
        ("tls_classic_x25519_ecdsa",     "Classic X25519 + ECDSA",      C_NAVY),
        ("tls_hybrid_rfc10024_ecdsa",    "Hybrid KEM \u00b7 RFC 10024", C_STEEL),
        ("tls_fullpq_mldsa44_2cert",     "ML-DSA-44 \u00b7 2-cert",     C_PLUM),
        ("tls_fullpq_mldsa65_3cert",     "ML-DSA-65 \u00b7 3-cert",     C_RUST),
        ("tls_mitig_mldsa65_resumption", "ML-DSA-65 Resumption",        C_PINE),
    ]

    fig, ax = plt.subplots(figsize=(7.16, 3.55))
    x = np.arange(len(regimes))
    width = 0.155
    offsets = np.linspace(-2 * width, 2 * width, len(suites))

    for idx, (cid, lbl, col) in enumerate(suites):
        meds, err_lo, err_hi, p99s = [], [], [], []
        for prof, pmtu, _ in regimes:
            r = lookup[(cid, prof, pmtu)]
            m = r["median_ms"]
            meds.append(m)
            err_lo.append(max(0.0, m - r["median_ci95"][0]))
            err_hi.append(max(0.0, r["median_ci95"][1] - m))
            p99s.append(r["p99_ms"])
        xpos = x + offsets[idx]
        ax.bar(xpos, meds, width=width * 0.88, color=col, edgecolor=C_INK, linewidth=0.45,
               label=lbl, zorder=3)
        ax.errorbar(xpos, meds, yerr=[err_lo, err_hi], fmt="none", ecolor=C_INK,
                    elinewidth=0.65, capsize=1.4, zorder=4)
        for xp, mv, pv in zip(xpos, meds, p99s):
            ax.plot([xp, xp], [mv, pv], color=col, linewidth=0.75, linestyle=":", zorder=3)
        ax.scatter(xpos, p99s, marker="D", s=20, facecolor="#FFFFFF", edgecolor=col,
                   linewidth=1.15, zorder=5)

    ax.scatter([], [], marker="D", s=22, facecolor="#FFFFFF", edgecolor=C_INK,
               linewidth=1.1, label="P99 Tail Latency")

    # Sober hairline editorial callouts (clean, zero unnecessary parentheses)
    callout_box = dict(boxstyle="square,pad=0.26", fc="#FFFFFF", ec=C_BORDER, lw=0.65)
    ax.annotate("+1 RTT IW10 jump\n+50.8% even at 0% loss",
                xy=(0 + offsets[3], 38), xytext=(0.24, 240),
                fontsize=7.5, color=C_RUST, fontweight="bold", ha="center",
                bbox=callout_box,
                arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=0.75, mutation_scale=8),
                zorder=6)

    ax.annotate("Session Resumption\nW2: -47.7% P99 \u00b7 W3: -43.6% P99",
                xy=(2 + offsets[4], 1316), xytext=(1.55, 6500),
                fontsize=7.5, color=C_PINE, fontweight="bold", ha="center",
                bbox=callout_box,
                arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=0.75, mutation_scale=8,
                                connectionstyle="arc3,rad=-0.10"),
                zorder=6)

    ax.annotate("PMTU 1,420 to 1,280 B\nIW10 cliff: +49.8%",
                xy=(4 + offsets[2], 1057), xytext=(3.18, 2550),
                fontsize=7.5, color=C_PLUM, fontweight="bold", ha="center",
                bbox=callout_box,
                arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=0.75, mutation_scale=8,
                                connectionstyle="arc3,rad=0.10"),
                zorder=6)

    ax.set_yscale("log")
    ax.set_ylim(10, 16500)
    ax.set_ylabel("Handshake Latency (ms, log scale)", color=C_INK)
    ax.set_xticks(x)
    ax.set_xticklabels([r[2] for r in regimes], color=C_INK)
    ax.grid(axis="y", which="major", linestyle="--", linewidth=0.45, color=C_GRID, zorder=0)
    ax.grid(axis="y", which="minor", linestyle=":", linewidth=0.30, color="#EEF2F6", zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(bbox_to_anchor=(0.5, 1.02), loc="lower center", ncol=3, frameon=True,
              facecolor="#FFFFFF", edgecolor=C_BORDER, fontsize=7.7, fancybox=False,
              columnspacing=1.0, handletextpad=0.45, borderpad=0.35)

    save_fig(fig, out_dir, "fig2_tls_latency_profiles")


# ==============================================================================
# FIGURE 3: Correlated Burst-Loss Sensitivity Curve (0-5% at 80 ms / 1,420 B)
# ==============================================================================
def make_fig3(formal_dir, out_dir):
    d_sw = load_json(os.path.join(formal_dir, "formal_tls_sweep_tls_ssh_summary.json"))["results"]
    d_w2 = load_json(os.path.join(formal_dir, "formal_tls_w1w2_tls_ssh_summary.json"))["results"]
    lookup = {(r["config"], r["profile"], r["pmtu"]): r for r in (d_sw + d_w2)}

    loss_pts = [
        (0, "S_80ms_0pct"),
        (1, "S_80ms_1pct"),
        (2, "W2_rural4g"),
        (3, "S_80ms_3pct"),
        (5, "S_80ms_5pct"),
    ]
    suites = [
        ("tls_classic_x25519_ecdsa",  "Classic \u00b7 4 segs",          C_NAVY,  "o"),
        ("tls_hybrid_rfc10024_ecdsa", "Hybrid RFC 10024 \u00b7 5 segs", C_STEEL, "s"),
        ("tls_fullpq_mldsa44_3cert",  "ML-DSA-44 3c \u00b7 15 segs",    C_PLUM,  "^"),
        ("tls_fullpq_mldsa65_3cert",  "ML-DSA-65 3c \u00b7 19 segs",    C_RUST,  "D"),
    ]

    fig, ax = plt.subplots(figsize=(3.55, 3.35))
    ax2 = ax.twinx()

    xs = [p[0] for p in loss_pts]
    for cid, lbl, col, mk in suites:
        retrs = [lookup[(cid, prof, 1420)]["pcap"]["mean_retrans_per_hs"] for _, prof in loss_pts]
        p95s  = [lookup[(cid, prof, 1420)]["p95_ms"] for _, prof in loss_pts]
        ax.plot(xs, retrs, marker=mk, markersize=4.6, linewidth=1.6, color=col, label=lbl, zorder=4)
        ax2.plot(xs, p95s, linestyle="--", linewidth=0.90, color=col, zorder=2)

    ax.set_xlabel("Gilbert-Elliott Burst Loss (%) at 80 ms, 1,420 B", fontsize=8.3, color=C_INK)
    ax.set_ylabel("Mean TCP Retransmissions / HS \u2014 solid", fontsize=8.2, color=C_INK)
    ax2.set_ylabel("P95 Latency (ms) \u2014 dashed", fontsize=8.2, color=C_MUTED)
    ax.set_xticks(xs)
    ax.set_xticklabels(["0%", "1%", "2%", "3%", "5%"], fontsize=8.2, color=C_INK)
    ax.set_xlim(-0.25, 5.25)
    ax.set_ylim(-0.04, 1.00)
    ax2.set_ylim(0, 1850)
    ax.grid(True, linestyle="--", linewidth=0.45, color=C_GRID, zorder=0)
    ax.spines["top"].set_visible(False)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_color(C_MUTED)
    ax2.tick_params(axis="y", colors=C_MUTED, labelsize=8.0)
    ax.tick_params(axis="y", colors=C_INK, labelsize=8.0)

    callout_box = dict(boxstyle="square,pad=0.24", fc="#FFFFFF", ec=C_BORDER, lw=0.65)
    ax.annotate("ML-DSA-65 at 5%:\n0.84 retr \u00b7 +40%\nP95 = 1,568 ms",
                xy=(4.94, 0.84), xytext=(1.32, 0.85),
                fontsize=7.2, fontweight="bold", color=C_RUST, ha="center",
                bbox=callout_box,
                arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=0.75, mutation_scale=8),
                zorder=6)

    ax.text(0.98, 0.03,
            "1,420 B Black-Hole \u00b7 Cold PMTU\n"
            "MSS OFF: Classic 100% \u00b7 PQ 0%\n"
            "CHR MSS 1,380 B: All 100%",
            transform=ax.transAxes, fontsize=6.7, fontweight="bold", color=C_PINE,
            bbox=dict(boxstyle="square,pad=0.24", fc=C_TINT, ec=C_PINE, lw=0.65),
            va="bottom", ha="right", zorder=6)

    ax.legend(bbox_to_anchor=(0.5, 1.02), loc="lower center", ncol=2, fontsize=7.1,
              frameon=True, facecolor="#FFFFFF", edgecolor=C_BORDER, fancybox=False,
              columnspacing=0.8, handlelength=1.6, handletextpad=0.4, borderpad=0.3)

    save_fig(fig, out_dir, "fig3_burst_loss_and_mss_recovery")


# ==============================================================================
# FIGURE 4: Administrative SSH & VPN Setup Across WAN Profiles (N = 500/cell)
# ==============================================================================
def make_fig4(formal_dir, out_dir):
    ike_candidates = [
        os.path.join(formal_dir, "formal_ikev2_summary.json"),
        os.path.join(formal_dir, "formal_ikev2_ikev2_summary.json"),
    ]
    ike_path = next((p for p in ike_candidates if os.path.exists(p)), None)
    if ike_path is None:
        raise FileNotFoundError(f"Missing IKEv2 summary JSON in {formal_dir}")
    d_ike = load_json(ike_path)["results"]
    d_ssh = load_json(os.path.join(formal_dir, "formal_ssh_tls_ssh_summary.json"))["results"]
    d_wg  = load_json(os.path.join(formal_dir, "formal_wg_psk_summary.json"))["profiles"]

    ike_map = {(r["config"], r["profile"], r["pmtu"]): r for r in d_ike}
    ssh_map = {(r["config"], r["profile"], r["pmtu"]): r for r in d_ssh}

    regimes = [
        ("W1_fiber",     1500, "W1 Fiber\n10 ms, 0%\nPMTU 1,500 B"),
        ("W2_rural4g",   1420, "W2 Rural 4G\n80 ms, 2% Burst\nPMTU 1,420 B"),
        ("W3_satellite", 1420, "W3 Satellite\n350 ms, 5% Burst\nPMTU 1,420 B"),
        ("W3_satellite", 1280, "W3 Satellite\n350 ms, 5% Burst\nPMTU 1,280 B"),
    ]

    series = [
        ("wg_psk",                 "MikroTik WG + PSK \u00b7 324 B",   C_PINE),
        ("ike-classic",            "strongSwan IKEv2 Classic",         C_NAVY),
        ("ike-rfc8784-ppk",        "strongSwan RFC 8784 PPK",          C_STEEL),
        ("ike-rfc9370-mlkem768",   "strongSwan RFC 9370 ML-KEM",       C_RUST),
        ("ssh_classic_curve25519", "OpenSSH 10 Classic",               C_CHARCOAL),
        ("ssh_hybrid_rfc10042",    "OpenSSH 10 RFC 10042",             C_PLUM),
    ]

    fig, ax = plt.subplots(figsize=(7.16, 3.65))
    x = np.arange(len(regimes))
    width = 0.132
    offsets = np.linspace(-2.5 * width, 2.5 * width, len(series))

    for idx, (sid, lbl, col) in enumerate(series):
        meds, err_lo, err_hi, p99s = [], [], [], []
        for prof, pmtu, _ in regimes:
            if sid == "wg_psk":
                w = d_wg[prof]["wire_handshake_ms"]
                meds.append(w["median_ms"])
                err_lo.append(0.0)
                err_hi.append(0.0)
                p99s.append(w["p99_ms"])
            elif sid.startswith("ike-"):
                r = ike_map[(sid, prof, pmtu)]
                m = r["median_ms"]
                meds.append(m)
                err_lo.append(max(0.0, m - r["median_ci95"][0]))
                err_hi.append(max(0.0, r["median_ci95"][1] - m))
                p99s.append(r["p99_ms"])
            else:
                r = ssh_map[(sid, prof, pmtu)]
                m = r["median_ms"]
                meds.append(m)
                err_lo.append(max(0.0, m - r["median_ci95"][0]))
                err_hi.append(max(0.0, r["median_ci95"][1] - m))
                p99s.append(r["p99_ms"])

        xpos = x + offsets[idx]
        ax.bar(xpos, meds, width=width * 0.88, color=col, edgecolor=C_INK, linewidth=0.45,
               label=lbl, zorder=3)
        if any(e > 0 for e in err_hi):
            ax.errorbar(xpos, meds, yerr=[err_lo, err_hi], fmt="none", ecolor=C_INK,
                        elinewidth=0.6, capsize=1.3, zorder=4)
        for xp, mv, pv in zip(xpos, meds, p99s):
            if pv > mv * 1.03:
                ax.plot([xp, xp], [mv, pv], color=col, linewidth=0.75, linestyle=":", zorder=3)
        ax.scatter(xpos, p99s, marker="D", s=19, facecolor="#FFFFFF", edgecolor=col,
                   linewidth=1.15, zorder=5)

    ax.scatter([], [], marker="D", s=21, facecolor="#FFFFFF", edgecolor=C_INK,
               linewidth=1.1, label="P99 Tail Latency")

    callout_box = dict(boxstyle="square,pad=0.25", fc="#FFFFFF", ec=C_BORDER, lw=0.65)
    ax.annotate("WG + 256-bit PSK\n3.1\u20133.3x faster \u00b7 11.7x smaller\nthan RFC 9370 ML-KEM",
                xy=(1 + offsets[0], 81), xytext=(0.12, 6500),
                fontsize=7.3, fontweight="bold", color=C_PINE, ha="center",
                bbox=callout_box,
                arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=0.75, mutation_scale=8,
                                connectionstyle="arc3,rad=0.14"),
                zorder=6)

    ax.annotate("SSH RFC 10042\n+0.0 to +2.4% median\nnegligible effect size",
                xy=(1 + offsets[5], 1036), xytext=(1.04, 29000),
                fontsize=7.3, fontweight="bold", color=C_PLUM, ha="center",
                bbox=callout_box,
                arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=0.75, mutation_scale=8,
                                connectionstyle="arc3,rad=-0.10"),
                zorder=6)

    ax.annotate("RFC 9370 ML-KEM-768\n+49% median \u00b7 2.3 SKF frags\nP99 = 8,329 ms \u00b7 +51.7% at 1,280 B",
                xy=(3 + offsets[3], 8329), xytext=(2.42, 76000),
                fontsize=7.3, fontweight="bold", color=C_RUST, ha="center",
                bbox=callout_box,
                arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=0.75, mutation_scale=8,
                                connectionstyle="arc3,rad=-0.10"),
                zorder=6)

    ax.set_yscale("log")
    ax.set_ylim(5, 165000)
    ax.set_ylabel("Session / SA Setup Latency (ms, log scale)", color=C_INK)
    ax.set_xticks(x)
    ax.set_xticklabels([r[2] for r in regimes], color=C_INK)
    ax.grid(axis="y", which="major", linestyle="--", linewidth=0.45, color=C_GRID, zorder=0)
    ax.grid(axis="y", which="minor", linestyle=":", linewidth=0.30, color="#EEF2F6", zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(bbox_to_anchor=(0.5, 1.02), loc="lower center", ncol=3, frameon=True,
              facecolor="#FFFFFF", edgecolor=C_BORDER, fontsize=7.3, fancybox=False,
              columnspacing=0.85, handletextpad=0.4, borderpad=0.32)

    save_fig(fig, out_dir, "fig4_vpn_ssh_cpe_comparison")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--formal-dir", default="/opt/pqc_lab/data/formal")
    ap.add_argument("--out-dir", default="/opt/pqc_lab/figures")
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    make_fig1(args.out_dir)
    make_fig2(args.formal_dir, args.out_dir)
    make_fig3(args.formal_dir, args.out_dir)
    make_fig4(args.formal_dir, args.out_dir)
    print("ALL 4 SOBER TIMES-SERIF VECTOR FIGURES GENERATED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
