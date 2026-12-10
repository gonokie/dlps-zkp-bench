#!/usr/bin/env python3
"""Generate 3 publication-grade figures from live DLPS cluster benchmarks, sniffer attacks & ZKP fuzzer."""
import json
import pathlib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

NAVY = "#1f3a5f"
TEAL = "#2b6cb0"
SKY = "#5a9bd5"
AMBER = "#d4882a"
CORAL = "#b84a39"
SLATE = "#64748b"
SAGE = "#3b7a57"
INK = "#1b2733"
RULE = "#d5dde5"

ROOT = pathlib.Path("/Users/puntd/Dev/phd/dlps-zkp-bench")
FIG = ROOT / "figures"
FIG.mkdir(parents=True, exist_ok=True)


def plot_dlps_bottlenecks():
    rows = json.loads((ROOT / "results/dlps_cluster_benchmarks.json").read_text())
    labels = [
        "Plaintext\n(4n)",
        "Groth16\nNaive (4n)",
        "Groth16\nShaped (4n)",
        "Groth16\nNaive (7n)",
        "PLONK\nNaive (4n)",
        "PLONK\nShaped (4n)",
    ]
    x = np.arange(len(rows))

    wit = np.array([r["mean_witness_ms"] for r in rows])
    prv = np.array([r["mean_prove_ms"] for r in rows])
    que = np.array([r["mean_queue_shape_ms"] for r in rows])
    gos = np.array([r["mean_gossip_ms"] for r in rows])
    ver = np.array([r["mean_verify_ms"] for r in rows])
    com = np.array([r["mean_commit_ms"] for r in rows])
    tps = np.array([r["achieved_tps"] for r in rows])

    fig, axes = plt.subplots(1, 2, figsize=(13.4, 4.7))

    # Panel 1: Stacked 6-stage DLPS latency breakdown
    ax = axes[0]
    w = 0.56
    ax.bar(x, wit, w, label="Witness Gen", color=SLATE)
    ax.bar(x, prv, w, bottom=wit, label="SNARK Proving", color=NAVY)
    ax.bar(x, que, w, bottom=wit+prv, label="Epoch Shaping Queue", color=AMBER)
    ax.bar(x, gos, w, bottom=wit+prv+que, label="P2P Gossip", color=SKY)
    ax.bar(x, ver, w, bottom=wit+prv+que+gos, label="Validator Verify", color=CORAL)
    ax.bar(x, com, w, bottom=wit+prv+que+gos+ver, label="BFT Quorum Commit", color=SAGE)
    totals = wit + prv + que + gos + ver + com
    for xi, tot, r in zip(x, totals, rows):
        ax.text(xi, tot + max(totals)*0.02, f"{tot:.0f} ms\n({r['bottleneck_stage']})",
                ha="center", va="bottom", fontsize=7.1, color=INK)
    ax.set_title("ZKP-Extended DLPS Stage-Level Latency Breakdown", fontsize=10.5, fontweight="bold", color=INK)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.0)
    ax.set_ylabel("Mean Stage Latency (ms)", fontsize=8.8, color=INK)
    ax.set_ylim(0, max(totals) * 1.24)
    ax.grid(axis="y", color=RULE, linestyle="--", linewidth=0.7)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, fontsize=7.5, ncol=2, loc="upper left")

    # Panel 2: Achieved Verified Cluster Throughput (TPS)
    ax = axes[1]
    colors = [SLATE, NAVY, TEAL, SKY, AMBER, CORAL]
    bars = ax.bar(x, tps, width=0.52, color=colors)
    for bar, r in zip(bars, rows):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2, h + max(tps)*0.02,
                f"{h:.1f} TPS\n({r['avg_wire_bytes']:.0f} B)", ha="center", va="bottom", fontsize=7.4, color=INK)
    ax.set_title("Live Multi-Node Verified Throughput & Wire Footprint", fontsize=10.5, fontweight="bold", color=INK)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.0)
    ax.set_ylabel("Verified Transactions / Second (TPS)", fontsize=8.8, color=INK)
    ax.set_ylim(0, max(tps) * 1.22)
    ax.grid(axis="y", color=RULE, linestyle="--", linewidth=0.7)
    ax.set_axisbelow(True)

    for ax in axes:
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    fig.suptitle("ZKP-Extended DLPS Multi-Node Cluster Benchmarks (Real BN254 Groth16 & PLONK)",
                 fontsize=11.5, fontweight="bold", color=INK, y=1.02)
    plt.tight_layout()
    fig.savefig(FIG / "dlps_stage_bottlenecks.png", dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def plot_live_leakage():
    rows = json.loads((ROOT / "results/live_leakage_attacks.json").read_text())
    labels = ["Plaintext\nBaseline (4n)", "Groth16 Naive\nShielded (4n)", "Groth16 Hardened\nShaped (4n)"]
    orig = [r["originator_gossip_acc"] * 100.0 for r in rows]
    tier = [r["value_tier_acc"] * 100.0 for r in rows]
    hub = [r["hub_identification_auroc"] * 100.0 for r in rows]

    fig, ax = plt.subplots(figsize=(9.2, 4.5))
    x = np.arange(len(rows))
    w = 0.24
    b1 = ax.bar(x - w, orig, w, label="Gossip First-Seen Originator Acc (Random = 25%)", color=NAVY)
    b2 = ax.bar(x, tier, w, label="Wire-Byte & Timing Value-Tier Acc (Baseline ~43%)", color=TEAL)
    b3 = ax.bar(x + w, hub, w, label="Tier-1 Hub Identification AUROC (Random = 50%)", color=AMBER)

    ax.axhline(25.0, color=NAVY, linestyle=":", lw=0.9, alpha=0.7)
    ax.axhline(50.0, color=SLATE, linestyle="--", lw=1.0, alpha=0.8)

    for bar in list(b1) + list(b2) + list(b3):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2, h + 1.5, f"{h:.0f}%",
                ha="center", va="bottom", fontsize=8.0, color=INK, fontweight="bold")

    ax.set_title("Empirical Privacy Attacks on Captured Live Multi-Node Cluster Packet Traces",
                 fontsize=11.0, fontweight="bold", color=INK, pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.0)
    ax.set_ylabel("Adversary Success Metric (%)", fontsize=9.0, color=INK)
    ax.set_ylim(0, 118)
    ax.grid(axis="y", color=RULE, linestyle="--", linewidth=0.7)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(frameon=False, fontsize=8.2, loc="upper right")

    plt.tight_layout()
    fig.savefig(FIG / "live_network_leakage.png", dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def plot_fuzzer_matrix():
    rows = json.loads((ROOT / "results/fuzzer_audit_report.json").read_text())
    ids = [f"{r['id']}\n({r['severity']})" for r in rows]
    names = [r["name"] for r in rows]
    v_c = [r["vuln_constraints"] for r in rows]
    h_c = [r["hard_constraints"] for r in rows]

    fig, ax = plt.subplots(figsize=(10.5, 4.4))
    y = np.arange(len(rows))[::-1]
    h = 0.34
    ax.barh(y + h/2, v_c, h, label="Vulnerable Circuit (Exploit Forged & Verified!)", color=CORAL)
    ax.barh(y - h/2, h_c, h, label="Hardened Circuit (Exploit Blocked!)", color=SAGE)

    for yi, vc, hc, r in zip(y, v_c, h_c, rows):
        mx = max(vc, hc)
        ax.text(mx + 60, yi, f"+{r['constraint_delta']} R1CS  |  Vuln: FORGED  ->  Hard: BLOCKED",
                va="center", ha="left", fontsize=8.0, color=INK, fontweight="bold")

    ax.set_yticks(y)
    ax.set_yticklabels([f"{r['id']}  {r['name']}" for r in rows], fontsize=8.4)
    ax.set_xlabel("BN254 R1CS Constraint Count", fontsize=9.0, color=INK)
    ax.set_title("6-Class Automated Groth16 Differential Constraint Audit Results",
                 fontsize=11.0, fontweight="bold", color=INK, pad=26)
    ax.set_xlim(0, max(h_c) * 1.85)
    ax.grid(axis="x", color=RULE, linestyle="--", linewidth=0.7)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(frameon=False, fontsize=8.4, loc="lower center", bbox_to_anchor=(0.48, 1.01), ncol=2)

    plt.tight_layout()
    fig.savefig(FIG / "fuzzer_audit_matrix.png", dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    plot_dlps_bottlenecks()
    plot_live_leakage()
    plot_fuzzer_matrix()
    print("Saved 3 figures in figures/.")
