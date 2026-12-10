# dlps-zkp-bench

[![CI](https://github.com/gonokie/dlps-zkp-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/gonokie/dlps-zkp-bench/actions/workflows/ci.yml)
[![Go 1.24](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go)](https://go.dev/)
[![gnark v0.12](https://img.shields.io/badge/gnark-v0.12.0%20BN254-1f3a5f)](https://github.com/Consensys/gnark)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A multi-node permissioned settlement testbed, **ZKP-extended DLPS stage-level bottleneck profiler**, **live gossip/metadata-leakage attack suite**, and **6-class automated Groth16 differential constraint auditor** built in Go (`gnark v0.12.0` on BN254) and pure NumPy/Matplotlib.

Designed as a companion systems-engineering and empirical-security platform alongside [zk-selective-compliance](https://github.com/gonokie/zk-selective-compliance).

## Architecture Overview

1. **Multi-Node Permissioned Validator Cluster (`pkg/ledger/`)**
   Spins up 4-node and 7-node validator networks over localhost TCP sockets (with automatic `net.Pipe()` fallback for sandboxed CI environments). Each validator verifies incoming BN254 Groth16 or PLONK compliance proofs concurrently, maintains a double-spend nullifier registry, gossips verified transactions across emulated WAN links, and commits hash-linked blocks once BFT quorum (`floor(2V/3) + 1`) is reached.

2. **ZKP-Extended DLPS Stage Profiler (`pkg/profiler/`, `cmd/dlps-runner/`)**
   Instruments six distinct end-to-end transaction stages under concurrent institutional load (`witness`, `proving`, `epoch_queue`, `gossip`, `verify`, `consensus`), compares Plaintext vs Groth16 vs PLONK across Naive and Hardened Shaped privacy modes, and automatically classifies the dominant throughput bottleneck.

3. **Live Passive Network Sniffer & Privacy Attack Suite (`analysis/analyze_live_traces.py`)**
   Captures live validator packet observations (`results/live_sniffer_traces.json`) directly from running clusters and executes three empirical privacy attacks
   - **First-Seen Gossip Originator Deanonymisation** (predicting each institution's home validator from live gossip arrival order)
   - **Wire-Byte & Verification-Timing Value-Tier Classifier** (5-fold Gaussian Naive Bayes)
   - **Tier-1 Hub Identification AUROC** (L2-regularized discriminant over live wire size, timing and first-observer features)

4. **6-Class Automated Groth16 Differential Constraint Auditor (`pkg/fuzzer/`, `cmd/zk-auditor/`)**
   Systematically tests six real-world ZKP circuit vulnerability classes by compiling vulnerable/hardened BN254 circuit pairs, generating cryptographically valid Groth16 exploit proofs against each vulnerable circuit, and verifying that each hardened circuit rejects the identical malicious witness.

---

## Live Measured Results

### 1. ZKP-Extended DLPS Multi-Node Stage Bottlenecks & Throughput

![DLPS Stage Bottlenecks](figures/dlps_stage_bottlenecks.png)

| Scenario | Backend | Privacy Mode | Nodes | Verified Txs | Achieved TPS | Avg Wire (B) | Prove (ms) | Queue (ms) | Verify (ms) | Median E2E (ms) | Bottleneck |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `plaintext_4n` | Plaintext | Plaintext | 4 | 120/120 | 119.0 | 297 | 0.0 | 0.0 | 0.00 | 8.1 | consensus |
| `groth16_naive_4n` | Groth16 | Naive Shielded | 4 | 80/80 | 19.2 | 1,130 | 338.8 | 0.0 | 20.12 | 381.6 | proving |
| `groth16_hardened_4n` | Groth16 | Hardened Shaped | 4 | 96/96 | 18.2 | 1,318 | 209.3 | 148.2 | 9.28 | 438.8 | proving |
| `groth16_naive_7n` | Groth16 | Naive Shielded | 7 | 60/60 | 19.0 | 1,137 | 334.3 | 0.0 | 18.71 | 336.9 | proving |
| `plonk_naive_4n` | PLONK | Naive Shielded | 4 | 40/40 | 6.1 | 1,598 | 1,174.4 | 0.0 | 11.99 | 1,169.1 | proving |
| `plonk_hardened_4n` | PLONK | Hardened Shaped | 4 | 48/48 | 6.0 | 1,790 | 1,078.3 | 116.3 | 15.95 | 1,232.1 | proving |

*Observed under concurrent 8-worker proving on Apple Silicon (`darwin/arm64`). Scaling from 4 to 7 validators leaves Groth16 throughput nearly unchanged (19.2 vs 19.0 TPS), confirming that client-side SNARK proving dominates consensus overhead at this concurrency level.*

### 2. Empirical Privacy Attacks on Captured Live Multi-Node Packet Traces

![Live Network Leakage Attacks](figures/live_network_leakage.png)

| Live Cluster Run | Captured Packets | Wire Size Std (B) | Originator Gossip Acc | Value-Tier Acc | Tier-1 Hub AUROC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Plaintext Baseline (4n) | 479 | 6.8 | 100.0% | 100.0% | 1.000 |
| Groth16 Naive Shielded (4n) | 319 | 141.6 | 100.0% | 100.0% | 0.725 |
| Groth16 Hardened Shaped (4n) | 384 | 0.8 | 30.0% | 28.7% | 0.588 |

*Random originator guess on 4 validators is 25.0%; random hub AUROC is 0.500.*

**Key finding** Cryptographic shielding alone (`Groth16 Naive Shielded`) still suffers **100.0% originator deanonymisation** via first-seen gossip timing and **100.0% value-tier inference** via unpadded compliance metadata extensions (`141.6 B` wire-size std). Enabling constant-shape padding (`0.8 B` std), randomized entry-validator routing and 250 ms epoch shaping with 20% constant-shape cover proofs drops originator accuracy to **30.0%** and value-tier inference to **28.7%** with less than a 5% throughput penalty (`19.2 -> 18.2 TPS`).

### 3. Six-Class Automated Groth16 Differential Constraint Audit

![6-Class ZKP Fuzzer Audit Matrix](figures/fuzzer_audit_matrix.png)

| ID | Vulnerability Class | Severity | Vuln R1CS | Hardened R1CS | Exploit Forged (Vuln) | Blocked (Hardened) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `VULN-01` | BN254 Field Wrap-Around Inflation | CRITICAL | 2,974 | 3,169 (+195) | true | true |
| `VULN-02` | Non-Binary Merkle Path Selector Forgery | HIGH | 665 | 666 (+1) | true | true |
| `VULN-03` | Unbound Nullifier Salt (Double-Spend Replay) | CRITICAL | 1,652 | 1,653 (+1) | true | true |
| `VULN-04` | Sanctions Non-Membership Off-By-One | HIGH | 130 | 130 (+0) | true | true |
| `VULN-05` | Unconstrained Dummy Cover Flag Cap Bypass | HIGH | 132 | 134 (+2) | true | true |
| `VULN-06` | Detached Supervisory Audit Payload Binding | CRITICAL | 1,057 | 1,058 (+1) | true | true |

---

## Quick Reproduction

```bash
# 1. Run all unit tests (BN254 Groth16/PLONK, double-spend nullifier rejection, live cluster & 6-class fuzzer)
go test -v ./...

# 2. Run the full 6-scenario live multi-node DLPS benchmark & packet sniffer capture
go run ./cmd/dlps-runner

# 3. Run the 6-class automated ZKP constraint auditor
go run ./cmd/zk-auditor

# 4. Run live trace privacy attacks & regenerate all 3 figures
python3 analysis/analyze_live_traces.py
python3 analysis/plot_dlps.py
```

## Author

Punith Prabhakar Reddy (`punith.p@icloud.com` | `github.com/gonokie`)
