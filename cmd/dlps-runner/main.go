package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gonokie/dlps-zkp-bench/pkg/ledger"
	"github.com/gonokie/dlps-zkp-bench/pkg/profiler"
	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

func main() {
	if err := os.MkdirAll("results", 0755); err != nil {
		panic(err)
	}

	// Live multi-node TCP benchmark suite across Plaintext, Groth16 (Naive & Hardened), and PLONK (Naive & Hardened)
	scenarios := []profiler.RunConfig{
		{
			Name: "plaintext_4n", Backend: zk.BackendPlaintext, PrivacyMode: ledger.ModePlaintext,
			NumValidators: 4, NumInstitutions: 20, NumRealTxs: 120, TargetTPS: 120, Concurrency: 8,
			LinkRTT: 6 * time.Millisecond,
		},
		{
			Name: "groth16_naive_4n", Backend: zk.BackendGroth16, PrivacyMode: ledger.ModeNaiveShielded,
			NumValidators: 4, NumInstitutions: 20, NumRealTxs: 80, TargetTPS: 60, Concurrency: 8,
			LinkRTT: 6 * time.Millisecond,
		},
		{
			Name: "groth16_hardened_4n", Backend: zk.BackendGroth16, PrivacyMode: ledger.ModeHardenedShaped,
			NumValidators: 4, NumInstitutions: 20, NumRealTxs: 80, TargetTPS: 60, Concurrency: 8,
			LinkRTT: 6 * time.Millisecond, EpochWindow: 250 * time.Millisecond, DummyRate: 0.20,
		},
		{
			Name: "groth16_naive_7n", Backend: zk.BackendGroth16, PrivacyMode: ledger.ModeNaiveShielded,
			NumValidators: 7, NumInstitutions: 20, NumRealTxs: 60, TargetTPS: 50, Concurrency: 8,
			LinkRTT: 6 * time.Millisecond,
		},
		{
			Name: "plonk_naive_4n", Backend: zk.BackendPlonk, PrivacyMode: ledger.ModeNaiveShielded,
			NumValidators: 4, NumInstitutions: 20, NumRealTxs: 40, TargetTPS: 25, Concurrency: 8,
			LinkRTT: 6 * time.Millisecond,
		},
		{
			Name: "plonk_hardened_4n", Backend: zk.BackendPlonk, PrivacyMode: ledger.ModeHardenedShaped,
			NumValidators: 4, NumInstitutions: 20, NumRealTxs: 40, TargetTPS: 25, Concurrency: 8,
			LinkRTT: 6 * time.Millisecond, EpochWindow: 250 * time.Millisecond, DummyRate: 0.20,
		},
	}

	reports := make([]profiler.DLPSReport, 0, len(scenarios))
	snifferByScenario := make(map[string][]ledger.SnifferObservation)

	for _, sc := range scenarios {
		fmt.Printf("Running live TCP cluster scenario: %-22s (%d nodes, %s, %s)...\n",
			sc.Name, sc.NumValidators, sc.Backend, sc.PrivacyMode)
		rep, _, sniffer, err := profiler.RunScenario(sc)
		if err != nil {
			panic(err)
		}
		reports = append(reports, rep)
		if sc.Name == "plaintext_4n" || sc.Name == "groth16_naive_4n" || sc.Name == "groth16_hardened_4n" {
			snifferByScenario[sc.Name] = sniffer
		}
		fmt.Printf("  verified=%d/%d | TPS=%.1f | prove=%.1fms | queue=%.1fms | verify=%.2fms | e2e_p50=%.1fms | bottleneck=%s\n",
			rep.VerifiedTxs, rep.TotalTxs, rep.AchievedTPS, rep.MeanProveMs, rep.MeanQueueShapeMs,
			rep.MeanVerifyMs, rep.MedianE2EMs, rep.BottleneckStage)
	}

	b, _ := json.MarshalIndent(reports, "", "  ")
	_ = os.WriteFile(filepath.Join("results", "dlps_cluster_benchmarks.json"), b, 0644)

	cf, err := os.Create(filepath.Join("results", "dlps_cluster_benchmarks.csv"))
	if err != nil {
		panic(err)
	}
	defer cf.Close()
	w := csv.NewWriter(cf)
	_ = w.Write([]string{
		"scenario", "backend", "privacy_mode", "validators", "constraints",
		"verified_txs", "achieved_tps", "avg_wire_bytes",
		"witness_ms", "prove_ms", "queue_ms", "gossip_ms", "verify_ms", "commit_ms",
		"median_e2e_ms", "p95_e2e_ms", "bottleneck",
	})
	for _, r := range reports {
		_ = w.Write([]string{
			r.ScenarioName, r.Backend, r.PrivacyMode,
			fmt.Sprintf("%d", r.NumValidators), fmt.Sprintf("%d", r.Constraints),
			fmt.Sprintf("%d", r.VerifiedTxs), fmt.Sprintf("%.2f", r.AchievedTPS),
			fmt.Sprintf("%.1f", r.AvgWireBytes),
			fmt.Sprintf("%.2f", r.MeanWitnessMs), fmt.Sprintf("%.2f", r.MeanProveMs),
			fmt.Sprintf("%.2f", r.MeanQueueShapeMs), fmt.Sprintf("%.2f", r.MeanGossipMs),
			fmt.Sprintf("%.3f", r.MeanVerifyMs), fmt.Sprintf("%.2f", r.MeanCommitMs),
			fmt.Sprintf("%.2f", r.MedianE2EMs), fmt.Sprintf("%.2f", r.P95E2EMs),
			r.BottleneckStage,
		})
	}
	w.Flush()

	sb, _ := json.Marshal(snifferByScenario)
	_ = os.WriteFile(filepath.Join("results", "live_sniffer_traces.json"), sb, 0644)
	fmt.Println("Saved results/dlps_cluster_benchmarks.{json,csv} and results/live_sniffer_traces.json.")
}
