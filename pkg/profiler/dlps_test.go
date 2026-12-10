package profiler

import (
	"testing"
	"time"

	"github.com/gonokie/dlps-zkp-bench/pkg/ledger"
	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

func TestLiveMultiNodeClusterGroth16Run(t *testing.T) {
	rep, metrics, sniffer, err := RunScenario(RunConfig{
		Name:            "smoke_groth16",
		Backend:         zk.BackendGroth16,
		PrivacyMode:     ledger.ModeNaiveShielded,
		NumValidators:   4,
		NumInstitutions: 16,
		NumRealTxs:      12,
		TargetTPS:       30,
		Concurrency:     4,
		LinkRTT:         4 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunScenario failed: %v", err)
	}
	if rep.VerifiedTxs != 12 {
		t.Fatalf("expected 12 quorum-verified txs, got %d", rep.VerifiedTxs)
	}
	if len(metrics) != 12 || len(sniffer) < 36 {
		t.Fatalf("unexpected telemetry counts: metrics=%d sniffer=%d", len(metrics), len(sniffer))
	}
	t.Logf("Live 4-node TCP Groth16 cluster: verified=%d, TPS=%.1f, prove=%.1fms, verify=%.2fms, bottleneck=%s",
		rep.VerifiedTxs, rep.AchievedTPS, rep.MeanProveMs, rep.MeanVerifyMs, rep.BottleneckStage)
}
