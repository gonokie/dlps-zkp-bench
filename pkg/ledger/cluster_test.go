package ledger

import (
	"testing"
	"time"

	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

func TestClusterEnforcesNullifierDoubleSpendRejection(t *testing.T) {
	eng, err := zk.NewEngine(zk.BackendGroth16, zk.DefaultTreeDepth, 8)
	if err != nil {
		t.Fatalf("engine init: %v", err)
	}
	cl, err := NewCluster(4, eng, ModeHardenedShaped, 2*time.Millisecond)
	if err != nil {
		t.Fatalf("cluster init: %v", err)
	}
	defer cl.Shutdown()

	bundle, err := eng.ProveTransfer(0, 1, 100_000, 1_000_000, 1, 99, false)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}

	// First spend with nullifier must achieve BFT quorum
	env1 := &TxEnvelope{
		TxID:           "tx-first",
		Backend:        zk.BackendGroth16,
		PrivacyMode:    ModeHardenedShaped,
		Nullifier:      bundle.Nullifier,
		EpochID:        1,
		ProofBytes:     bundle.ProofBytes,
		PublicWitBytes: bundle.PublicWitBytes,
		MetadataPad:    make([]byte, 320),
	}
	tr1 := cl.RegisterTx(env1.TxID, 0, 0, 1, false)
	if _, err := SubmitTx(cl.Nodes[0], env1); err != nil {
		t.Fatalf("submit first tx: %v", err)
	}
	_, _, _, _, votes1, _, ok1 := cl.WaitQuorum(tr1, 5*time.Second)
	if !ok1 || votes1 < cl.QuorumSize {
		t.Fatalf("expected valid spend to reach quorum, got ok=%v votes=%d", ok1, votes1)
	}

	// Allow gossip to propagate nullifier to all 4 validators
	time.Sleep(40 * time.Millisecond)

	// Replay attempt with a fresh TxID but the SAME nullifier must be rejected by all validators!
	env2 := *env1
	env2.TxID = "tx-double-spend-replay"
	tr2 := cl.RegisterTx(env2.TxID, 0, 0, 1, false)
	if _, err := SubmitTx(cl.Nodes[1], &env2); err != nil {
		t.Fatalf("submit replay tx: %v", err)
	}
	_, _, _, _, votes2, _, ok2 := cl.WaitQuorum(tr2, 200*time.Millisecond)
	if ok2 || votes2 > 0 {
		t.Fatalf("CRITICAL: double-spend replay with duplicate nullifier was not rejected (ok=%v votes=%d)", ok2, votes2)
	}
}
