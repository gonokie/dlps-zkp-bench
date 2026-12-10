package zk

import "testing"

func TestEngineGroth16AndPlonkRoundTrip(t *testing.T) {
	for _, kind := range []BackendKind{BackendGroth16, BackendPlonk} {
		eng, err := NewEngine(kind, 8, 16)
		if err != nil {
			t.Fatalf("engine %s init failed: %v", kind, err)
		}
		bundle, err := eng.ProveTransfer(0, 1, 250_000, 1_000_000, 1, 1, false)
		if err != nil {
			t.Fatalf("prove %s failed: %v", kind, err)
		}
		vMs, err := eng.VerifyBundle(bundle.ProofBytes, bundle.PublicWitBytes)
		if err != nil {
			t.Fatalf("verify %s failed: %v", kind, err)
		}
		t.Logf("%s: constraints=%d, prove=%.1fms, verify=%.2fms, bytes=%d",
			kind, eng.Constraints, bundle.ProveMs, vMs, len(bundle.ProofBytes))

		// Constant-shape dummy cover transaction must also verify identically
		dummy, err := eng.ProveTransfer(0, 1, 0, 1_000_000, 1, 2, true)
		if err != nil {
			t.Fatalf("dummy prove %s failed: %v", kind, err)
		}
		if len(dummy.ProofBytes) != len(bundle.ProofBytes) {
			t.Fatalf("proof size leaked dummy vs real: %d vs %d", len(dummy.ProofBytes), len(bundle.ProofBytes))
		}
		if _, err := eng.VerifyBundle(dummy.ProofBytes, dummy.PublicWitBytes); err != nil {
			t.Fatalf("dummy verify %s failed: %v", kind, err)
		}
	}
}
