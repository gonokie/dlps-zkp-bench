package fuzzer

import "testing"

func TestAllSixZKPVulnerabilityAuditCases(t *testing.T) {
	findings, err := RunFullDifferentialAudit()
	if err != nil {
		t.Fatalf("audit failed: %v", err)
	}
	if len(findings) != 6 {
		t.Fatalf("expected 6 findings, got %d", len(findings))
	}
	for _, f := range findings {
		if !f.ExploitForgedOnVuln {
			t.Errorf("%s (%s): expected exploit proof to verify on vulnerable circuit", f.ID, f.Name)
		}
		if !f.BlockedOnHardened {
			t.Errorf("%s (%s): hardened circuit failed to block exploit!", f.ID, f.Name)
		}
		t.Logf("%s [%s] %s | vuln=%d hard=%d (+%d) | forged=%v blocked=%v",
			f.ID, f.Severity, f.Name, f.VulnConstraints, f.HardConstraints, f.ConstraintDelta,
			f.ExploitForgedOnVuln, f.BlockedOnHardened)
	}
}
