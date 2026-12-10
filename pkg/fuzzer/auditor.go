package fuzzer

import (
	"fmt"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// AuditFinding captures the differential constraint-auditing verdict for one vulnerability class.
type AuditFinding struct {
	ID                  string  `json:"id"`
	Name                string  `json:"name"`
	Severity            string  `json:"severity"`
	Description         string  `json:"description"`
	VulnConstraints     int     `json:"vuln_constraints"`
	HardConstraints     int     `json:"hard_constraints"`
	ConstraintDelta     int     `json:"constraint_delta"`
	ExploitForgedOnVuln bool    `json:"exploit_forged_on_vuln"`
	BlockedOnHardened   bool    `json:"blocked_on_hardened"`
	AuditElapsedMs      float64 `json:"audit_elapsed_ms"`
	Verdict             string  `json:"verdict"`
}

func tryGroth16Exploit(circuitDef, exploitAssign frontend.Circuit) (constraints int, verified bool, err error) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, circuitDef)
	if err != nil {
		return 0, false, err
	}
	constraints = ccs.GetNbConstraints()
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return constraints, false, err
	}
	wit, err := frontend.NewWitness(exploitAssign, ecc.BN254.ScalarField())
	if err != nil {
		return constraints, false, nil
	}
	pubWit, err := wit.Public()
	if err != nil {
		return constraints, false, nil
	}
	proof, err := groth16.Prove(ccs, pk, wit)
	if err != nil {
		return constraints, false, nil
	}
	if err := groth16.Verify(proof, vk, pubWit); err != nil {
		return constraints, false, nil
	}
	return constraints, true, nil
}

// RunFullDifferentialAudit executes real Groth16 exploit generation and hardened verification
// across all 6 ZKP vulnerability classes.
func RunFullDifferentialAudit() ([]AuditFinding, error) {
	catalog := BuildVulnerabilityCatalog()
	findings := make([]AuditFinding, 0, len(catalog))

	for _, c := range catalog {
		t0 := time.Now()
		vCons, vForged, err := tryGroth16Exploit(c.VulnCircuit, c.VulnExploit)
		if err != nil {
			return nil, fmt.Errorf("%s vuln compile/setup: %w", c.ID, err)
		}
		hCons, hForged, err := tryGroth16Exploit(c.HardCircuit, c.HardExploit)
		if err != nil {
			return nil, fmt.Errorf("%s hard compile/setup: %w", c.ID, err)
		}
		blocked := !hForged
		verdict := "PASS (Exploit Confirmed on Vuln, Blocked on Hardened)"
		if !vForged || !blocked {
			verdict = "FAIL"
		}
		findings = append(findings, AuditFinding{
			ID:                  c.ID,
			Name:                c.Name,
			Severity:            c.Severity,
			Description:         c.Description,
			VulnConstraints:     vCons,
			HardConstraints:     hCons,
			ConstraintDelta:     hCons - vCons,
			ExploitForgedOnVuln: vForged,
			BlockedOnHardened:   blocked,
			AuditElapsedMs:      float64(time.Since(t0).Microseconds()) / 1000.0,
			Verdict:             verdict,
		})
	}
	return findings, nil
}
