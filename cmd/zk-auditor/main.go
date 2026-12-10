package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gonokie/dlps-zkp-bench/pkg/fuzzer"
)

func main() {
	if err := os.MkdirAll("results", 0755); err != nil {
		panic(err)
	}

	fmt.Println("Running 6-class automated BN254 Groth16 differential constraint auditor...")
	findings, err := fuzzer.RunFullDifferentialAudit()
	if err != nil {
		panic(err)
	}

	var md strings.Builder
	md.WriteString("# Automated ZKP Circuit Differential Constraint Audit Report\n\n")
	md.WriteString("| ID | Vulnerability Class | Severity | Vuln R1CS | Hardened R1CS | Exploit Forged (Vuln) | Blocked (Hardened) |\n")
	md.WriteString("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |\n")

	for _, f := range findings {
		fmt.Printf("  %-7s [%-8s] %-44s | vuln=%4d hard=%4d (+%3d) | forged=%-5v blocked=%-5v\n",
			f.ID, f.Severity, f.Name, f.VulnConstraints, f.HardConstraints, f.ConstraintDelta,
			f.ExploitForgedOnVuln, f.BlockedOnHardened)
		md.WriteString(fmt.Sprintf("| %s | %s | %s | %d | %d (+%d) | %v | %v |\n",
			f.ID, f.Name, f.Severity, f.VulnConstraints, f.HardConstraints, f.ConstraintDelta,
			f.ExploitForgedOnVuln, f.BlockedOnHardened))
	}

	jb, _ := json.MarshalIndent(findings, "", "  ")
	_ = os.WriteFile(filepath.Join("results", "fuzzer_audit_report.json"), jb, 0644)
	_ = os.WriteFile(filepath.Join("results", "fuzzer_audit_report.md"), []byte(md.String()), 0644)
	fmt.Println("Saved results/fuzzer_audit_report.json and results/fuzzer_audit_report.md.")
}
