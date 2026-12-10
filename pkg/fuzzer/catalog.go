package fuzzer

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

// --- VULN-01: Missing 64-Bit Range Check (BN254 Field Wrap-Around Inflation) ---

type Vuln01FieldWrap struct {
	InCommit  frontend.Variable `gnark:",public"`
	PayCommit frontend.Variable `gnark:",public"`
	ChgCommit frontend.Variable `gnark:",public"`
	PK, InBal, Pay, Chg, R1, R2, R3 frontend.Variable
}

func (c *Vuln01FieldWrap) Define(api frontend.API) error {
	h, _ := mimc.NewMiMC(api)
	api.AssertIsEqual(c.InBal, api.Add(c.Pay, c.Chg))
	h.Reset(); h.Write(c.PK, c.InBal, c.R1); api.AssertIsEqual(h.Sum(), c.InCommit)
	h.Reset(); h.Write(c.PK, c.Pay, c.R2); api.AssertIsEqual(h.Sum(), c.PayCommit)
	h.Reset(); h.Write(c.PK, c.Chg, c.R3); api.AssertIsEqual(h.Sum(), c.ChgCommit)
	return nil
}

type Hard01FieldWrap struct{ Vuln01FieldWrap }

func (c *Hard01FieldWrap) Define(api frontend.API) error {
	api.ToBinary(c.InBal, 64)
	api.ToBinary(c.Pay, 64)
	api.ToBinary(c.Chg, 64)
	return c.Vuln01FieldWrap.Define(api)
}

// --- VULN-02: Missing Booleanity Check on Merkle Selector Bit ---

type Vuln02NonBinaryBit struct {
	Root frontend.Variable `gnark:",public"`
	Leaf, Sibling, Bit frontend.Variable
}

func (c *Vuln02NonBinaryBit) Define(api frontend.API) error {
	h, _ := mimc.NewMiMC(api)
	// BUG: linear mux without api.AssertIsBoolean(c.Bit)!
	oneMinusB := api.Sub(1, c.Bit)
	left := api.Add(api.Mul(c.Bit, c.Sibling), api.Mul(oneMinusB, c.Leaf))
	right := api.Add(api.Mul(c.Bit, c.Leaf), api.Mul(oneMinusB, c.Sibling))
	h.Reset(); h.Write(left, right)
	api.AssertIsEqual(h.Sum(), c.Root)
	return nil
}

type Hard02NonBinaryBit struct{ Vuln02NonBinaryBit }

func (c *Hard02NonBinaryBit) Define(api frontend.API) error {
	api.AssertIsBoolean(c.Bit)
	return c.Vuln02NonBinaryBit.Define(api)
}

// --- VULN-03: Unbound Nullifier Secret Key (Replay / Nullifier Malleability) ---

type Vuln03UnboundNullifier struct {
	Commitment frontend.Variable `gnark:",public"`
	Nullifier  frontend.Variable `gnark:",public"`
	SecretKey, Amount, Rand, FakeNullifierSalt frontend.Variable
}

func (c *Vuln03UnboundNullifier) Define(api frontend.API) error {
	h, _ := mimc.NewMiMC(api)
	h.Reset(); h.Write(c.SecretKey, c.Amount, c.Rand)
	api.AssertIsEqual(h.Sum(), c.Commitment)
	// BUG: Nullifier hashed with unconstrained FakeNullifierSalt instead of committed Rand!
	h.Reset(); h.Write(c.SecretKey, c.FakeNullifierSalt)
	api.AssertIsEqual(h.Sum(), c.Nullifier)
	return nil
}

type Hard03UnboundNullifier struct{ Vuln03UnboundNullifier }

func (c *Hard03UnboundNullifier) Define(api frontend.API) error {
	api.AssertIsEqual(c.FakeNullifierSalt, c.Rand)
	return c.Vuln03UnboundNullifier.Define(api)
}

// --- VULN-04: Off-By-One Non-Strict Sanctions Inequality (Sanctioned Entity Passes!) ---

type Vuln04SanctionsOffByOne struct {
	LowID  frontend.Variable `gnark:",public"`
	NextID frontend.Variable `gnark:",public"`
	EntityID frontend.Variable
}

func (c *Vuln04SanctionsOffByOne) Define(api frontend.API) error {
	// BUG: Uses non-strict (EntityID - LowID >= 0), letting sanctioned entity EntityID == LowID pass!
	api.ToBinary(api.Sub(c.EntityID, c.LowID), 64)
	api.ToBinary(api.Sub(c.NextID, c.EntityID), 64)
	return nil
}

type Hard04SanctionsOffByOne struct{ Vuln04SanctionsOffByOne }

func (c *Hard04SanctionsOffByOne) Define(api frontend.API) error {
	api.ToBinary(api.Sub(api.Sub(c.EntityID, c.LowID), 1), 64)
	api.ToBinary(api.Sub(api.Sub(c.NextID, c.EntityID), 1), 64)
	return nil
}

// --- VULN-05: Unconstrained Dummy Cover Flag (Cover Tx Carries Hidden Value) ---

type Vuln05UnconstrainedDummy struct {
	EpochCap frontend.Variable `gnark:",public"`
	IsDummy, Amount frontend.Variable
}

func (c *Vuln05UnconstrainedDummy) Define(api frontend.API) error {
	api.AssertIsBoolean(c.IsDummy)
	api.ToBinary(c.Amount, 64)
	// BUG: When IsDummy==1, skips cap check without enforcing Amount == 0!
	effectiveAmt := api.Select(c.IsDummy, 0, c.Amount)
	api.ToBinary(api.Sub(c.EpochCap, effectiveAmt), 64)
	return nil
}

type Hard05UnconstrainedDummy struct{ Vuln05UnconstrainedDummy }

func (c *Hard05UnconstrainedDummy) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.IsDummy, c.Amount), 0)
	return c.Vuln05UnconstrainedDummy.Define(api)
}

// --- VULN-06: Detached Supervisory Audit Ciphertext Binding (Supervisor Deception) ---

type Vuln06AuditDetached struct {
	PayCommit     frontend.Variable `gnark:",public"`
	AuditCtAmount frontend.Variable `gnark:",public"`
	AuditMask     frontend.Variable `gnark:",public"`
	PK, RealAmount, ReportedAmount, Rand frontend.Variable
}

func (c *Vuln06AuditDetached) Define(api frontend.API) error {
	h, _ := mimc.NewMiMC(api)
	api.ToBinary(c.RealAmount, 64)
	h.Reset(); h.Write(c.PK, c.RealAmount, c.Rand)
	api.AssertIsEqual(h.Sum(), c.PayCommit)
	// BUG: Encrypts unconstrained ReportedAmount instead of RealAmount!
	api.AssertIsEqual(api.Add(c.ReportedAmount, c.AuditMask), c.AuditCtAmount)
	return nil
}

type Hard06AuditDetached struct{ Vuln06AuditDetached }

func (c *Hard06AuditDetached) Define(api frontend.API) error {
	api.AssertIsEqual(c.ReportedAmount, c.RealAmount)
	return c.Vuln06AuditDetached.Define(api)
}

// AuditCase pairs a vulnerable circuit, its hardened counterpart and a malicious exploit witness.
type AuditCase struct {
	ID              string
	Name            string
	Severity        string
	Description     string
	VulnCircuit     frontend.Circuit
	HardCircuit     frontend.Circuit
	VulnExploit     frontend.Circuit
	HardExploit     frontend.Circuit
}

// BuildVulnerabilityCatalog constructs all 6 real-world ZKP vulnerability audit cases.
func BuildVulnerabilityCatalog() []AuditCase {
	p := ecc.BN254.ScalarField()

	// Case 1: Field Wrap-Around Inflation (100 balance -> 1,000,000 spend)
	pk1 := big.NewInt(1001)
	inBal := big.NewInt(100)
	forgedPay := big.NewInt(1_000_000)
	wrappedChg := new(big.Int).Sub(p, big.NewInt(999_900))
	r1, r2, r3 := big.NewInt(11), big.NewInt(22), big.NewInt(33)
	v1 := Vuln01FieldWrap{
		InCommit:  zk.MiMC(pk1, inBal, r1),
		PayCommit: zk.MiMC(pk1, forgedPay, r2),
		ChgCommit: zk.MiMC(pk1, wrappedChg, r3),
		PK: pk1, InBal: inBal, Pay: forgedPay, Chg: wrappedChg, R1: r1, R2: r2, R3: r3,
	}

	// Case 2: Non-Binary Merkle Selector Bit (b = 2 creates synthetic forged left/right inputs matching real root)
	realLeft := big.NewInt(100)
	realRight := big.NewInt(200)
	realRoot := zk.MiMC(realLeft, realRight)
	// Solve: 2*sib - leaf = 100 and 2*leaf - sib = 200  =>  3*leaf = 500 mod p
	inv3 := new(big.Int).ModInverse(big.NewInt(3), p)
	forgedLeaf := new(big.Int).Mul(big.NewInt(500), inv3)
	forgedLeaf.Mod(forgedLeaf, p)
	forgedSib := new(big.Int).Sub(new(big.Int).Mul(big.NewInt(2), forgedLeaf), big.NewInt(200))
	forgedSib.Mod(forgedSib, p)
	v2 := Vuln02NonBinaryBit{Root: realRoot, Leaf: forgedLeaf, Sibling: forgedSib, Bit: big.NewInt(2)}

	// Case 3: Replayable Nullifier (different FakeNullifierSalt produces second valid nullifier for same commitment)
	sk3, amt3, rand3 := big.NewInt(777), big.NewInt(50000), big.NewInt(9001)
	fakeSalt := big.NewInt(9002)
	v3 := Vuln03UnboundNullifier{
		Commitment: zk.MiMC(sk3, amt3, rand3),
		Nullifier:  zk.MiMC(sk3, fakeSalt),
		SecretKey: sk3, Amount: amt3, Rand: rand3, FakeNullifierSalt: fakeSalt,
	}

	// Case 4: Off-By-One Sanctions Check (sanctioned entity 500 passes interval [500, 9999])
	v4 := Vuln04SanctionsOffByOne{LowID: big.NewInt(500), NextID: big.NewInt(9999), EntityID: big.NewInt(500)}

	// Case 5: Unconstrained Dummy Cover Tx (carries 9,000,000 while bypassing 500,000 cap as IsDummy=1)
	v5 := Vuln05UnconstrainedDummy{EpochCap: big.NewInt(500_000), IsDummy: big.NewInt(1), Amount: big.NewInt(9_000_000)}

	// Case 6: Detached Audit Ciphertext (real spend 950,000, reports 100 to supervisory authority)
	realAmt6 := big.NewInt(950_000)
	fakeReport6 := big.NewInt(100)
	mask6 := big.NewInt(123456789)
	ct6 := new(big.Int).Add(fakeReport6, mask6)
	v6 := Vuln06AuditDetached{
		PayCommit:     zk.MiMC(pk1, realAmt6, r1),
		AuditCtAmount: ct6,
		AuditMask:     mask6,
		PK: pk1, RealAmount: realAmt6, ReportedAmount: fakeReport6, Rand: r1,
	}

	return []AuditCase{
		{
			ID: "VULN-01", Name: "BN254 Field Wrap-Around Inflation", Severity: "CRITICAL",
			Description: "Missing 64-bit range checks allow spending 1,000,000 from a 100 balance via Change = p - 999,900.",
			VulnCircuit: &Vuln01FieldWrap{}, HardCircuit: &Hard01FieldWrap{},
			VulnExploit: &v1, HardExploit: &Hard01FieldWrap{Vuln01FieldWrap: v1},
		},
		{
			ID: "VULN-02", Name: "Non-Binary Merkle Path Selector Forgery", Severity: "HIGH",
			Description: "Linear mux without AssertIsBoolean allows b=2 to forge algebraic leaf/sibling preimages for a valid root.",
			VulnCircuit: &Vuln02NonBinaryBit{}, HardCircuit: &Hard02NonBinaryBit{},
			VulnExploit: &v2, HardExploit: &Hard02NonBinaryBit{Vuln02NonBinaryBit: v2},
		},
		{
			ID: "VULN-03", Name: "Unbound Nullifier Salt (Double-Spend Replay)", Severity: "CRITICAL",
			Description: "Decoupling nullifier randomness from the committed note allows minting unbounded fresh nullifiers.",
			VulnCircuit: &Vuln03UnboundNullifier{}, HardCircuit: &Hard03UnboundNullifier{},
			VulnExploit: &v3, HardExploit: &Hard03UnboundNullifier{Vuln03UnboundNullifier: v3},
		},
		{
			ID: "VULN-04", Name: "Sanctions Non-Membership Off-By-One", Severity: "HIGH",
			Description: "Non-strict inequality (id >= lowID) allows a sanctioned boundary ID (500) to pass compliance.",
			VulnCircuit: &Vuln04SanctionsOffByOne{}, HardCircuit: &Hard04SanctionsOffByOne{},
			VulnExploit: &v4, HardExploit: &Hard04SanctionsOffByOne{Vuln04SanctionsOffByOne: v4},
		},
		{
			ID: "VULN-05", Name: "Unconstrained Dummy Cover Flag Cap Bypass", Severity: "HIGH",
			Description: "Dummy cover tx skips per-epoch cap enforcement without asserting TransferAmount == 0.",
			VulnCircuit: &Vuln05UnconstrainedDummy{}, HardCircuit: &Hard05UnconstrainedDummy{},
			VulnExploit: &v5, HardExploit: &Hard05UnconstrainedDummy{Vuln05UnconstrainedDummy: v5},
		},
		{
			ID: "VULN-06", Name: "Detached Supervisory Audit Payload Binding", Severity: "CRITICAL",
			Description: "Audit ciphertext encrypts an unconstrained witness (100) while committing real spend (950,000).",
			VulnCircuit: &Vuln06AuditDetached{}, HardCircuit: &Hard06AuditDetached{},
			VulnExploit: &v6, HardExploit: &Hard06AuditDetached{Vuln06AuditDetached: v6},
		},
	}
}
