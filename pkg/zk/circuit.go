package zk

import (
	"bytes"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254mimc "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/test/unsafekzg"
)

const DefaultTreeDepth = 8

// MiMC computes the BN254 MiMC hash over field elements matching gnark's in-circuit MiMC.
func MiMC(inputs ...*big.Int) *big.Int {
	h := bn254mimc.NewMiMC()
	var el fr.Element
	for _, in := range inputs {
		el.SetBigInt(in)
		_, _ = h.Write(el.Marshal())
	}
	var out fr.Element
	out.SetBytes(h.Sum(nil))
	res := new(big.Int)
	out.BigInt(res)
	return res
}

// SettlementCircuit is the live shielded institutional compliance circuit executed inside
// the multi-node DLPS testbed. It enforces:
//  1. 64-bit range-checked balance conservation (Input == Pay + Change)
//  2. Per-epoch transfer cap (Pay <= EpochCap) + constant-shape dummy cover tx support
//  3. Commitment integrity & double-spend nullifier derivation
//  4. Whitelist Merkle inclusion (sender & receiver)
//  5. Sorted Sanctions Merkle non-membership (lowID < senderID < nextID)
type SettlementCircuit struct {
	InputCommitment   frontend.Variable `gnark:",public"`
	PaymentCommitment frontend.Variable `gnark:",public"`
	ChangeCommitment  frontend.Variable `gnark:",public"`
	Nullifier         frontend.Variable `gnark:",public"`
	Epoch             frontend.Variable `gnark:",public"`
	EpochCap          frontend.Variable `gnark:",public"`
	WhitelistRoot     frontend.Variable `gnark:",public"`
	SanctionsRoot     frontend.Variable `gnark:",public"`

	SenderSecretKey  frontend.Variable
	SenderID         frontend.Variable
	ReceiverID       frontend.Variable
	ReceiverPubKey   frontend.Variable
	InputBalance     frontend.Variable
	TransferAmount   frontend.Variable
	ChangeAmount     frontend.Variable
	InputRand        frontend.Variable
	PaymentRand      frontend.Variable
	ChangeRand       frontend.Variable
	IsDummy          frontend.Variable
	SenderWLPath     []frontend.Variable
	SenderWLBits     []frontend.Variable
	ReceiverWLPath   []frontend.Variable
	ReceiverWLBits   []frontend.Variable
	SenderSancLowID  frontend.Variable
	SenderSancNextID frontend.Variable
	SenderSancPath   []frontend.Variable
	SenderSancBits   []frontend.Variable
}

func NewEmptySettlementCircuit(depth int) *SettlementCircuit {
	return &SettlementCircuit{
		SenderWLPath:   make([]frontend.Variable, depth),
		SenderWLBits:   make([]frontend.Variable, depth),
		ReceiverWLPath: make([]frontend.Variable, depth),
		ReceiverWLBits: make([]frontend.Variable, depth),
		SenderSancPath: make([]frontend.Variable, depth),
		SenderSancBits: make([]frontend.Variable, depth),
	}
}

func hash2(h *mimc.MiMC, a, b frontend.Variable) frontend.Variable {
	h.Reset()
	h.Write(a, b)
	return h.Sum()
}

func hash3(h *mimc.MiMC, a, b, c frontend.Variable) frontend.Variable {
	h.Reset()
	h.Write(a, b, c)
	return h.Sum()
}

func checkMerkle(api frontend.API, h *mimc.MiMC, leaf, root frontend.Variable, path, bits []frontend.Variable) {
	curr := leaf
	for i := 0; i < len(path); i++ {
		api.AssertIsBoolean(bits[i])
		l := api.Select(bits[i], path[i], curr)
		r := api.Select(bits[i], curr, path[i])
		curr = hash2(h, l, r)
	}
	api.AssertIsEqual(curr, root)
}

func (c *SettlementCircuit) Define(api frontend.API) error {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	api.AssertIsBoolean(c.IsDummy)
	api.ToBinary(c.InputBalance, 64)
	api.ToBinary(c.TransferAmount, 64)
	api.ToBinary(c.ChangeAmount, 64)
	api.ToBinary(c.EpochCap, 64)
	api.ToBinary(c.SenderID, 64)
	api.ToBinary(c.ReceiverID, 64)

	api.AssertIsEqual(c.InputBalance, api.Add(c.TransferAmount, c.ChangeAmount))
	api.AssertIsEqual(api.Mul(c.IsDummy, c.TransferAmount), 0)
	api.ToBinary(api.Sub(c.EpochCap, c.TransferAmount), 64)

	senderPK := hash2(&h, c.SenderSecretKey, c.SenderID)
	api.AssertIsEqual(hash3(&h, senderPK, c.InputBalance, c.InputRand), c.InputCommitment)
	api.AssertIsEqual(hash3(&h, c.ReceiverPubKey, c.TransferAmount, c.PaymentRand), c.PaymentCommitment)
	api.AssertIsEqual(hash3(&h, senderPK, c.ChangeAmount, c.ChangeRand), c.ChangeCommitment)
	api.AssertIsEqual(hash3(&h, c.SenderSecretKey, c.InputRand, c.Epoch), c.Nullifier)

	checkMerkle(api, &h, c.SenderID, c.WhitelistRoot, c.SenderWLPath, c.SenderWLBits)
	checkMerkle(api, &h, c.ReceiverID, c.WhitelistRoot, c.ReceiverWLPath, c.ReceiverWLBits)

	api.ToBinary(c.SenderSancLowID, 64)
	api.ToBinary(c.SenderSancNextID, 64)
	api.ToBinary(api.Sub(api.Sub(c.SenderID, c.SenderSancLowID), 1), 64)
	api.ToBinary(api.Sub(api.Sub(c.SenderSancNextID, c.SenderID), 1), 64)
	sancLeaf := hash2(&h, c.SenderSancLowID, c.SenderSancNextID)
	checkMerkle(api, &h, sancLeaf, c.SanctionsRoot, c.SenderSancPath, c.SenderSancBits)
	return nil
}

// BackendKind identifies the active proof backend on the multi-node cluster.
type BackendKind string

const (
	BackendPlaintext BackendKind = "plaintext"
	BackendGroth16   BackendKind = "groth16"
	BackendPlonk     BackendKind = "plonk"
)

// MerkleState holds the fixed-depth whitelist and sorted sanctions trees for all cluster nodes.
type MerkleState struct {
	Depth         int
	WhitelistRoot *big.Int
	SanctionsRoot *big.Int
	wlLayers      [][]*big.Int
	sancLayers    [][]*big.Int
	sancLow       uint64
	sancNext      uint64
}

func NewMerkleState(depth, numInstitutions int) *MerkleState {
	size := 1 << depth
	wlLeaves := make([]*big.Int, size)
	for i := 0; i < size; i++ {
		if i < numInstitutions {
			// Institution IDs 1000..1000+N-1 (all strictly inside (500, 9999))
			wlLeaves[i] = big.NewInt(int64(1000 + i))
		} else {
			wlLeaves[i] = big.NewInt(0)
		}
	}
	wlLayers := buildLayers(depth, wlLeaves)

	// Sorted sanctions sentinels: 0, 500, 9999, 2^62
	sancLeaves := make([]*big.Int, size)
	sancLeaves[0] = MiMC(big.NewInt(0), big.NewInt(500))
	sancLeaves[1] = MiMC(big.NewInt(500), big.NewInt(9999))
	sancLeaves[2] = MiMC(big.NewInt(9999), new(big.Int).Lsh(big.NewInt(1), 62))
	for i := 3; i < size; i++ {
		sancLeaves[i] = big.NewInt(0)
	}
	sancLayers := buildLayers(depth, sancLeaves)

	return &MerkleState{
		Depth:         depth,
		WhitelistRoot: wlLayers[depth][0],
		SanctionsRoot: sancLayers[depth][0],
		wlLayers:      wlLayers,
		sancLayers:    sancLayers,
		sancLow:       500,
		sancNext:      9999,
	}
}

func buildLayers(depth int, leaves []*big.Int) [][]*big.Int {
	layers := make([][]*big.Int, depth+1)
	layers[0] = leaves
	for d := 0; d < depth; d++ {
		prev := layers[d]
		next := make([]*big.Int, len(prev)/2)
		for i := range next {
			next[i] = MiMC(prev[2*i], prev[2*i+1])
		}
		layers[d+1] = next
	}
	return layers
}

func extractPath(layers [][]*big.Int, depth, idx int) ([]frontend.Variable, []frontend.Variable) {
	sibs := make([]frontend.Variable, depth)
	bits := make([]frontend.Variable, depth)
	curr := idx
	for d := 0; d < depth; d++ {
		if curr%2 == 0 {
			bits[d] = 0
			sibs[d] = layers[d][curr+1]
		} else {
			bits[d] = 1
			sibs[d] = layers[d][curr-1]
		}
		curr /= 2
	}
	return sibs, bits
}

// Engine compiles and caches proving/verifying keys for Groth16 or PLONK so client workers
// and validator nodes can execute real cryptographic prove/verify operations concurrently.
type Engine struct {
	Kind        BackendKind
	Depth       int
	Constraints int
	State       *MerkleState

	ccsR1CS constraint.ConstraintSystem
	pkG     groth16.ProvingKey
	vkG     groth16.VerifyingKey

	ccsSCS constraint.ConstraintSystem
	pkP    plonk.ProvingKey
	vkP    plonk.VerifyingKey

	mu sync.RWMutex
}

func NewEngine(kind BackendKind, depth, numInstitutions int) (*Engine, error) {
	st := NewMerkleState(depth, numInstitutions)
	eng := &Engine{Kind: kind, Depth: depth, State: st}

	switch kind {
	case BackendPlaintext:
		return eng, nil
	case BackendGroth16:
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewEmptySettlementCircuit(depth))
		if err != nil {
			return nil, err
		}
		pk, vk, err := groth16.Setup(ccs)
		if err != nil {
			return nil, err
		}
		eng.ccsR1CS = ccs
		eng.pkG = pk
		eng.vkG = vk
		eng.Constraints = ccs.GetNbConstraints()
		return eng, nil
	case BackendPlonk:
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, NewEmptySettlementCircuit(depth))
		if err != nil {
			return nil, err
		}
		srs, srsLag, err := unsafekzg.NewSRS(ccs)
		if err != nil {
			return nil, err
		}
		pk, vk, err := plonk.Setup(ccs, srs, srsLag)
		if err != nil {
			return nil, err
		}
		eng.ccsSCS = ccs
		eng.pkP = pk
		eng.vkP = vk
		eng.Constraints = ccs.GetNbConstraints()
		return eng, nil
	default:
		return nil, fmt.Errorf("unsupported backend %s", kind)
	}
}

// ProofBundle carries serialized proof bytes, public witness bytes, nullifier hex and stage timings.
type ProofBundle struct {
	ProofBytes     []byte
	PublicWitBytes []byte
	Nullifier      string
	WitnessMs      float64
	ProveMs        float64
}

// ProveTransfer constructs a valid witness and real SNARK proof for an institutional transfer.
func (e *Engine) ProveTransfer(senderIdx, recvIdx int, amount, epochCap, epoch, txSeq uint64, isDummy bool) (*ProofBundle, error) {
	t0 := time.Now()
	senderID := big.NewInt(int64(1000 + senderIdx))
	recvID := big.NewInt(int64(1000 + recvIdx))
	senderSK := big.NewInt(int64(500000 + senderIdx*97))
	recvSK := big.NewInt(int64(500000 + recvIdx*97))
	senderPK := MiMC(senderSK, senderID)
	recvPK := MiMC(recvSK, recvID)

	inBal := uint64(5_000_000)
	payAmt := amount
	dummyFlag := uint64(0)
	if isDummy {
		payAmt = 0
		dummyFlag = 1
	}
	chgAmt := inBal - payAmt
	inRand := big.NewInt(int64(9000000 + txSeq*13 + 1))
	payRand := big.NewInt(int64(9000000 + txSeq*13 + 2))
	chgRand := big.NewInt(int64(9000000 + txSeq*13 + 3))
	epBig := new(big.Int).SetUint64(epoch)

	nf := MiMC(senderSK, inRand, epBig)
	if e.Kind == BackendPlaintext {
		wMs := float64(time.Since(t0).Microseconds()) / 1000.0
		return &ProofBundle{
			ProofBytes:     nil,
			PublicWitBytes: nil,
			Nullifier:      nf.Text(16),
			WitnessMs:      wMs,
			ProveMs:        0,
		}, nil
	}

	sPath, sBits := extractPath(e.State.wlLayers, e.Depth, senderIdx)
	rPath, rBits := extractPath(e.State.wlLayers, e.Depth, recvIdx)
	sancPath, sancBits := extractPath(e.State.sancLayers, e.Depth, 1) // interval (500, 9999)

	assign := &SettlementCircuit{
		InputCommitment:   MiMC(senderPK, new(big.Int).SetUint64(inBal), inRand),
		PaymentCommitment: MiMC(recvPK, new(big.Int).SetUint64(payAmt), payRand),
		ChangeCommitment:  MiMC(senderPK, new(big.Int).SetUint64(chgAmt), chgRand),
		Nullifier:         nf,
		Epoch:             epBig,
		EpochCap:          epochCap,
		WhitelistRoot:     e.State.WhitelistRoot,
		SanctionsRoot:     e.State.SanctionsRoot,
		SenderSecretKey:   senderSK,
		SenderID:          senderID,
		ReceiverID:        recvID,
		ReceiverPubKey:    recvPK,
		InputBalance:      inBal,
		TransferAmount:    payAmt,
		ChangeAmount:      chgAmt,
		InputRand:         inRand,
		PaymentRand:       payRand,
		ChangeRand:        chgRand,
		IsDummy:           dummyFlag,
		SenderWLPath:      sPath,
		SenderWLBits:      sBits,
		ReceiverWLPath:    rPath,
		ReceiverWLBits:    rBits,
		SenderSancLowID:   e.State.sancLow,
		SenderSancNextID:  e.State.sancNext,
		SenderSancPath:    sancPath,
		SenderSancBits:    sancBits,
	}

	wit, err := frontend.NewWitness(assign, ecc.BN254.ScalarField())
	if err != nil {
		return nil, err
	}
	pubWit, err := wit.Public()
	if err != nil {
		return nil, err
	}
	pubBytes, err := pubWit.MarshalBinary()
	if err != nil {
		return nil, err
	}
	witnessMs := float64(time.Since(t0).Microseconds()) / 1000.0

	tp := time.Now()
	var pBuf bytes.Buffer
	switch e.Kind {
	case BackendGroth16:
		proof, err := groth16.Prove(e.ccsR1CS, e.pkG, wit)
		if err != nil {
			return nil, err
		}
		_, _ = proof.WriteTo(&pBuf)
	case BackendPlonk:
		proof, err := plonk.Prove(e.ccsSCS, e.pkP, wit)
		if err != nil {
			return nil, err
		}
		_, _ = proof.WriteTo(&pBuf)
	}
	proveMs := float64(time.Since(tp).Microseconds()) / 1000.0

	return &ProofBundle{
		ProofBytes:     pBuf.Bytes(),
		PublicWitBytes: pubBytes,
		Nullifier:      nf.Text(16),
		WitnessMs:      witnessMs,
		ProveMs:        proveMs,
	}, nil
}

// VerifyBundle executes real BN254 Groth16 or PLONK verification on a validator node.
func (e *Engine) VerifyBundle(proofBytes, pubWitBytes []byte) (float64, error) {
	tv := time.Now()
	if e.Kind == BackendPlaintext {
		return float64(time.Since(tv).Microseconds()) / 1000.0, nil
	}
	pubWit, err := frontend.NewWitness(nil, ecc.BN254.ScalarField())
	if err != nil {
		return 0, err
	}
	if err := pubWit.UnmarshalBinary(pubWitBytes); err != nil {
		return 0, err
	}

	switch e.Kind {
	case BackendGroth16:
		proof := groth16.NewProof(ecc.BN254)
		if _, err := proof.ReadFrom(bytes.NewReader(proofBytes)); err != nil {
			return 0, err
		}
		if err := groth16.Verify(proof, e.vkG, pubWit); err != nil {
			return 0, err
		}
	case BackendPlonk:
		proof := plonk.NewProof(ecc.BN254)
		if _, err := proof.ReadFrom(bytes.NewReader(proofBytes)); err != nil {
			return 0, err
		}
		if err := plonk.Verify(proof, e.vkP, pubWit); err != nil {
			return 0, err
		}
	}
	return float64(time.Since(tv).Microseconds()) / 1000.0, nil
}
