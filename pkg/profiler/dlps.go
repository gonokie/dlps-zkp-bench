package profiler

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/gonokie/dlps-zkp-bench/pkg/ledger"
	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

func secureIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func secureFloat64() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// Convert 53 random bits into a uniform float in [0.0, 1.0)
	return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
}

// RunConfig configures one live DLPS multi-node cluster benchmark scenario.
type RunConfig struct {
	Name           string
	Backend        zk.BackendKind
	PrivacyMode    ledger.PrivacyMode
	NumValidators  int
	NumInstitutions int
	NumRealTxs     int
	TargetTPS      float64
	Concurrency    int
	LinkRTT        time.Duration
	EpochWindow    time.Duration // used in ModeHardenedShaped
	DummyRate      float64       // fraction of extra constant-shape cover txs
}

// DLPSReport summarises stage-level latencies, achieved TPS and diagnosed bottleneck.
type DLPSReport struct {
	ScenarioName     string  `json:"scenario_name"`
	Backend          string  `json:"backend"`
	PrivacyMode      string  `json:"privacy_mode"`
	NumValidators    int     `json:"num_validators"`
	Constraints      int     `json:"constraints"`
	TotalTxs         int     `json:"total_txs"`
	VerifiedTxs      int     `json:"verified_txs"`
	TargetTPS        float64 `json:"target_tps"`
	AchievedTPS      float64 `json:"achieved_tps"`
	WallTimeSec      float64 `json:"wall_time_sec"`
	AvgWireBytes     float64 `json:"avg_wire_bytes"`
	MeanWitnessMs    float64 `json:"mean_witness_ms"`
	MeanProveMs      float64 `json:"mean_prove_ms"`
	MeanQueueShapeMs float64 `json:"mean_queue_shape_ms"`
	MeanGossipMs     float64 `json:"mean_gossip_ms"`
	MeanVerifyMs     float64 `json:"mean_verify_ms"`
	MeanCommitMs     float64 `json:"mean_commit_ms"`
	MedianE2EMs      float64 `json:"median_e2e_ms"`
	P95E2EMs         float64 `json:"p95_e2e_ms"`
	BottleneckStage  string  `json:"bottleneck_stage"`
}

func pct(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	idx := int(float64(len(cp)-1) * p)
	return cp[idx]
}

func mean(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	s := 0.0
	for _, v := range vals {
		s += v
	}
	return s / float64(len(vals))
}

// RunScenario executes a full live multi-node TCP benchmark and returns the DLPS report,
// per-transaction stage metrics and captured passive network sniffer logs.
func RunScenario(cfg RunConfig) (DLPSReport, []ledger.TxStageMetrics, []ledger.SnifferObservation, error) {
	eng, err := zk.NewEngine(cfg.Backend, zk.DefaultTreeDepth, cfg.NumInstitutions)
	if err != nil {
		return DLPSReport{}, nil, nil, err
	}
	cluster, err := ledger.NewCluster(cfg.NumValidators, eng, cfg.PrivacyMode, cfg.LinkRTT)
	if err != nil {
		return DLPSReport{}, nil, nil, err
	}
	defer cluster.Shutdown()

	numDummy := int(float64(cfg.NumRealTxs) * cfg.DummyRate)
	totalTxs := cfg.NumRealTxs + numDummy

	type job struct {
		seq        int
		senderIdx  int
		recvIdx    int
		senderTier int
		valTier    int
		amount     uint64
		homeVal    int
		isDummy    bool
	}

	jobs := make([]job, 0, totalTxs)
	for i := 0; i < totalTxs; i++ {
		isDummy := i >= cfg.NumRealTxs
		// Core-periphery distribution: institutions 0..3 are Tier-1 hubs
		var sIdx, sTier int
		r := secureFloat64()
		if r < 0.50 {
			sIdx = secureIntn(4)
			sTier = 0
		} else if r < 0.82 {
			sIdx = 4 + secureIntn(6)
			sTier = 1
		} else {
			sIdx = 10 + secureIntn(cfg.NumInstitutions-10)
			sTier = 2
		}
		rIdx := secureIntn(cfg.NumInstitutions)
		for rIdx == sIdx {
			rIdx = secureIntn(cfg.NumInstitutions)
		}

		// Value tier correlated with Tier-1 institutional hub size
		var vTier int
		var amt uint64
		vr := secureFloat64()
		if sTier == 0 {
			if vr < 0.15 {
				vTier, amt = 0, uint64(25_000+secureIntn(60_000))
			} else if vr < 0.45 {
				vTier, amt = 1, uint64(120_000+secureIntn(300_000))
			} else {
				vTier, amt = 2, uint64(550_000+secureIntn(400_000))
			}
		} else {
			if vr < 0.65 {
				vTier, amt = 0, uint64(15_000+secureIntn(70_000))
			} else if vr < 0.90 {
				vTier, amt = 1, uint64(110_000+secureIntn(280_000))
			} else {
				vTier, amt = 2, uint64(520_000+secureIntn(350_000))
			}
		}
		if isDummy {
			amt = 0
		}
		// Each institution has a natural home validator (sIdx % NumValidators)
		homeVal := sIdx % cfg.NumValidators
		jobs = append(jobs, job{
			seq:        i + 1,
			senderIdx:  sIdx,
			recvIdx:    rIdx,
			senderTier: sTier,
			valTier:    vTier,
			amount:     amt,
			homeVal:    homeVal,
			isDummy:    isDummy,
		})
	}

	// Fisher-Yates shuffle with CSPRNG to interleave dummy cover txs uniformly
	for i := len(jobs) - 1; i > 0; i-- {
		k := secureIntn(i + 1)
		jobs[i], jobs[k] = jobs[k], jobs[i]
	}

	var metricsMu sync.Mutex
	allMetrics := make([]ledger.TxStageMetrics, 0, totalTxs)
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup

	startWall := time.Now()
	pace := time.Duration(float64(time.Second) / cfg.TargetTPS)

	for idx, jb := range jobs {
		j := jb
		// Pace submissions smoothly (with slightly tighter bursts for Tier-1 hubs in naive mode)
		if idx > 0 {
			time.Sleep(pace)
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			txStart := time.Now()
			txID := fmt.Sprintf("%s-%04d", cfg.Name, j.seq)
			epochID := uint64(1)
			if cfg.EpochWindow > 0 {
				epochID = uint64(time.Since(startWall)/cfg.EpochWindow) + 1
			}

			// Stage 1 & 2: Witness generation & real BN254 proving
			bundle, err := eng.ProveTransfer(j.senderIdx, j.recvIdx, j.amount, 2_000_000, epochID, uint64(j.seq), j.isDummy)
			if err != nil {
				fmt.Printf("ProveTransfer error: %v\n", err)
				return
			}

			// Stage 3: Epoch batching / constant-rate shaping wait
			queueStart := time.Now()
			if cfg.PrivacyMode == ledger.ModeHardenedShaped && cfg.EpochWindow > 0 {
				elapsed := time.Since(startWall)
				rem := cfg.EpochWindow - (elapsed % cfg.EpochWindow)
				if rem > 0 {
					time.Sleep(rem)
				}
			}
			queueMs := float64(time.Since(queueStart).Microseconds()) / 1000.0

			// Construct wire envelope
			env := &ledger.TxEnvelope{
				TxID:           txID,
				Backend:        cfg.Backend,
				PrivacyMode:    cfg.PrivacyMode,
				Nullifier:      bundle.Nullifier,
				EpochID:        epochID,
				ProofBytes:     bundle.ProofBytes,
				PublicWitBytes: bundle.PublicWitBytes,
				SentUnixNano:   time.Now().UnixNano(),
			}
			switch cfg.PrivacyMode {
			case ledger.ModePlaintext:
				env.PlainSender = j.senderIdx
				env.PlainReceiver = j.recvIdx
				env.PlainAmount = j.amount
			case ledger.ModeNaiveShielded:
				// Unpadded compliance branch metadata leaks value tier in bytes (64 / 192 / 320 B)
				padLen := 64 + j.valTier*128
				env.MetadataPad = make([]byte, padLen)
			case ledger.ModeHardenedShaped:
				// Constant-shape fixed padding (320 B for ALL tiers & dummy txs!)
				env.MetadataPad = make([]byte, 320)
			}

			// Choose entry validator:
			//   - Naive / Plaintext submits directly to institution's home validator (realistic institutional gateway -> leaks originator!)
			//   - Hardened Shaped randomizes entry validator relay across the cluster!
			entryNode := j.homeVal
			if cfg.PrivacyMode == ledger.ModeHardenedShaped {
				entryNode = secureIntn(cfg.NumValidators)
			}

			tr := cluster.RegisterTx(txID, j.homeVal, j.senderTier, j.valTier, j.isDummy)
			sendStart := time.Now()
			_, err = ledger.SubmitTx(cluster.Nodes[entryNode], env)
			if err != nil {
				fmt.Printf("SubmitTx error: %v\n", err)
				return
			}

			firstNode, firstNs, quorumNs, avgVerifyMs, votes, wireBytes, ok := cluster.WaitQuorum(tr, 10*time.Second)
			e2eMs := float64(time.Since(txStart).Microseconds()) / 1000.0
			gossipMs := 0.0
			commitMs := 0.0
			if ok && firstNs > 0 && quorumNs >= firstNs {
				gossipMs = float64(firstNs-sendStart.UnixNano()) / 1e6
				if gossipMs < 0 {
					gossipMs = 0
				}
				totalNetVerify := float64(quorumNs-firstNs) / 1e6
				commitMs = totalNetVerify - avgVerifyMs
				if commitMs < 0 {
					commitMs = 0.1
				}
			}

			m := ledger.TxStageMetrics{
				TxID:          txID,
				Backend:       string(cfg.Backend),
				PrivacyMode:   string(cfg.PrivacyMode),
				IsDummy:       j.isDummy,
				SenderIdx:     j.senderIdx,
				ReceiverIdx:   j.recvIdx,
				ValueTier:     j.valTier,
				HomeValidator: j.homeVal,
				WireBytes:     wireBytes,
				WitnessMs:     bundle.WitnessMs,
				ProveMs:       bundle.ProveMs,
				QueueShapeMs:  queueMs,
				GossipMs:      gossipMs,
				VerifyMs:      avgVerifyMs,
				CommitMs:      commitMs,
				EndToEndMs:    e2eMs,
				FirstSeenNode: firstNode,
				SubmittedAtNs: txStart.UnixNano(),
				CommittedAtNs: quorumNs,
				QuorumVotes:   votes,
				VerifiedOK:    ok,
			}
			metricsMu.Lock()
			allMetrics = append(allMetrics, m)
			metricsMu.Unlock()
		}()
	}
	wg.Wait()
	wallSec := time.Since(startWall).Seconds()

	var witV, prvV, qV, gosV, verV, comV, e2eV, wireV []float64
	verified := 0
	for _, m := range allMetrics {
		if m.VerifiedOK {
			verified++
			witV = append(witV, m.WitnessMs)
			prvV = append(prvV, m.ProveMs)
			qV = append(qV, m.QueueShapeMs)
			gosV = append(gosV, m.GossipMs)
			verV = append(verV, m.VerifyMs)
			comV = append(comV, m.CommitMs)
			e2eV = append(e2eV, m.EndToEndMs)
			wireV = append(wireV, float64(m.WireBytes))
		}
	}

	stages := map[string]float64{
		"witness":     mean(witV),
		"proving":     mean(prvV),
		"epoch_queue": mean(qV),
		"gossip":      mean(gosV),
		"verify":      mean(verV),
		"consensus":   mean(comV),
	}
	bottleneck := "consensus"
	maxVal := -1.0
	for k, v := range stages {
		if v > maxVal {
			maxVal = v
			bottleneck = k
		}
	}

	rep := DLPSReport{
		ScenarioName:     cfg.Name,
		Backend:          string(cfg.Backend),
		PrivacyMode:      string(cfg.PrivacyMode),
		NumValidators:    cfg.NumValidators,
		Constraints:      eng.Constraints,
		TotalTxs:         totalTxs,
		VerifiedTxs:      verified,
		TargetTPS:        cfg.TargetTPS,
		AchievedTPS:      float64(verified) / wallSec,
		WallTimeSec:      wallSec,
		AvgWireBytes:     mean(wireV),
		MeanWitnessMs:    stages["witness"],
		MeanProveMs:      stages["proving"],
		MeanQueueShapeMs: stages["epoch_queue"],
		MeanGossipMs:     stages["gossip"],
		MeanVerifyMs:     stages["verify"],
		MeanCommitMs:     stages["consensus"],
		MedianE2EMs:      pct(e2eV, 0.50),
		P95E2EMs:         pct(e2eV, 0.95),
		BottleneckStage:  bottleneck,
	}
	return rep, allMetrics, cluster.SnifferLogs(), nil
}
