package ledger

import (
	"fmt"
	"sync"
	"time"

	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

// txTracker collects real-time quorum votes and stage timestamps across all cluster nodes.
type txTracker struct {
	mu             sync.Mutex
	firstSeenNode  int
	firstSeenAtNs  int64
	quorumVotes    int
	verifySumMs    float64
	wireBytes      int
	quorumReached  bool
	quorumAtNs     int64
	doneCh         chan struct{}
	groundHome     int
	groundSdrTier  int
	groundValTier  int
	groundIsDummy  bool
}

// Cluster orchestrates a live multi-node TCP validator network with an attached passive sniffer.
type Cluster struct {
	Nodes       []*ValidatorNode
	Engine      *zk.Engine
	QuorumSize  int
	PrivacyMode PrivacyMode

	mu       sync.Mutex
	trackers map[string]*txTracker
	sniffer  []SnifferObservation
}

func NewCluster(numNodes int, engine *zk.Engine, mode PrivacyMode, linkRTT time.Duration) (*Cluster, error) {
	if numNodes < 4 {
		return nil, fmt.Errorf("BFT cluster requires at least 4 nodes, got %d", numNodes)
	}
	quorum := (2*numNodes)/3 + 1
	c := &Cluster{
		Nodes:       make([]*ValidatorNode, numNodes),
		Engine:      engine,
		QuorumSize:  quorum,
		PrivacyMode: mode,
		trackers:    make(map[string]*txTracker),
	}

	for i := 0; i < numNodes; i++ {
		node, err := NewValidatorNode(i, engine, linkRTT, c.handleObservation)
		if err != nil {
			c.Shutdown()
			return nil, err
		}
		c.Nodes[i] = node
	}

	// Wire full-mesh / dense gossip peer links
	for i := 0; i < numNodes; i++ {
		peers := make([]*ValidatorNode, 0, numNodes-1)
		for j := 0; j < numNodes; j++ {
			if i != j {
				peers = append(peers, c.Nodes[j])
			}
		}
		c.Nodes[i].Peers = peers
		c.Nodes[i].Start()
	}
	return c, nil
}

func (c *Cluster) Shutdown() {
	for _, n := range c.Nodes {
		if n != nil {
			n.Stop()
		}
	}
}

func (c *Cluster) RegisterTx(txID string, homeVal, senderTier, valTier int, isDummy bool) *txTracker {
	tr := &txTracker{
		firstSeenNode: -1,
		doneCh:        make(chan struct{}),
		groundHome:    homeVal,
		groundSdrTier: senderTier,
		groundValTier: valTier,
		groundIsDummy: isDummy,
	}
	c.mu.Lock()
	c.trackers[txID] = tr
	c.mu.Unlock()
	return tr
}

func (c *Cluster) handleObservation(env *TxEnvelope, nodeID int, wireBytes int, verifyMs float64, ok bool) {
	nowNs := time.Now().UnixNano()
	c.mu.Lock()
	tr, exists := c.trackers[env.TxID]
	c.mu.Unlock()
	if !exists {
		return
	}

	// Record live sniffer packet observation
	obs := SnifferObservation{
		TxID:              env.TxID,
		ObserverNode:      nodeID,
		ObservedUnixNs:    nowNs,
		WireBytes:         wireBytes,
		VerifyMs:          verifyMs,
		EpochID:           env.EpochID,
		HopCount:          env.HopCount,
		TrueHomeValidator: tr.groundHome,
		TrueSenderTier:    tr.groundSdrTier,
		TrueValueTier:     tr.groundValTier,
		TrueIsDummy:       tr.groundIsDummy,
	}
	c.mu.Lock()
	c.sniffer = append(c.sniffer, obs)
	c.mu.Unlock()

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.firstSeenNode == -1 {
		tr.firstSeenNode = nodeID
		tr.firstSeenAtNs = nowNs
		tr.wireBytes = wireBytes
	}
	if ok {
		tr.quorumVotes++
		tr.verifySumMs += verifyMs
		if !tr.quorumReached && tr.quorumVotes >= c.QuorumSize {
			tr.quorumReached = true
			tr.quorumAtNs = nowNs
			close(tr.doneCh)
		}
	}
}

// WaitQuorum blocks until a transaction achieves BFT quorum verification across validators.
func (c *Cluster) WaitQuorum(tr *txTracker, timeout time.Duration) (firstNode int, firstNs int64, quorumNs int64, avgVerifyMs float64, votes int, wireBytes int, ok bool) {
	select {
	case <-tr.doneCh:
	case <-time.After(timeout):
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	avgV := 0.0
	if tr.quorumVotes > 0 {
		avgV = tr.verifySumMs / float64(tr.quorumVotes)
	}
	return tr.firstSeenNode, tr.firstSeenAtNs, tr.quorumAtNs, avgV, tr.quorumVotes, tr.wireBytes, tr.quorumReached
}

func (c *Cluster) SnifferLogs() []SnifferObservation {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]SnifferObservation, len(c.sniffer))
	copy(out, c.sniffer)
	return out
}
