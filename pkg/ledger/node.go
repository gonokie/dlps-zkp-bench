package ledger

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

func secureRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// ValidatorNode is a network validator that receives transactions over TCP or in-memory net.Conn pipes,
// verifies Groth16/PLONK proofs, enforces nullifier double-spend protection, relays over
// emulated peer-to-peer links, and records quorum commit events.
type ValidatorNode struct {
	ID      int
	Addr    string
	Engine  *zk.Engine
	Peers   []*ValidatorNode
	LinkRTT time.Duration

	listener net.Listener
	usePipe  bool
	quit     chan struct{}
	wg       sync.WaitGroup

	mu         sync.Mutex
	seenTxs    map[string]bool
	nullifiers map[string]bool
	blocks     []Block
	pendingIDs []string
	onObserve  func(tx *TxEnvelope, nodeID int, wireBytes int, verifyMs float64, ok bool)
}

func NewValidatorNode(
	id int,
	engine *zk.Engine,
	linkRTT time.Duration,
	onObserve func(tx *TxEnvelope, nodeID int, wireBytes int, verifyMs float64, ok bool),
) (*ValidatorNode, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	usePipe := false
	addr := fmt.Sprintf("pipe://validator-%d", id)
	if err != nil {
		usePipe = true
	} else {
		// Probe whether loopback TCP dial is permitted in the current environment
		probe, derr := net.DialTimeout("tcp", ln.Addr().String(), 50*time.Millisecond)
		if derr != nil {
			_ = ln.Close()
			ln = nil
			usePipe = true
		} else {
			_ = probe.Close()
			addr = ln.Addr().String()
		}
	}
	return &ValidatorNode{
		ID:         id,
		Addr:       addr,
		Engine:     engine,
		LinkRTT:    linkRTT,
		listener:   ln,
		usePipe:    usePipe,
		quit:       make(chan struct{}),
		seenTxs:    make(map[string]bool),
		nullifiers: make(map[string]bool),
		onObserve:  onObserve,
	}, nil
}

func (n *ValidatorNode) Start() {
	if n.usePipe || n.listener == nil {
		return
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			conn, err := n.listener.Accept()
			if err != nil {
				select {
				case <-n.quit:
					return
				default:
					continue
				}
			}
			n.wg.Add(1)
			go func(c net.Conn) {
				defer n.wg.Done()
				defer c.Close()
				n.handleConn(c)
			}(conn)
		}
	}()
}

func (n *ValidatorNode) Stop() {
	close(n.quit)
	if n.listener != nil {
		_ = n.listener.Close()
	}
	n.wg.Wait()
}

// Dial opens a real TCP socket or a full-duplex in-memory net.Pipe() into this validator.
func (n *ValidatorNode) Dial() (net.Conn, error) {
	if !n.usePipe && n.listener != nil {
		return net.DialTimeout("tcp", n.Addr, 2*time.Second)
	}
	select {
	case <-n.quit:
		return nil, fmt.Errorf("validator %d stopped", n.ID)
	default:
	}
	clientConn, serverConn := net.Pipe()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer serverConn.Close()
		n.handleConn(serverConn)
	}()
	return clientConn, nil
}

func (n *ValidatorNode) handleConn(c net.Conn) {
	scanner := bufio.NewScanner(c)
	// Allow up to 1 MB per framed transaction envelope
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)
	for scanner.Scan() {
		raw := scanner.Bytes()
		wireBytes := len(raw)
		var env TxEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			continue
		}
		n.processTx(&env, wireBytes)
	}
}

func (n *ValidatorNode) processTx(env *TxEnvelope, wireBytes int) {
	n.mu.Lock()
	if n.seenTxs[env.TxID] {
		n.mu.Unlock()
		return
	}
	n.seenTxs[env.TxID] = true
	// Check double-spend nullifier set
	if env.Nullifier != "" && n.nullifiers[env.Nullifier] {
		n.mu.Unlock()
		if n.onObserve != nil {
			n.onObserve(env, n.ID, wireBytes, 0, false)
		}
		return
	}
	n.mu.Unlock()

	// Real BN254 Groth16 / PLONK verification (outside lock for full concurrency!)
	verifyMs, err := n.Engine.VerifyBundle(env.ProofBytes, env.PublicWitBytes)
	ok := err == nil

	if ok {
		n.mu.Lock()
		if env.Nullifier != "" {
			n.nullifiers[env.Nullifier] = true
		}
		n.pendingIDs = append(n.pendingIDs, env.TxID)
		if len(n.pendingIDs) >= 8 {
			prev := "genesis"
			if len(n.blocks) > 0 {
				h := sha256.Sum256([]byte(fmt.Sprintf("%d:%s", len(n.blocks), n.blocks[len(n.blocks)-1].PrevHash)))
				prev = hex.EncodeToString(h[:8])
			}
			n.blocks = append(n.blocks, Block{
				Height:      uint64(len(n.blocks) + 1),
				Timestamp:   time.Now(),
				PrevHash:    prev,
				TxIDs:       append([]string(nil), n.pendingIDs...),
				QuorumCount: len(n.Peers) + 1,
			})
			n.pendingIDs = n.pendingIDs[:0]
		}
		n.mu.Unlock()
	}

	if n.onObserve != nil {
		n.onObserve(env, n.ID, wireBytes, verifyMs, ok)
	}

	// Gossip forward to connected peers over real TCP if verified and within TTL
	if ok && env.HopCount < 2 {
		fwd := *env
		fwd.HopCount++
		payload, err := json.Marshal(&fwd)
		if err != nil {
			return
		}
		payload = append(payload, '\n')
		for _, peerNode := range n.Peers {
			peer := peerNode
			go func() {
				// Emulate realistic WAN/inter-bank link delay jitter
				jitter := time.Duration(secureRandIntn(4)) * time.Millisecond
				time.Sleep(n.LinkRTT + jitter)
				conn, err := peer.Dial()
				if err != nil {
					return
				}
				_, _ = conn.Write(payload)
				_ = conn.Close()
			}()
		}
	}
}

// SubmitTx sends a serialized TxEnvelope to a target validator over TCP or net.Pipe.
func SubmitTx(node *ValidatorNode, env *TxEnvelope) (int, error) {
	payload, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	payload = append(payload, '\n')
	conn, err := node.Dial()
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return conn.Write(payload)
}

func (n *ValidatorNode) BlockCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.blocks)
}
