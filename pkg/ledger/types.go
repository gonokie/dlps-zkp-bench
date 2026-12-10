package ledger

import (
	"time"

	"github.com/gonokie/dlps-zkp-bench/pkg/zk"
)

// PrivacyMode controls wire-level metadata protection in the live multi-node cluster.
type PrivacyMode string

const (
	ModePlaintext      PrivacyMode = "plaintext"
	ModeNaiveShielded  PrivacyMode = "naive_shielded"
	ModeHardenedShaped PrivacyMode = "hardened_shaped"
)

// TxEnvelope is the actual message transmitted over TCP sockets between validator nodes.
type TxEnvelope struct {
	TxID           string         `json:"tx_id"`
	Backend        zk.BackendKind `json:"backend"`
	PrivacyMode    PrivacyMode    `json:"privacy_mode"`
	Nullifier      string         `json:"nullifier"`
	EpochID        uint64         `json:"epoch_id"`
	ProofBytes     []byte         `json:"proof_bytes,omitempty"`
	PublicWitBytes []byte         `json:"public_wit_bytes,omitempty"`
	// Plaintext fields populated ONLY in ModePlaintext; empty in shielded modes.
	PlainSender    int    `json:"plain_sender,omitempty"`
	PlainReceiver  int    `json:"plain_receiver,omitempty"`
	PlainAmount    uint64 `json:"plain_amount,omitempty"`
	// Extra compliance metadata bytes (variable in naive_shielded, constant-padded in hardened_shaped)
	MetadataPad    []byte `json:"metadata_pad,omitempty"`
	HopCount       int    `json:"hop_count"`
	OriginRelayTag int    `json:"origin_relay_tag"`
	SentUnixNano   int64  `json:"sent_unix_nano"`
}

// TxStageMetrics captures the 6 ZKP-extended DLPS latency stages for a single transaction.
type TxStageMetrics struct {
	TxID           string  `json:"tx_id"`
	Backend        string  `json:"backend"`
	PrivacyMode    string  `json:"privacy_mode"`
	IsDummy        bool    `json:"is_dummy"`
	SenderIdx      int     `json:"sender_idx"`
	ReceiverIdx    int     `json:"receiver_idx"`
	ValueTier      int     `json:"value_tier"` // 0=Small, 1=Medium, 2=Large
	HomeValidator  int     `json:"home_validator"`
	WireBytes      int     `json:"wire_bytes"`
	WitnessMs      float64 `json:"witness_ms"`
	ProveMs        float64 `json:"prove_ms"`
	QueueShapeMs   float64 `json:"queue_shape_ms"`
	GossipMs       float64 `json:"gossip_ms"`
	VerifyMs       float64 `json:"verify_ms"`
	CommitMs       float64 `json:"commit_ms"`
	EndToEndMs     float64 `json:"end_to_end_ms"`
	FirstSeenNode  int     `json:"first_seen_node"`
	CommittedAtNs  int64   `json:"committed_at_ns"`
	SubmittedAtNs  int64   `json:"submitted_at_ns"`
	QuorumVotes    int     `json:"quorum_votes"`
	VerifiedOK     bool    `json:"verified_ok"`
}

// SnifferObservation records a single passive network observation of a live TCP gossip packet.
type SnifferObservation struct {
	TxID            string  `json:"tx_id"`
	ObserverNode    int     `json:"observer_node"`
	ObservedUnixNs  int64   `json:"observed_unix_ns"`
	WireBytes       int     `json:"wire_bytes"`
	VerifyMs        float64 `json:"verify_ms"`
	EpochID         uint64  `json:"epoch_id"`
	HopCount        int     `json:"hop_count"`
	// Ground-truth evaluation labels (never read by validators; used only to score offline attacks)
	TrueHomeValidator int  `json:"true_home_validator"`
	TrueSenderTier    int  `json:"true_sender_tier"` // 0=Tier-1 Hub, 1=Regional, 2=Small
	TrueValueTier     int  `json:"true_value_tier"`
	TrueIsDummy       bool `json:"true_is_dummy"`
}

// Block represents a quorum-committed block on each validator node.
type Block struct {
	Height      uint64    `json:"height"`
	Timestamp   time.Time `json:"timestamp"`
	PrevHash    string    `json:"prev_hash"`
	TxIDs       []string  `json:"tx_ids"`
	QuorumCount int       `json:"quorum_count"`
}
