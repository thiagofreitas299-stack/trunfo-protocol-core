package peering

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/jcs"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
)

var (
	ErrUnknownPeer      = errors.New("peering: peer public key not registered")
	ErrInvalidSignature = errors.New("peering: peer anchor signature invalid")
	ErrInvalidSTH       = errors.New("peering: peer STH signature invalid")
)

// ProviderTally is an anonymized aggregate summary submitted by an external fork peer.
type ProviderTally struct {
	ProviderID   string `json:"provider_id"`
	Total        int64  `json:"total"`
	Successes    int64  `json:"successes"`
	SumLatencyMs int64  `json:"sum_latency_ms"`
	SumCostCents int64  `json:"sum_cost_cents"`
}

// AnchorPayload is the canonical body signed by a fork peer when anchoring to the global root.
type AnchorPayload struct {
	PeerID      string                `json:"peer_id"`
	OrgID       string                `json:"org_id"`
	LocalSTH    merkle.SignedTreeHead `json:"local_sth"`
	Tallies     []ProviderTally       `json:"tallies"`
	SubmittedAt string                `json:"submitted_at"`
}

// AnchorRequest is sent by external Apache-2.0 forks to POST /v1/peering/anchor.
type AnchorRequest struct {
	Payload       AnchorPayload `json:"payload"`
	PeerPublicKey string        `json:"peer_public_key"` // hex-encoded Ed25519 pubkey for open peering
	Signature     string        `json:"signature"`
}

// GlobalWitnessReceipt is returned to the fork peer, proving its local STH is anchored in the global log
// and granting access to the higher-precision Global Reputation Snapshot (error shrinks as 1/sqrt(n)).
type GlobalWitnessReceipt struct {
	PeerID             string                   `json:"peer_id"`
	GlobalMerkleIndex  int                      `json:"global_merkle_index"`
	GlobalInclusion    merkle.InclusionProof    `json:"global_inclusion"`
	GlobalSTH          merkle.SignedTreeHead    `json:"global_sth"`
	WitnessSignature   string                   `json:"witness_signature"`
	GlobalReputation   reputation.EpochSnapshot `json:"global_reputation"`
	AnchoredAt         string                   `json:"anchored_at"`
}

// Coordinator implements Cross-Witness Peering (the Fork-Positive mechanism).
type Coordinator struct {
	mu            sync.RWMutex
	globalLog     *merkle.Log
	globalRep     *reputation.Engine
	witnessPriv   ed25519.PrivateKey
	witnessPub    ed25519.PublicKey
	allowOpenPeer bool
	registered    map[string]ed25519.PublicKey
	anchorCount   int64
}

func NewCoordinator(globalLog *merkle.Log, globalRep *reputation.Engine, witnessPriv ed25519.PrivateKey, allowOpenPeer bool) *Coordinator {
	return &Coordinator{
		globalLog:     globalLog,
		globalRep:     globalRep,
		witnessPriv:   witnessPriv,
		witnessPub:    witnessPriv.Public().(ed25519.PublicKey),
		allowOpenPeer: allowOpenPeer,
		registered:    make(map[string]ed25519.PublicKey),
	}
}

func (c *Coordinator) WitnessPublicKey() ed25519.PublicKey {
	return c.witnessPub
}

func (c *Coordinator) RegisterPeer(peerID string, pub ed25519.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.registered[peerID] = pub
}

func (c *Coordinator) AnchorCount() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.anchorCount
}

// SignAnchorRequest signs a peer's anchor request using its Ed25519 private key.
func SignAnchorRequest(payload AnchorPayload, peerPriv ed25519.PrivateKey) (AnchorRequest, error) {
	canon, err := jcs.Canonicalize(payload)
	if err != nil {
		return AnchorRequest{}, err
	}
	pub := peerPriv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(peerPriv, canon)
	return AnchorRequest{
		Payload:       payload,
		PeerPublicKey: hex.EncodeToString(pub),
		Signature:     hex.EncodeToString(sig),
	}, nil
}

// ProcessAnchor verifies the fork peer's STH and signature, anchors it in Tree 1,
// ingests its anonymized tallies into Tree 2 (strengthening global n), and returns a GlobalWitnessReceipt.
func (c *Coordinator) ProcessAnchor(req AnchorRequest, enforceKAnonymity bool) (GlobalWitnessReceipt, error) {
	peerPub, err := c.resolvePeerKey(req)
	if err != nil {
		return GlobalWitnessReceipt{}, err
	}

	// 1. Verify peer request Ed25519 signature over canonical JCS payload
	canonReq, err := jcs.Canonicalize(req.Payload)
	if err != nil {
		return GlobalWitnessReceipt{}, err
	}
	sigBytes, err := hex.DecodeString(req.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize || !ed25519.Verify(peerPub, canonReq, sigBytes) {
		return GlobalWitnessReceipt{}, ErrInvalidSignature
	}

	// 2. Verify the peer's own local STH Ed25519 signature
	if err := merkle.VerifySTH(req.Payload.LocalSTH, peerPub); err != nil {
		return GlobalWitnessReceipt{}, fmt.Errorf("%w: %v", ErrInvalidSTH, err)
	}

	// 3. Anchor peer STH into Global Tree 1 (SCITT Append-Only Log)
	entry, err := c.globalLog.Append("peer_anchor", canonReq)
	if err != nil {
		return GlobalWitnessReceipt{}, err
	}
	incl, err := c.globalLog.InclusionProof(entry.Index)
	if err != nil {
		return GlobalWitnessReceipt{}, err
	}
	globalSTH, err := c.globalLog.SignedTreeHead()
	if err != nil {
		return GlobalWitnessReceipt{}, err
	}

	// 4. Feed verified anonymized tallies into Global Tree 2 (reputation precision improves by 1/sqrt(n))
	for _, t := range req.Payload.Tallies {
		c.globalRep.RecordBatch(t.ProviderID, req.Payload.OrgID, req.Payload.PeerID, t.Total, t.Successes, t.SumLatencyMs, t.SumCostCents)
	}
	snap, err := c.globalRep.Snapshot(enforceKAnonymity)
	if err != nil {
		return GlobalWitnessReceipt{}, err
	}

	c.mu.Lock()
	c.anchorCount++
	c.mu.Unlock()

	anchoredAt := time.Now().UTC().Format(time.RFC3339Nano)
	witnessBody, err := jcs.Canonicalize(map[string]any{
		"peer_id":             req.Payload.PeerID,
		"peer_sth_root":       req.Payload.LocalSTH.Payload.RootHash,
		"global_merkle_index": entry.Index,
		"global_sth_root":     globalSTH.Payload.RootHash,
		"sum_merkle_root":     snap.SumMerkleRoot,
		"anchored_at":         anchoredAt,
	})
	if err != nil {
		return GlobalWitnessReceipt{}, err
	}
	wSig := ed25519.Sign(c.witnessPriv, witnessBody)

	return GlobalWitnessReceipt{
		PeerID:            req.Payload.PeerID,
		GlobalMerkleIndex: entry.Index,
		GlobalInclusion:   incl,
		GlobalSTH:         globalSTH,
		WitnessSignature:  hex.EncodeToString(wSig),
		GlobalReputation:  snap,
		AnchoredAt:        anchoredAt,
	}, nil
}

func (c *Coordinator) resolvePeerKey(req AnchorRequest) (ed25519.PublicKey, error) {
	c.mu.RLock()
	reg, ok := c.registered[req.Payload.PeerID]
	allowOpen := c.allowOpenPeer
	c.mu.RUnlock()
	if ok {
		return reg, nil
	}
	if !allowOpen || req.PeerPublicKey == "" {
		return nil, ErrUnknownPeer
	}
	raw, err := hex.DecodeString(req.PeerPublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrUnknownPeer
	}
	pub := ed25519.PublicKey(raw)
	c.RegisterPeer(req.Payload.PeerID, pub)
	return pub, nil
}
