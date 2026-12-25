package peering

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
)

func TestForkPositiveCrossWitnessPeering(t *testing.T) {
	_, globalLogPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, witnessPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, peerPriv, _ := ed25519.GenerateKey(rand.Reader)

	globalLog := merkle.NewLog("trunfo-global", globalLogPriv)
	globalRep := reputation.NewEngine(1)
	coord := NewCoordinator(globalLog, globalRep, witnessPriv, true)

	// External Apache-2.0 fork runs its own local log
	peerLog := merkle.NewLog("peer-bigtech-fork", peerPriv)
	if _, err := peerLog.Append("receipt", []byte("local-receipt-1")); err != nil {
		t.Fatalf("peerLog.Append: %v", err)
	}
	peerSTH, err := peerLog.SignedTreeHead()
	if err != nil {
		t.Fatalf("peerLog.SignedTreeHead: %v", err)
	}

	req, err := SignAnchorRequest(AnchorPayload{
		PeerID:   "peer-bigtech-fork",
		OrgID:    "bigtech-org-01",
		LocalSTH: peerSTH,
		Tallies: []ProviderTally{
			{ProviderID: "prov-alpha", Total: 200, Successes: 194, SumLatencyMs: 18000, SumCostCents: 2000},
		},
		SubmittedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, peerPriv)
	if err != nil {
		t.Fatalf("SignAnchorRequest: %v", err)
	}

	wRcpt, err := coord.ProcessAnchor(req, false)
	if err != nil {
		t.Fatalf("ProcessAnchor: %v", err)
	}
	if err := merkle.VerifyInclusionProof(wRcpt.GlobalInclusion); err != nil {
		t.Fatalf("GlobalInclusion verify failed: %v", err)
	}
	if wRcpt.GlobalReputation.GlobalTotalN != 200 {
		t.Fatalf("expected global N=200 after fork anchor, got %d", wRcpt.GlobalReputation.GlobalTotalN)
	}
}
