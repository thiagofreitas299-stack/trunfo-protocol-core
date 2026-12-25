package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
)

func TestBilateralReceiptAndOfflineEvidenceBundle(t *testing.T) {
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	pPub, pPriv, _ := ed25519.GenerateKey(rand.Reader)
	lPub, lPriv, _ := ed25519.GenerateKey(rand.Reader)

	now := time.Now().UTC().Format(time.RFC3339)
	stmt := NewStatement(
		"rcpt-001", "task-100", "demo-tenant", "local-dev",
		"agent-chief", "provider-mcp-alpha",
		DigestHex([]byte(`{"input":"check cabin status"}`)),
		DigestHex([]byte(`{"type":"object","required":["status"]}`)),
		Milestones{
			Authorized: &AuthorizedMilestone{Status: "authorized", At: now, ActorID: "demo-operator", AuthMethod: "passkey"},
			Dispatched: &DispatchedMilestone{Status: "dispatched", At: now, WorkerID: "worker-1", ExecutionMode: "dry_run"},
			Confirmed:  &ConfirmedMilestone{Status: "simulated", At: now, Outcome: "success", Simulated: true, LatencyMs: 42, CostCents: 12, EvalPassed: true, ResultSHA256: DigestHex([]byte("ok"))},
		},
	)

	rcpt, canon, err := SignBilateral(stmt, "agent-key-1", aPriv, "provider-key-1", pPriv)
	if err != nil {
		t.Fatalf("SignBilateral: %v", err)
	}

	log := merkle.NewLog("trunfo-test-log", lPriv)
	entry, err := log.Append("receipt", canon)
	if err != nil {
		t.Fatalf("log.Append: %v", err)
	}
	proof, err := log.InclusionProof(entry.Index)
	if err != nil {
		t.Fatalf("InclusionProof: %v", err)
	}
	sth, err := log.SignedTreeHead()
	if err != nil {
		t.Fatalf("SignedTreeHead: %v", err)
	}

	bundle := EvidenceBundle{
		Receipt:        rcpt,
		InclusionProof: &proof,
		STH:            &sth,
		ExportedAt:     now,
	}
	trusted := map[string]ed25519.PublicKey{
		"agent-key-1":    aPub,
		"provider-key-1": pPub,
	}
	if err := VerifyOffline(bundle, trusted, lPub); err != nil {
		t.Fatalf("VerifyOffline failed: %v", err)
	}

	// Tampering with cost must fail offline verification
	bundle.Receipt.Statement.Milestones.Confirmed.CostCents = 99999
	if err := VerifyOffline(bundle, trusted, lPub); err == nil {
		t.Fatalf("expected VerifyOffline to reject tampered statement")
	}
}
