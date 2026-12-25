package merkle

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"
)

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func TestInclusionConsistencyRevocationAndWitnessQuorum(t *testing.T) {
	pub, priv := genKey(t)
	log := NewLog("trunfo-global-log-v1", priv)

	for i := 0; i < 9; i++ {
		if _, err := log.Append("receipt", []byte(fmt.Sprintf("receipt-%d", i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	// Verify inclusion proofs for every single leaf
	for i := 0; i < 9; i++ {
		proof, err := log.InclusionProof(i)
		if err != nil {
			t.Fatalf("InclusionProof(%d): %v", i, err)
		}
		if err := VerifyInclusionProof(proof); err != nil {
			t.Fatalf("VerifyInclusionProof(%d) failed: %v", i, err)
		}
	}

	// Append revocation (append-only, history preserved)
	if _, err := log.AppendRevocation("rcpt-003", "key_rotation_test", "chief-auditor"); err != nil {
		t.Fatalf("AppendRevocation: %v", err)
	}
	if revoked, _ := log.IsRevoked("rcpt-003"); !revoked {
		t.Fatalf("expected rcpt-003 to be marked revoked")
	}

	// Verify consistency proofs across all pairs (first < second <= 10)
	for first := 1; first <= 10; first++ {
		for second := first; second <= 10; second++ {
			cp, err := log.ConsistencyProof(first, second)
			if err != nil {
				t.Fatalf("ConsistencyProof(%d,%d): %v", first, second, err)
			}
			if err := VerifyConsistencyProof(cp); err != nil {
				t.Fatalf("VerifyConsistencyProof(%d,%d) failed: %v", first, second, err)
			}
		}
	}

	// Witness quorum 2-of-3
	sth, err := log.SignedTreeHead()
	if err != nil {
		t.Fatalf("SignedTreeHead: %v", err)
	}
	if err := VerifySTH(sth, pub); err != nil {
		t.Fatalf("VerifySTH: %v", err)
	}
	w1Pub, w1Priv := genKey(t)
	w2Pub, w2Priv := genKey(t)
	w3Pub, _ := genKey(t)
	trusted := map[string]ed25519.PublicKey{"w1": w1Pub, "w2": w2Pub, "w3": w3Pub}

	if err := CosignSTH(&sth, "w1", w1Priv); err != nil {
		t.Fatalf("CosignSTH w1: %v", err)
	}
	if err := VerifyWitnessQuorum(sth, trusted, 2); err == nil {
		t.Fatalf("expected quorum error with only 1 witness")
	}
	if err := CosignSTH(&sth, "w2", w2Priv); err != nil {
		t.Fatalf("CosignSTH w2: %v", err)
	}
	if err := VerifyWitnessQuorum(sth, trusted, 2); err != nil {
		t.Fatalf("expected 2-of-3 quorum pass, got: %v", err)
	}
}
