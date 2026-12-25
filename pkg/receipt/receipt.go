package receipt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/jcs"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
)

const ProfileSCITTCOSE = "scitt-cose-ed25519-jcs-v1"

var (
	ErrMissingSignature  = errors.New("receipt: missing bilateral Ed25519 signature")
	ErrInvalidSignature  = errors.New("receipt: Ed25519 signature verification failed")
	ErrMissingTrustedKey = errors.New("receipt: trusted public key not found")
	ErrDigestMismatch    = errors.New("receipt: statement digest mismatch")
)

type COSEProtectedHeader struct {
	Alg   string `json:"alg"`
	AlgID int    `json:"alg_id"` // -8 for EdDSA (RFC 8152)
	KID   string `json:"kid"`
	Cty   string `json:"cty"`
	VDS   string `json:"vds"` // RFC9162_SHA256
}

type AuthorizedMilestone struct {
	Status     string `json:"status"`
	At         string `json:"at"`
	ActorID    string `json:"actor_id"`
	AuthMethod string `json:"auth_method"`
	GrantID    string `json:"grant_id,omitempty"`
}

type DispatchedMilestone struct {
	Status        string `json:"status"`
	At            string `json:"at"`
	WorkerID      string `json:"worker_id"`
	ExecutionMode string `json:"execution_mode"` // dry_run | live
}

type ConfirmedMilestone struct {
	Status        string `json:"status"` // confirmed | simulated
	At            string `json:"at"`
	Outcome       string `json:"outcome"` // success | failure
	Simulated     bool   `json:"simulated"`
	LatencyMs     int64  `json:"latency_ms"`
	CostCents     int64  `json:"cost_cents"`
	EvalPassed    bool   `json:"eval_passed"`
	ResultSHA256  string `json:"result_sha256"`
}

type Milestones struct {
	Authorized *AuthorizedMilestone `json:"authorized,omitempty"`
	Dispatched *DispatchedMilestone `json:"dispatched,omitempty"`
	Confirmed  *ConfirmedMilestone  `json:"confirmed,omitempty"`
}

// Statement is the canonical SCITT/COSE-compatible receipt payload aligned with the SCITT receipt profile.
type Statement struct {
	ReceiptID     string              `json:"receipt_id"`
	Profile       string              `json:"profile"`
	COSEProtected COSEProtectedHeader `json:"cose_protected"`
	TaskID        string              `json:"task_id"`
	TenantID      string              `json:"tenant_id"`
	Environment   string              `json:"environment"`
	AgentID       string              `json:"agent_id"`
	ProviderID    string              `json:"provider_id"`
	PayloadSHA256 string              `json:"payload_sha256"`
	SchemaDigest  string              `json:"schema_digest"`
	Milestones    Milestones          `json:"milestones"`
	IssuedAt      string              `json:"issued_at"`
}

// BilateralReceipt carries both the Agent/Requester and Provider/MCP Tool Ed25519 signatures.
type BilateralReceipt struct {
	Statement         Statement `json:"statement"`
	CanonicalSHA256   string    `json:"canonical_sha256"`
	AgentKeyID        string    `json:"agent_key_id"`
	AgentSignature    string    `json:"agent_signature"`
	ProviderKeyID     string    `json:"provider_key_id"`
	ProviderSignature string    `json:"provider_signature"`
}

// EvidenceBundle is a self-contained exportable artifact verifiable offline by any third party.
type EvidenceBundle struct {
	Receipt        BilateralReceipt       `json:"receipt"`
	InclusionProof *merkle.InclusionProof `json:"inclusion_proof,omitempty"`
	STH            *merkle.SignedTreeHead `json:"sth,omitempty"`
	ExportedAt     string                 `json:"exported_at"`
}

func DigestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// NewStatement builds a valid SCITT/COSE statement with default COSE protected headers.
func NewStatement(receiptID, taskID, tenantID, env, agentID, providerID, payloadSHA256, schemaDigest string, milestones Milestones) Statement {
	return Statement{
		ReceiptID: receiptID,
		Profile:   ProfileSCITTCOSE,
		COSEProtected: COSEProtectedHeader{
			Alg:   "EdDSA",
			AlgID: -8,
			KID:   agentID + "+" + providerID,
			Cty:   "application/scitt-statement+json",
			VDS:   "RFC9162_SHA256",
		},
		TaskID:        taskID,
		TenantID:      tenantID,
		Environment:   env,
		AgentID:       agentID,
		ProviderID:    providerID,
		PayloadSHA256: payloadSHA256,
		SchemaDigest:  schemaDigest,
		Milestones:    milestones,
		IssuedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}
}

// SignBilateral canonicalizes the statement via RFC 8785 JCS and co-signs it with both Ed25519 keys.
func SignBilateral(
	stmt Statement,
	agentKeyID string, agentPriv ed25519.PrivateKey,
	providerKeyID string, providerPriv ed25519.PrivateKey,
) (BilateralReceipt, []byte, error) {
	canon, err := jcs.Canonicalize(stmt)
	if err != nil {
		return BilateralReceipt{}, nil, err
	}
	digest := DigestHex(canon)
	agentSig := ed25519.Sign(agentPriv, canon)
	providerSig := ed25519.Sign(providerPriv, canon)
	return BilateralReceipt{
		Statement:         stmt,
		CanonicalSHA256:   digest,
		AgentKeyID:        agentKeyID,
		AgentSignature:    hex.EncodeToString(agentSig),
		ProviderKeyID:     providerKeyID,
		ProviderSignature: hex.EncodeToString(providerSig),
	}, canon, nil
}

// VerifyBilateral verifies JCS integrity and both Agent + Provider Ed25519 signatures.
func VerifyBilateral(rcpt BilateralReceipt, agentPub, providerPub ed25519.PublicKey) error {
	if rcpt.AgentSignature == "" || rcpt.ProviderSignature == "" {
		return ErrMissingSignature
	}
	canon, err := jcs.Canonicalize(rcpt.Statement)
	if err != nil {
		return err
	}
	if DigestHex(canon) != rcpt.CanonicalSHA256 {
		return ErrDigestMismatch
	}
	aSig, err := hex.DecodeString(rcpt.AgentSignature)
	if err != nil || len(aSig) != ed25519.SignatureSize || !ed25519.Verify(agentPub, canon, aSig) {
		return fmt.Errorf("%w: agent signature invalid", ErrInvalidSignature)
	}
	pSig, err := hex.DecodeString(rcpt.ProviderSignature)
	if err != nil || len(pSig) != ed25519.SignatureSize || !ed25519.Verify(providerPub, canon, pSig) {
		return fmt.Errorf("%w: provider signature invalid", ErrInvalidSignature)
	}
	return nil
}

// VerifyOffline validates an exported EvidenceBundle with zero network calls.
func VerifyOffline(bundle EvidenceBundle, trustedKeys map[string]ed25519.PublicKey, logPubKey ed25519.PublicKey) error {
	agentPub, ok := trustedKeys[bundle.Receipt.AgentKeyID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrMissingTrustedKey, bundle.Receipt.AgentKeyID)
	}
	providerPub, ok := trustedKeys[bundle.Receipt.ProviderKeyID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrMissingTrustedKey, bundle.Receipt.ProviderKeyID)
	}
	if err := VerifyBilateral(bundle.Receipt, agentPub, providerPub); err != nil {
		return err
	}
	if bundle.InclusionProof != nil {
		if err := merkle.VerifyInclusionProof(*bundle.InclusionProof); err != nil {
			return fmt.Errorf("offline inclusion proof failed: %w", err)
		}
	}
	if bundle.STH != nil {
		if err := merkle.VerifySTH(*bundle.STH, logPubKey); err != nil {
			return fmt.Errorf("offline STH verification failed: %w", err)
		}
		if bundle.InclusionProof != nil && bundle.InclusionProof.RootHash != bundle.STH.Payload.RootHash {
			return errors.New("offline verification: inclusion proof root does not match STH root")
		}
	}
	return nil
}
