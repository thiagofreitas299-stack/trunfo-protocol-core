package clearing

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/receipt"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/router"
)

var (
	ErrRealMoneyDisabled    = errors.New("clearing: real money/USDC/Stripe settlement is disabled; dry_run simulated credits only")
	ErrIntentNotFound       = errors.New("clearing: clearing intent not found")
	ErrAlreadySettled       = errors.New("clearing: intent already settled")
	ErrInsufficientCredits  = errors.New("clearing: insufficient simulated internal credits")
	ErrReceiptMismatch      = errors.New("clearing: bilateral receipt does not match clearing intent")
)

const DefaultProtocolFeeBps = 80 // 0.80% protocol fee, 99.20% provider share

type VerifyRequest struct {
	Grant             router.SignedGrant `json:"grant"`
	AmountCents       int64              `json:"amount_cents"`
	Currency          string             `json:"currency"` // must be "SIM_CREDITS"
	RequestRealMoney  bool               `json:"request_real_money,omitempty"`
}

type ClearingIntent struct {
	IntentID      string `json:"intent_id"`
	TaskID        string `json:"task_id"`
	TenantID      string `json:"tenant_id"`
	ProviderID    string `json:"provider_id"`
	GrantID       string `json:"grant_id"`
	AmountCents   int64  `json:"amount_cents"`
	Currency      string `json:"currency"`
	ExecutionMode string `json:"execution_mode"` // always "dry_run"
	RealMoney     bool   `json:"real_money"`     // always false
	Status        string `json:"status"`         // verified | settled
	CreatedAt     string `json:"created_at"`
}

type SettleRequest struct {
	IntentID    string                   `json:"intent_id"`
	Receipt     receipt.BilateralReceipt `json:"receipt"`
	AgentPub    ed25519.PublicKey        `json:"-"`
	ProviderPub ed25519.PublicKey        `json:"-"`
}

type SettlementRecord struct {
	SettlementID      string `json:"settlement_id"`
	IntentID          string `json:"intent_id"`
	TaskID            string `json:"task_id"`
	ProviderID        string `json:"provider_id"`
	ReceiptID         string `json:"receipt_id"`
	GrossCents        int64  `json:"gross_cents"`
	ProtocolFeeBps    int64  `json:"protocol_fee_bps"`
	ProtocolFeeCents  int64  `json:"protocol_fee_cents"`
	ProviderNetCents  int64  `json:"provider_net_cents"`
	ExecutionMode     string `json:"execution_mode"`
	RealMoney         bool   `json:"real_money"`
	SettledAt         string `json:"settled_at"`
}

// Facilitator implements non-custodial clearing strictly in dry_run simulated credits mode.
type Facilitator struct {
	mu             sync.Mutex
	grantPub       ed25519.PublicKey
	protocolFeeBps int64
	balances       map[string]int64
	intents        map[string]*ClearingIntent
	settlements    []SettlementRecord
	seq            atomic.Int64
}

func NewFacilitator(grantPub ed25519.PublicKey, protocolFeeBps int64) *Facilitator {
	if protocolFeeBps <= 0 || protocolFeeBps >= 10000 {
		protocolFeeBps = DefaultProtocolFeeBps
	}
	return &Facilitator{
		grantPub:       grantPub,
		protocolFeeBps: protocolFeeBps,
		balances:       make(map[string]int64),
		intents:        make(map[string]*ClearingIntent),
	}
}

func (f *Facilitator) FundSimulatedCredits(tenantID string, cents int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.balances[tenantID] += cents
}

func (f *Facilitator) SimulatedBalance(tenantID string) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.balances[tenantID]
}

// Verify validates the signed grant, enforces dry_run-only safety, and creates a ClearingIntent.
func (f *Facilitator) Verify(req VerifyRequest) (ClearingIntent, error) {
	if req.RequestRealMoney || (req.Currency != "" && req.Currency != "SIM_CREDITS") {
		return ClearingIntent{}, ErrRealMoneyDisabled
	}
	if err := router.VerifyGrant(req.Grant, f.grantPub, time.Now().UTC()); err != nil {
		return ClearingIntent{}, err
	}
	if req.AmountCents <= 0 || (req.Grant.Payload.MaxCostCents > 0 && req.AmountCents > req.Grant.Payload.MaxCostCents) {
		return ClearingIntent{}, fmt.Errorf("clearing: amount %d exceeds grant max %d", req.AmountCents, req.Grant.Payload.MaxCostCents)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.balances[req.Grant.Payload.TenantID] < req.AmountCents {
		return ClearingIntent{}, ErrInsufficientCredits
	}
	id := fmt.Sprintf("clr-intent-%d", f.seq.Add(1))
	intent := &ClearingIntent{
		IntentID:      id,
		TaskID:        req.Grant.Payload.TaskID,
		TenantID:      req.Grant.Payload.TenantID,
		ProviderID:    req.Grant.Payload.ProviderID,
		GrantID:       req.Grant.Payload.GrantID,
		AmountCents:   req.AmountCents,
		Currency:      "SIM_CREDITS",
		ExecutionMode: "dry_run",
		RealMoney:     false,
		Status:        "verified",
		CreatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	f.intents[id] = intent
	return *intent, nil
}

// Settle verifies the bilateral Ed25519 receipt and records the transparent 99.2% / 0.8% simulated split.
func (f *Facilitator) Settle(req SettleRequest) (SettlementRecord, error) {
	if err := receipt.VerifyBilateral(req.Receipt, req.AgentPub, req.ProviderPub); err != nil {
		return SettlementRecord{}, fmt.Errorf("clearing: bilateral receipt invalid: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	intent, ok := f.intents[req.IntentID]
	if !ok {
		return SettlementRecord{}, ErrIntentNotFound
	}
	if intent.Status == "settled" {
		return SettlementRecord{}, ErrAlreadySettled
	}
	if req.Receipt.Statement.TaskID != intent.TaskID || req.Receipt.Statement.ProviderID != intent.ProviderID {
		return SettlementRecord{}, ErrReceiptMismatch
	}
	if f.balances[intent.TenantID] < intent.AmountCents {
		return SettlementRecord{}, ErrInsufficientCredits
	}

	feeCents := (intent.AmountCents * f.protocolFeeBps) / 10000
	providerNet := intent.AmountCents - feeCents

	f.balances[intent.TenantID] -= intent.AmountCents
	f.balances["provider:"+intent.ProviderID] += providerNet
	f.balances["protocol:treasury_sim"] += feeCents
	intent.Status = "settled"

	rec := SettlementRecord{
		SettlementID:     fmt.Sprintf("clr-settle-%d", f.seq.Add(1)),
		IntentID:         intent.IntentID,
		TaskID:           intent.TaskID,
		ProviderID:       intent.ProviderID,
		ReceiptID:        req.Receipt.Statement.ReceiptID,
		GrossCents:       intent.AmountCents,
		ProtocolFeeBps:   f.protocolFeeBps,
		ProtocolFeeCents: feeCents,
		ProviderNetCents: providerNet,
		ExecutionMode:    "dry_run",
		RealMoney:        false,
		SettledAt:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	f.settlements = append(f.settlements, rec)
	return rec, nil
}
