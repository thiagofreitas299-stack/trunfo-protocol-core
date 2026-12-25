package clearing

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/receipt"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/router"
)

func TestDryRunClearingFlowAndBlocksRealMoney(t *testing.T) {
	gPub, gPriv, _ := ed25519.GenerateKey(rand.Reader)
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	pPub, pPriv, _ := ed25519.GenerateKey(rand.Reader)

	rep := reputation.NewEngine(1)
	rt := router.NewRouter(rep, gPriv, 5*time.Minute, time.Minute)
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-1", Capabilities: []string{"eval"}, BaseCostCents: 1000, Healthy: true})

	routeResp, err := rt.Route(router.RouteRequest{
		TaskID:       "task-clr-1",
		TenantID:     "demo-tenant",
		Capability:   "eval",
		SchemaDigest: "schema-1",
		MaxCostCents: 1000,
	})
	if err != nil {
		t.Fatalf("Route: %v", err)
	}

	fac := NewFacilitator(gPub, DefaultProtocolFeeBps)
	fac.FundSimulatedCredits("demo-tenant", 5000)

	// Attempting real money / USDC MUST be rejected
	if _, err := fac.Verify(VerifyRequest{Grant: routeResp.Grant, AmountCents: 1000, Currency: "USDC"}); !errors.Is(err, ErrRealMoneyDisabled) {
		t.Fatalf("expected ErrRealMoneyDisabled for USDC, got %v", err)
	}

	intent, err := fac.Verify(VerifyRequest{Grant: routeResp.Grant, AmountCents: 1000, Currency: "SIM_CREDITS"})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if intent.ExecutionMode != "dry_run" || intent.RealMoney {
		t.Fatalf("expected dry_run non-real-money intent: %+v", intent)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	stmt := receipt.NewStatement("rcpt-clr-1", "task-clr-1", "demo-tenant", "local", "agent-1", "prov-1", "payload-hash", "schema-1", receipt.Milestones{
		Confirmed: &receipt.ConfirmedMilestone{Status: "simulated", At: now, Outcome: "success", Simulated: true, CostCents: 1000, EvalPassed: true},
	})
	rcpt, _, err := receipt.SignBilateral(stmt, "a1", aPriv, "p1", pPriv)
	if err != nil {
		t.Fatalf("SignBilateral: %v", err)
	}

	rec, err := fac.Settle(SettleRequest{IntentID: intent.IntentID, Receipt: rcpt, AgentPub: aPub, ProviderPub: pPub})
	if err != nil {
		t.Fatalf("Settle: %v", err)
	}
	// 0.80% of 1000 = 8 cents protocol fee, 992 cents provider net
	if rec.ProtocolFeeCents != 8 || rec.ProviderNetCents != 992 || rec.RealMoney {
		t.Fatalf("unexpected split: %+v", rec)
	}
}
