package router

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
)

func TestRiskAdjustedRoutingCacheGrantAndEvals(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rep := reputation.NewEngine(1)

	// prov-cheap is cheap (8 cents) but unreliable (50% over 100 calls -> low Wilson CI95)
	rep.RecordBatch("prov-cheap", "org-1", "core", 100, 50, 20000, 800)
	// prov-reliable is slightly pricier (10 cents) but 96% reliable over 300 calls -> wins risk-adjusted cost!
	rep.RecordBatch("prov-reliable", "org-1", "core", 300, 288, 30000, 3000)

	rt := NewRouter(rep, priv, 2*time.Minute, 1*time.Minute)
	rt.RegisterProvider(ProviderProfile{ProviderID: "prov-cheap", Name: "Cheap", Capabilities: []string{"mcp.eval"}, BaseCostCents: 8, Healthy: true})
	rt.RegisterProvider(ProviderProfile{ProviderID: "prov-reliable", Name: "Reliable", Capabilities: []string{"mcp.eval"}, BaseCostCents: 10, Healthy: true})

	req := RouteRequest{
		TaskID:         "task-42",
		TenantID:       "demo-tenant",
		Capability:     "mcp.eval",
		InputText:      "Evaluate cabin sensor readiness",
		SchemaDigest:   "sha256-schema-v1",
		RequiredFields: []string{"status", "confidence"},
		MaxCostCents:   50,
	}

	resp1, err := rt.Route(req)
	if err != nil {
		t.Fatalf("Route 1 failed: %v", err)
	}
	if resp1.SelectedProvider != "prov-reliable" {
		t.Fatalf("expected prov-reliable to win risk-adjusted routing, got %s", resp1.SelectedProvider)
	}
	if resp1.CacheHit {
		t.Fatalf("expected first call to be cache miss")
	}
	if err := VerifyGrant(resp1.Grant, pub, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyGrant failed: %v", err)
	}

	// Second call hits cache
	resp2, err := rt.Route(req)
	if err != nil {
		t.Fatalf("Route 2 failed: %v", err)
	}
	if !resp2.CacheHit {
		t.Fatalf("expected second call to be cache hit")
	}

	// Evals check
	ev := rt.EvaluateOutput(`{"status":"ok","confidence":0.97,"note":"contact ana@example.com"}`, req.RequiredFields)
	if !ev.Passed || !ev.SchemaMatched {
		t.Fatalf("expected eval pass, got %+v", ev)
	}
	if strings.Contains(ev.SanitizedOutput, "ana@example.com") {
		t.Fatalf("expected PII redaction in eval output")
	}

	metrics := rt.PrometheusMetrics(10, 2)
	if !strings.Contains(metrics, "trunfo_cache_hits_total 1") {
		t.Fatalf("expected cache hit metric in prometheus output, got:\n%s", metrics)
	}
}
