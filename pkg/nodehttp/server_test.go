package nodehttp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/clearing"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/peering"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/router"
)

func TestHTTPNodeEndpointsEndToEnd(t *testing.T) {
	_, logPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, witPriv, _ := ed25519.GenerateKey(rand.Reader)
	gPub, gPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, peerPriv, _ := ed25519.GenerateKey(rand.Reader)

	log := merkle.NewLog("trunfo-http-test", logPriv)
	rep := reputation.NewEngine(1)
	coord := peering.NewCoordinator(log, rep, witPriv, true)
	rt := router.NewRouter(rep, gPriv, 5*time.Minute, time.Minute)
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-a", Name: "Alpha", Capabilities: []string{"mcp.audit"}, BaseCostCents: 100, Healthy: true})
	clr := clearing.NewFacilitator(gPub, clearing.DefaultProtocolFeeBps)
	clr.FundSimulatedCredits("demo-tenant", 10000)

	srv := NewServer(log, rep, coord, rt, clr, false)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Peer anchor over HTTP
	peerLog := merkle.NewLog("peer-ext-1", peerPriv)
	_, _ = peerLog.Append("receipt", []byte("peer-rcpt-1"))
	peerSTH, _ := peerLog.SignedTreeHead()
	anchorReq, _ := peering.SignAnchorRequest(peering.AnchorPayload{
		PeerID:      "peer-ext-1",
		OrgID:       "org-ext-1",
		LocalSTH:    peerSTH,
		Tallies:     []peering.ProviderTally{{ProviderID: "prov-a", Total: 50, Successes: 48, SumLatencyMs: 3000, SumCostCents: 5000}},
		SubmittedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, peerPriv)

	body, _ := json.Marshal(anchorReq)
	resp, err := http.Post(ts.URL+"/v1/peering/anchor", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("peering anchor HTTP failed: err=%v status=%v", err, resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Route over HTTP
	routeBody, _ := json.Marshal(router.RouteRequest{
		TaskID: "t-http-1", TenantID: "demo-tenant", Capability: "mcp.audit",
		InputText: "Run read-only audit", SchemaDigest: "s1", MaxCostCents: 500,
	})
	resp2, err := http.Post(ts.URL+"/v1/route", "application/json", bytes.NewReader(routeBody))
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("route HTTP failed: err=%v status=%v", err, resp2.StatusCode)
	}
	resp2.Body.Close()

	// 3. Metrics over HTTP
	resp3, err := http.Get(ts.URL + "/metrics")
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("metrics HTTP failed: err=%v", err)
	}
	resp3.Body.Close()
}
