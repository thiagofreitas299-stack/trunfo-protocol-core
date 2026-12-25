package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/clearing"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/nodehttp"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/peering"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/receipt"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/router"
)

func main() {
	fmt.Println("=== TRUNFO PROTOCOL CORE (Apache-2.0) : DEMO PONTA A PONTA ===")

	// 1. Setup cryptographic identities (Ed25519)
	globalLogPub, globalLogPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, witnessPriv, _ := ed25519.GenerateKey(rand.Reader)
	w1Pub, w1Priv, _ := ed25519.GenerateKey(rand.Reader)
	w2Pub, w2Priv, _ := ed25519.GenerateKey(rand.Reader)
	w3Pub, _, _ := ed25519.GenerateKey(rand.Reader)
	grantPub, grantPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	provAlphaPub, provAlphaPriv, _ := ed25519.GenerateKey(rand.Reader)

	// 2. Boot Global Node (Tree 1 + Tree 2 + Peering + Router + dry_run Clearing)
	globalLog := merkle.NewLog("trunfo-global-root-v1", globalLogPriv)
	globalRep := reputation.NewEngine(50) // k-anonymity = 50 orgs
	peerCoord := peering.NewCoordinator(globalLog, globalRep, witnessPriv, true)
	rt := router.NewRouter(globalRep, grantPriv, 5*time.Minute, 1*time.Minute)
	clr := clearing.NewFacilitator(grantPub, clearing.DefaultProtocolFeeBps)
	clr.FundSimulatedCredits("demo-tenant", 50000)

	// Register 3 competing MCP providers
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-mcp-alpha", Name: "Alpha MCP", Capabilities: []string{"mcp.switch-test"}, BaseCostCents: 1000, Healthy: true})
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-mcp-beta", Name: "Beta Cheap MCP", Capabilities: []string{"mcp.switch-test"}, BaseCostCents: 800, Healthy: true})
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-mcp-gamma", Name: "Gamma Premium MCP", Capabilities: []string{"mcp.switch-test"}, BaseCostCents: 1500, Healthy: true})

	// Seed baseline observations on global core (small n = 20 per provider)
	globalRep.RecordBatch("prov-mcp-alpha", "demo-tenant", "core", 20, 19, 1900, 20000)
	globalRep.RecordBatch("prov-mcp-beta", "demo-tenant", "core", 20, 11, 4200, 16000)
	globalRep.RecordBatch("prov-mcp-gamma", "demo-tenant", "core", 20, 18, 2400, 30000)
	_, _ = globalLog.Append("receipt", []byte("seed-core-epoch-0"))
	sizeBeforePeering := globalLog.Size()

	beforeAlpha := globalRep.Score("prov-mcp-alpha", false)
	fmt.Printf("[1] Baseline local (antes dos forks): prov-mcp-alpha n=%d | taxa=%.2f%% | Wilson CI95=[%.4f, %.4f] | erro(half-width)=+/-%.4f\n",
		beforeAlpha.TotalVerified, beforeAlpha.EmpiricalRate*100, beforeAlpha.WilsonLower95, beforeAlpha.WilsonUpper95, beforeAlpha.HalfWidth95)

	srv := nodehttp.NewServer(globalLog, globalRep, peerCoord, rt, clr, false)
	srv.RegisterTrustedKey("agent-chief-key", agentPub)
	srv.RegisterTrustedKey("prov-mcp-alpha-key", provAlphaPub)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 3. Two external Apache-2.0 forks (peer-br-fintech and peer-us-cloud) anchor STHs to Global Root
	forks := []struct {
		peerID string
		orgID  string
		tallies []peering.ProviderTally
	}{
		{
			peerID: "peer-br-fintech",
			orgID:  "fintech-br-01",
			tallies: []peering.ProviderTally{
				{ProviderID: "prov-mcp-alpha", Total: 400, Successes: 386, SumLatencyMs: 36000, SumCostCents: 400000},
				{ProviderID: "prov-mcp-beta", Total: 400, Successes: 230, SumLatencyMs: 84000, SumCostCents: 320000},
			},
		},
		{
			peerID: "peer-us-cloud",
			orgID:  "cloud-us-02",
			tallies: []peering.ProviderTally{
				{ProviderID: "prov-mcp-alpha", Total: 600, Successes: 579, SumLatencyMs: 52000, SumCostCents: 600000},
				{ProviderID: "prov-mcp-gamma", Total: 600, Successes: 558, SumLatencyMs: 66000, SumCostCents: 900000},
			},
		},
	}

	for _, fk := range forks {
		_, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
		pLog := merkle.NewLog(fk.peerID, peerPriv)
		_, _ = pLog.Append("receipt", []byte("local-work-"+fk.peerID))
		pSTH, _ := pLog.SignedTreeHead()
		aReq, err := peering.SignAnchorRequest(peering.AnchorPayload{
			PeerID:      fk.peerID,
			OrgID:       fk.orgID,
			LocalSTH:    pSTH,
			Tallies:     fk.tallies,
			SubmittedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}, peerPriv)
		if err != nil {
			log.Fatal(err)
		}
		var wRcpt peering.GlobalWitnessReceipt
		mustPostJSON(ts.URL+"/v1/peering/anchor", aReq, &wRcpt)
		if err := merkle.VerifyInclusionProof(wRcpt.GlobalInclusion); err != nil {
			log.Fatalf("GlobalInclusion verify failed for %s: %v", fk.peerID, err)
		}
		fmt.Printf("[2] Fork externo ancorado: %s -> global_index=%d | global_N=%d | sum_merkle_root=%s...\n",
			wRcpt.PeerID, wRcpt.GlobalMerkleIndex, wRcpt.GlobalReputation.GlobalTotalN, wRcpt.GlobalReputation.SumMerkleRoot[:16])
	}

	afterAlpha := globalRep.Score("prov-mcp-alpha", false)
	precisionGain := beforeAlpha.HalfWidth95 / afterAlpha.HalfWidth95
	fmt.Printf("[3] Efeito Fork-Positivo (1/sqrt(n)): prov-mcp-alpha n=%d | taxa=%.2f%% | Wilson CI95=[%.4f, %.4f] | erro=+/-%.4f (precisao %.2fx maior)\n",
		afterAlpha.TotalVerified, afterAlpha.EmpiricalRate*100, afterAlpha.WilsonLower95, afterAlpha.WilsonUpper95, afterAlpha.HalfWidth95, precisionGain)

	// Check k-anonymity protection (with 3 orgs < 50, public feed suppresses individual org leakage)
	kChecked := globalRep.Score("prov-mcp-alpha", true)
	fmt.Printf("[4] Guarda k-anonymity (k=%d): distinct_orgs=%d -> privacy_suppressed=%v (evita vazamento de tenant individual)\n",
		kChecked.KAnonymityMin, kChecked.DistinctOrgs, kChecked.PrivacySuppressed)

	// 4. Risk-Adjusted Routing + Signed Grant + Schema Pin + Cache Hit
	schemaDigest := receipt.DigestHex([]byte(`{"type":"object","required":["cabin_id","status","confidence"]}`))
	routeReq := router.RouteRequest{
		TaskID:         "task-switch-001",
		TenantID:       "demo-tenant",
		Capability:     "mcp.switch-test",
		InputText:      "Qual cabine precisa de atencao agora em modo leitura?",
		SchemaDigest:   schemaDigest,
		RequiredFields: []string{"cabin_id", "status", "confidence"},
		MaxCostCents:   1500,
	}
	var routeResp1 router.RouteResponse
	mustPostJSON(ts.URL+"/v1/route", routeReq, &routeResp1)
	if err := router.VerifyGrant(routeResp1.Grant, grantPub, time.Now().UTC()); err != nil {
		log.Fatalf("VerifyGrant failed: %v", err)
	}
	var routeResp2 router.RouteResponse
	mustPostJSON(ts.URL+"/v1/route", routeReq, &routeResp2)
	fmt.Printf("[5] Roteamento ajustado por risco: vencedor=%s (risk_adj=%.2f) | grant=%s | cache_hit_chamada2=%v\n",
		routeResp1.SelectedProvider, routeResp1.Rankings[0].RiskAdjustedCost, routeResp1.Grant.Payload.GrantID, routeResp2.CacheHit)

	// 5. Dry-Run Clearing Verify -> Provider Execution -> Evals -> Bilateral Ed25519 Receipt
	var clrIntent clearing.ClearingIntent
	mustPostJSON(ts.URL+"/v1/clearing/verify", clearing.VerifyRequest{
		Grant:       routeResp1.Grant,
		AmountCents: 1000,
		Currency:    "SIM_CREDITS",
	}, &clrIntent)

	rawOutput := `{"cabin_id":"CAB-07","status":"attention_needed","confidence":0.96,"contact":"ops@example.com"}`
	evalRes := rt.EvaluateOutput(rawOutput, routeReq.RequiredFields)
	if !evalRes.Passed {
		log.Fatalf("Eval failed: %+v", evalRes)
	}
	fmt.Printf("[6] Evals + Guardrails de saida: passed=%v | schema_ok=%v | pii_redacted=%v\n",
		evalRes.Passed, evalRes.SchemaMatched, !evalRes.GuardrailClean)

	now := time.Now().UTC().Format(time.RFC3339Nano)
	stmt := receipt.NewStatement(
		"rcpt-trunfo-001", routeReq.TaskID, routeReq.TenantID, "local-box",
		"agent-chief", routeResp1.SelectedProvider,
		receipt.DigestHex([]byte(routeReq.InputText)),
		schemaDigest,
		receipt.Milestones{
			Authorized: &receipt.AuthorizedMilestone{Status: "authorized", At: now, ActorID: "demo-operator", AuthMethod: "passkey", GrantID: routeResp1.Grant.Payload.GrantID},
			Dispatched: &receipt.DispatchedMilestone{Status: "dispatched", At: now, WorkerID: "worker-local-demo", ExecutionMode: "dry_run"},
			Confirmed:  &receipt.ConfirmedMilestone{Status: "simulated", At: now, Outcome: "success", Simulated: true, LatencyMs: 84, CostCents: 1000, EvalPassed: true, ResultSHA256: receipt.DigestHex([]byte(evalRes.SanitizedOutput))},
		},
	)
	bilatRcpt, canonBytes, err := receipt.SignBilateral(stmt, "agent-chief-key", agentPriv, "prov-mcp-alpha-key", provAlphaPriv)
	if err != nil {
		log.Fatal(err)
	}

	// 6. Anchor bilateral receipt into Global Tree 1 + Consistency Proof + 2-of-3 Witness Quorum + Offline Verify
	entry, err := globalLog.Append("receipt", canonBytes)
	if err != nil {
		log.Fatal(err)
	}
	inclProof, err := globalLog.InclusionProof(entry.Index)
	if err != nil {
		log.Fatal(err)
	}
	consProof, err := globalLog.ConsistencyProof(sizeBeforePeering, globalLog.Size())
	if err != nil {
		log.Fatal(err)
	}
	if err := merkle.VerifyConsistencyProof(consProof); err != nil {
		log.Fatalf("ConsistencyProof failed: %v", err)
	}
	globalSTH, err := globalLog.SignedTreeHead()
	if err != nil {
		log.Fatal(err)
	}
	_ = merkle.CosignSTH(&globalSTH, "witness-1", w1Priv)
	_ = merkle.CosignSTH(&globalSTH, "witness-2", w2Priv)
	trustedWitnesses := map[string]ed25519.PublicKey{"witness-1": w1Pub, "witness-2": w2Pub, "witness-3": w3Pub}
	if err := merkle.VerifyWitnessQuorum(globalSTH, trustedWitnesses, 2); err != nil {
		log.Fatalf("WitnessQuorum failed: %v", err)
	}

	bundle := receipt.EvidenceBundle{
		Receipt:        bilatRcpt,
		InclusionProof: &inclProof,
		STH:            &globalSTH,
		ExportedAt:     now,
	}
	trustedParties := map[string]ed25519.PublicKey{
		"agent-chief-key":    agentPub,
		"prov-mcp-alpha-key": provAlphaPub,
	}
	if err := receipt.VerifyOffline(bundle, trustedParties, globalLogPub); err != nil {
		log.Fatalf("VerifyOffline failed: %v", err)
	}
	fmt.Printf("[7] Recibo Bilateral Ed25519 + Merkle RFC 6962: index=%d | tree_size=%d | consistency(%d->%d)=OK | quorum(2/3)=OK | verify_offline=OK\n",
		entry.Index, globalLog.Size(), sizeBeforePeering, globalLog.Size())

	// 7. Dry-run Clearing Settle (99.2% provider / 0.8% protocol fee, simulated credits only)
	var settleRec clearing.SettlementRecord
	mustPostJSON(ts.URL+"/v1/clearing/settle", map[string]any{
		"intent_id": clrIntent.IntentID,
		"receipt":   bilatRcpt,
	}, &settleRec)
	fmt.Printf("[8] Clearing Nao-Custodial (dry_run, real_money=%v): bruto=%d | provedor=%d (99.2%%) | protocolo=%d (0.8%%)\n",
		settleRec.RealMoney, settleRec.GrossCents, settleRec.ProviderNetCents, settleRec.ProtocolFeeCents)

	// 8. Observability (/metrics)
	resp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	metricsBytes, _ := io.ReadAll(resp.Body)
	fmt.Println("[9] Observabilidade Prometheus (/metrics):")
	fmt.Print(string(metricsBytes))
	fmt.Println("=== DEMO CONCLUIDA COM 100% DE SUCESSO ===")
}

func mustPostJSON(url string, payload any, out any) {
	b, err := json.Marshal(payload)
	if err != nil {
		log.Fatal(err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		log.Fatalf("POST %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		log.Fatalf("POST %s status %d: %s", url, resp.StatusCode, string(raw))
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		log.Fatalf("decode %s failed: %v", url, err)
	}
}
