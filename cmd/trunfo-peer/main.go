package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/peering"
)

func main() {
	peerID := flag.String("peer-id", "peer-fork-local", "external fork peer ID")
	orgID := flag.String("org-id", "org-external-01", "organization ID")
	globalURL := flag.String("global-url", "http://127.0.0.1:8787", "global trunfo-node base URL")
	flag.Parse()

	_, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	localLog := merkle.NewLog(*peerID, peerPriv)
	for i := 1; i <= 5; i++ {
		if _, err := localLog.Append("receipt", []byte(fmt.Sprintf("local-verified-receipt-%d", i))); err != nil {
			log.Fatal(err)
		}
	}
	localSTH, err := localLog.SignedTreeHead()
	if err != nil {
		log.Fatal(err)
	}

	req, err := peering.SignAnchorRequest(peering.AnchorPayload{
		PeerID:   *peerID,
		OrgID:    *orgID,
		LocalSTH: localSTH,
		Tallies: []peering.ProviderTally{
			{ProviderID: "prov-mcp-alpha", Total: 120, Successes: 116, SumLatencyMs: 9600, SumCostCents: 12000},
		},
		SubmittedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, peerPriv)
	if err != nil {
		log.Fatal(err)
	}

	body, _ := json.Marshal(req)
	resp, err := http.Post(*globalURL+"/v1/peering/anchor", "application/json", bytes.NewReader(body))
	if err != nil {
		log.Fatalf("anchor request failed: %v", err)
	}
	defer resp.Body.Close()

	var wRcpt peering.GlobalWitnessReceipt
	if err := json.NewDecoder(resp.Body).Decode(&wRcpt); err != nil {
		log.Fatalf("decode witness receipt failed: %v", err)
	}
	if err := merkle.VerifyInclusionProof(wRcpt.GlobalInclusion); err != nil {
		log.Fatalf("global inclusion proof invalid: %v", err)
	}
	fmt.Printf("Peer %s anchored at global index %d | Global STH root=%s | Global N=%d\n",
		wRcpt.PeerID, wRcpt.GlobalMerkleIndex, wRcpt.GlobalSTH.Payload.RootHash[:16], wRcpt.GlobalReputation.GlobalTotalN)
}
