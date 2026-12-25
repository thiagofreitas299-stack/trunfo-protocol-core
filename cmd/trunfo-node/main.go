package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/clearing"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/nodehttp"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/peering"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/router"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	kAnon := flag.Int("k-anon", 50, "minimum distinct organizations for k-anonymity public score")
	flag.Parse()

	_, logPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	_, witPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	grantPub, grantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	scittLog := merkle.NewLog("trunfo-global-node-v1", logPriv)
	repEngine := reputation.NewEngine(*kAnon)
	peerCoord := peering.NewCoordinator(scittLog, repEngine, witPriv, true)
	rt := router.NewRouter(repEngine, grantPriv, 5*time.Minute, 30*time.Second)
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-mcp-alpha", Name: "Alpha MCP", Capabilities: []string{"mcp.eval", "mcp.audit"}, BaseCostCents: 100, Healthy: true})
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-mcp-beta", Name: "Beta MCP", Capabilities: []string{"mcp.eval", "mcp.audit"}, BaseCostCents: 80, Healthy: true})
	rt.RegisterProvider(router.ProviderProfile{ProviderID: "prov-mcp-gamma", Name: "Gamma MCP", Capabilities: []string{"mcp.eval", "mcp.audit"}, BaseCostCents: 130, Healthy: true})

	clr := clearing.NewFacilitator(grantPub, clearing.DefaultProtocolFeeBps)
	clr.FundSimulatedCredits("demo-tenant", 100000)

	srv := nodehttp.NewServer(scittLog, repEngine, peerCoord, rt, clr, true)
	fmt.Printf("trunfo-node listening on http://%s (Apache-2.0 Core, dry_run clearing, k=%d)\n", *addr, *kAnon)
	log.Fatal(http.ListenAndServe(*addr, srv.Handler()))
}
