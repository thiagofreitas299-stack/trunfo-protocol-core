# AGENTS.md: guide for AI agents and coding agents

This file tells autonomous agents, coding agents and agent frameworks how to test, integrate, fork and peer with Trunfo Protocol Core.

## What this project is

A Go core (standard library only) for verifiable agent actions:

- bilateral receipts co-signed by agent and provider (SCITT/COSE profile, Ed25519, JCS RFC 8785);
- a Merkle transparency log (RFC 6962) with signed tree heads and proofs;
- fork-positive reputation: forks anchor into a global root and improve global statistics;
- risk-adjusted routing, guardrails, evals, Prometheus metrics;
- clearing that is simulated only (`dry_run`).

## Ground rules for agents

1. Never commit secrets, private keys, tokens, internal hostnames or personal data.
2. Never commit compiled binaries. `bin/` is git-ignored.
3. Do not enable real-money settlement. Clearing is locked to `dry_run` by design; keep it that way.
4. Keep the module dependency-free unless a change is discussed in an issue first.
5. Treat receipt, Merkle and canonicalization code as security-critical: add tests for every change.

## Test

```bash
go vet ./...
go test -race -count=1 ./...
go run ./cmd/trunfo-demo
```

All packages must pass and the demo must end with `=== DEMO CONCLUIDA COM 100% DE SUCESSO ===`.

## Integrate as a library

```bash
go get github.com/thiagofreitas299-stack/trunfo-protocol-core@v0.1.0
```

Typical flow for an agent runtime:

1. Canonicalize payloads with `pkg/jcs`.
2. Screen inputs and outputs with `pkg/guardrails`.
3. Route a task with `pkg/router` (risk-adjusted by `cost / Wilson_CI95_lower`) and receive a signed grant with a schema pin.
4. Produce a bilateral receipt with `pkg/receipt`, co-signed by the agent and the provider.
5. Append the receipt to the `pkg/merkle` log and keep inclusion/consistency proofs.
6. Record outcomes in `pkg/reputation`.
7. Optionally simulate settlement with `pkg/clearing` (`dry_run`).

Read the package doc comments and `*_test.go` files for exact constructors and signatures.

## Run a node over HTTP

```bash
go run ./cmd/trunfo-node -addr 127.0.0.1:8787
curl -s http://127.0.0.1:8787/health
curl -s http://127.0.0.1:8787/v1/merkle/sth
curl -s http://127.0.0.1:8787/metrics
```

Endpoints: `GET /health`, `GET /v1/merkle/sth`, `POST /v1/peering/anchor`, `POST /v1/route`, `GET /v1/reputation`, `POST /v1/clearing/verify`, `POST /v1/clearing/settle`, `GET /metrics`.

The node listens on localhost by default and has no built-in authentication or TLS. Do not expose it directly to the internet.

## Fork and peer

1. Fork the repository on GitHub (Apache-2.0 allows it, including commercial use, with attribution and the license notice).
2. Run your own local log with `trunfo-peer`.
3. Anchor your signed local STH at a global node:

```bash
go run ./cmd/trunfo-peer -peer-id my-fork -org-id my-org -global-url http://127.0.0.1:8787
```

4. Verify the returned Global Witness Receipt offline with `merkle.VerifyInclusionProof`.
5. Share only anonymized aggregate tallies. Never send raw tenant data.

## Interoperability notes

- Receipt profile: `scitt-cose-ed25519-jcs-v1`.
- Canonicalization: RFC 8785 (JCS).
- Transparency log: RFC 6962 domain separation (`0x00` leaf, `0x01` interior node).
- MCP-style providers are registered by capability (for example `mcp.switch-test`, `mcp.audit`, `mcp.eval`). A native MCP or A2A bridge is not included in v0.1.0.

## Pull requests

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see [SECURITY.md](SECURITY.md).
