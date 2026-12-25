# Trunfo Protocol Core

**Verifiable receipts, transparency logs and fork-positive reputation for AI agents.**

Trunfo Protocol Core is an open, auditable Go library and node (standard library only, zero external dependencies) that lets autonomous agents, MCP tools and agent runtimes prove what they did, who authorized it, and how reliable each provider really is.

- **Bilateral cryptographic receipts**: SCITT/COSE-compatible statements co-signed with Ed25519 by the requesting agent and the provider/MCP tool, over JSON Canonicalization Scheme (JCS, RFC 8785).
- **Transparency log**: Merkle tree per RFC 6962 with signed tree heads (STH), inclusion and consistency proofs, append-only revocation and k-of-n witness quorum.
- **Fork-positive reputation**: independent forks anchor their logs into a global root and contribute anonymized performance tallies, so every fork makes the shared network statistically stronger.
- **Risk-adjusted routing**: providers are ranked by `cost / Wilson_CI95_lower`, with signed grants, schema pinning, caching, evals and Prometheus metrics.
- **Guardrails**: prompt-injection detection (EN/PT), rejection of invisible and bidirectional Unicode (Trojan Source), and automatic redaction of PII and secrets.
- **Non-custodial clearing, strictly simulated**: `dry_run` only. No real money, no tokens, no payment rails.

License: **Apache-2.0**. Fork it, run it, extend it.

---

## Why fork-positive?

Most networks get weaker when someone copies them. Trunfo is designed so that **the more it is forked, the stronger the network becomes**:

1. **Cross-witness anchoring** (`POST /v1/peering/anchor`): a local fork (`trunfo-peer`) signs its own Merkle tree head in Ed25519 and anchors it at the global node (`trunfo-node`). It receives a **Global Witness Receipt** with an inclusion proof that anyone can verify offline.
2. **Statistical gain `1/sqrt(n)`**: anonymized, verified tallies from forks feed Tree 2 (a sparse sum-Merkle reputation tree). The global sample size `n` grows and the Wilson 95% confidence interval narrows.
3. **k-anonymity guard**: public scores are only disclosed once a minimum number of distinct organizations is reached (`k >= 50` by default), protecting individual tenants.
4. **Better routing for everyone**: consumers of the global network route with more precise reliability estimates than any isolated fork can produce.

### Measured in the end-to-end demo

| Stage | Sample n | Wilson CI95 half-width |
|---|---|---|
| Local baseline, before forks (`prov-mcp-alpha`) | 20 | +/- 0.1136 |
| After 2 external forks anchored (`peer-br-fintech`, `peer-us-cloud`) | 1020 | +/- 0.0114 |

Result: **9.94x tighter precision** on the global network. With only 3 distinct organizations (below `k = 50`), public disclosure is suppressed (`privacy_suppressed=true`).

Other checks validated by `trunfo-demo`: risk-adjusted routing with cache hit, schema evals with PII redaction, bilateral Ed25519 receipt, Merkle inclusion and consistency proofs, 2-of-3 witness quorum, offline verification, simulated clearing split (99.2% provider / 0.8% protocol) and Prometheus metrics.

## Architecture

```mermaid
flowchart LR
    A[AI Agent / Runtime] -->|task + capability| R[Risk-Adjusted Router<br/>pkg/router]
    G[Guardrails<br/>pkg/guardrails] --> R
    R -->|Signed Grant + Schema Pin| P1[MCP Provider A]
    R -->|Signed Grant + Schema Pin| P2[MCP Provider B]
    P1 -->|co-signed result| RC[Bilateral Receipt<br/>SCITT/COSE + Ed25519 + JCS<br/>pkg/receipt]
    P2 -->|co-signed result| RC
    RC --> T1[(Tree 1: SCITT Merkle Log<br/>RFC 6962<br/>pkg/merkle)]
    RC --> T2[(Tree 2: Sparse Sum-Merkle<br/>Reputation + Wilson CI95<br/>pkg/reputation)]
    F1[External Fork<br/>trunfo-peer] -->|POST /v1/peering/anchor<br/>signed LocalSTH + tallies| PW[Cross-Witness Peering<br/>pkg/peering]
    F2[External Fork<br/>trunfo-peer] -->|POST /v1/peering/anchor| PW
    PW -->|Global Witness Receipt| F1
    PW --> T1
    PW --> T2
    T2 --> R
    RC --> C[Non-custodial Clearing<br/>dry_run only<br/>pkg/clearing]
    H[HTTP Node<br/>pkg/nodehttp] --- R
    H --- PW
    H --- T1
    H -->|/metrics| M[Prometheus]
```

## Quickstart (30 seconds)

Requires Go 1.22 or newer (developed and tested with Go 1.27).

```bash
git clone https://github.com/thiagofreitas299-stack/trunfo-protocol-core.git
cd trunfo-protocol-core
go run ./cmd/trunfo-demo
```

Expected final line:

```
=== DEMO CONCLUIDA COM 100% DE SUCESSO ===
```

Run the tests:

```bash
go vet ./...
go test -race ./...
```

Run a global node and anchor a fork:

```bash
go run ./cmd/trunfo-node -addr 127.0.0.1:8787 -k-anon 50
# in another terminal
go run ./cmd/trunfo-peer -peer-id my-fork -org-id my-org -global-url http://127.0.0.1:8787
curl -s http://127.0.0.1:8787/health
curl -s http://127.0.0.1:8787/v1/merkle/sth
curl -s http://127.0.0.1:8787/metrics
```

Build binaries locally (output goes to `bin/`, which is git-ignored):

```bash
go build -o bin/trunfo-node ./cmd/trunfo-node
go build -o bin/trunfo-peer ./cmd/trunfo-peer
go build -o bin/trunfo-demo ./cmd/trunfo-demo
```

## HTTP API

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness check |
| `GET /v1/merkle/sth` | Current signed tree head of the SCITT log |
| `POST /v1/peering/anchor` | Anchor an external fork's signed STH and tallies, returns a Global Witness Receipt |
| `POST /v1/route` | Risk-adjusted routing, returns a signed grant and schema pin |
| `GET /v1/reputation` | Reputation scores (subject to the k-anonymity guard) |
| `POST /v1/clearing/verify` | Verify a simulated clearing statement |
| `POST /v1/clearing/settle` | Simulated (`dry_run`) settlement only |
| `GET /metrics` | Prometheus metrics |

The node binds to `127.0.0.1` by default and has no built-in authentication or TLS. Put it behind an authenticating reverse proxy before exposing it to a network.

## Packages

| Package | What it does |
|---|---|
| `pkg/jcs` | JSON canonicalization (RFC 8785) with rejection of invisible, bidirectional and control Unicode characters |
| `pkg/guardrails` | Prompt-injection detection (EN/PT) and automatic redaction of PII and secrets (national IDs, SSN, email, Luhn-valid cards, API keys) |
| `pkg/receipt` | Bilateral SCITT/COSE receipts (`scitt-cose-ed25519-jcs-v1`) co-signed in Ed25519, with separate milestones (`authorized`, `dispatched`, `confirmed`/`simulated`) and offline verification |
| `pkg/merkle` | RFC 6962 Merkle tree (domain separation `0x00` leaf, `0x01` node), `prev_hash`, Ed25519-signed STH, inclusion and consistency proofs, append-only revocation, k-of-n witness quorum |
| `pkg/reputation` | Sparse sum-Merkle reputation tree with Wilson 95% confidence intervals and k-anonymity guard |
| `pkg/peering` | Cross-witness peering coordinator that anchors external forks into the global root |
| `pkg/router` | Risk-adjusted router, signed grants with schema pin and short TTL, routing cache, schema evals, Prometheus metrics |
| `pkg/clearing` | Non-custodial facilitator locked to `dry_run` (internal simulated credits, 99.2% provider / 0.8% protocol split, hard block on real money) |
| `pkg/nodehttp` | HTTP server exposing all `/v1/*` endpoints, `/health` and `/metrics` |

## Commands

| Command | Role |
|---|---|
| `cmd/trunfo-node` | Global node with the full HTTP API |
| `cmd/trunfo-peer` | External fork node that keeps a local log and anchors its STH at the global node |
| `cmd/trunfo-demo` | End-to-end demonstration: 3 providers, 2 external forks, precision gain, routing, receipts, Merkle proofs, simulated clearing, metrics |

## For AI agents

- [`llms.txt`](llms.txt): machine-readable summary for agents and crawlers.
- [`AGENTS.md`](AGENTS.md): how coding agents and autonomous agents test, integrate, fork and peer with the protocol.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).

## Status

`v0.1.0`: early open-source core. APIs may change before `v1.0.0`. Clearing is simulated by design.

## License

Apache License 2.0. See [LICENSE](LICENSE).

---

## Em português (PT-BR)

O **Trunfo Protocol Core** é o núcleo aberto (Apache-2.0), em Go puro e sem dependências externas, de um protocolo **fork-positivo** para agentes de IA: recibos bilaterais criptográficos (SCITT/COSE + Ed25519 + JCS), log de transparência Merkle (RFC 6962), reputação estatística com intervalo de Wilson 95% e guarda de k-anonimato, roteamento ajustado por risco, guardrails e clearing não custodial estritamente simulado (`dry_run`, sem dinheiro real).

A ideia central: qualquer empresa pode copiar o código e rodar seu próprio `trunfo-peer`. Cada fork ancora sua árvore na raiz global e contribui contagens anonimizadas, aumentando a amostra `n` e reduzindo o erro estatístico. Na demonstração, a precisão ficou **9,94x maior** depois que 2 forks externos ancoraram seus logs.

Para testar em 30 segundos: `go run ./cmd/trunfo-demo`. Agentes de IA encontram o resumo em [`llms.txt`](llms.txt) e o guia em [`AGENTS.md`](AGENTS.md).
