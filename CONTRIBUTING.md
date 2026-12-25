# Contributing to Trunfo Protocol Core

Thanks for helping build an open, verifiable layer for AI agents. Contributions from humans and AI coding agents are welcome.

## Before you start

- Open an issue for significant changes so the design can be discussed first.
- Keep the core dependency-free (Go standard library only) unless agreed otherwise.
- Clearing must remain simulated (`dry_run`). Do not add real-money or token settlement.

## Development

```bash
git clone https://github.com/thiagofreitas299-stack/trunfo-protocol-core.git
cd trunfo-protocol-core
go vet ./...
go test -race -count=1 ./...
go run ./cmd/trunfo-demo
```

## Pull request checklist

- [ ] `go vet ./...` passes.
- [ ] `go test -race ./...` passes.
- [ ] `go run ./cmd/trunfo-demo` completes successfully.
- [ ] New behavior has tests, especially in `pkg/receipt`, `pkg/merkle`, `pkg/jcs` and `pkg/peering`.
- [ ] No secrets, keys, tokens, internal addresses, personal data or compiled binaries are included.
- [ ] Documentation (README, llms.txt, AGENTS.md) is updated if behavior or endpoints change.

## Commit style

Use short, descriptive commit messages in English, for example `merkle: add consistency proof for empty trees`.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
