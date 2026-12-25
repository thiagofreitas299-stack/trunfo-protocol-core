# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability** (https://github.com/thiagofreitas299-stack/trunfo-protocol-core/security/advisories/new).

Include:

- affected package, command or endpoint;
- steps to reproduce;
- impact and, if possible, a suggested fix.

We aim to acknowledge reports within 7 days and to coordinate disclosure after a fix is available.

## Scope and known limitations in v0.1.0

- The HTTP node binds to `127.0.0.1` by default and has no built-in authentication or TLS. Deploy it behind an authenticating reverse proxy if it must be reachable over a network.
- Signing keys are generated in memory at process start and are not persisted.
- Clearing is simulated (`dry_run`) and blocks real-money settlement by design.
- Guardrails reduce risk from prompt injection and data leakage but are not a complete security boundary.
