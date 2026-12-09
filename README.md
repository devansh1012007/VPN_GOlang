# WireGuard VPN Control Plane in Go

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[![CI](https://github.com/devansh1012007/VPN_GOlang/actions/workflows/ci.yml/badge.svg)](https://github.com/devansh1012007/VPN_GOlang/actions/workflows/ci.yml)
[![Release workflow](https://github.com/devansh1012007/VPN_GOlang/actions/workflows/.github/workflows/release.yml/badge.svg)](https://github.com/devansh1012007/VPN_GOlang/actions/workflows/.github/workflows/release.yml)

A Linux-oriented VPN management platform built around **WireGuard**, with a Go daemon, operator CLI, and loopback-only administrative API. It focuses on the control plane around a WireGuard interface: peer lifecycle, address allocation, firewall state, durable configuration, and safe operational workflows.

> **Cryptography boundary:** this project does not implement tunnel cryptography. WireGuard provides the tunnel cryptography; the project uses the WireGuard tooling and control interfaces to manage configuration and peers.

## Runtime screenshot

The following capture is generated from the real `vpnctl help` command in CI.

![vpnctl CLI help output](docs/screenshots/vpnctl-cli.png)

## What it provides

| Component | Responsibility |
|---|---|
| `vpnd` | Reconciles the WireGuard interface, peers, IP allocation, firewall rules, and kernel forwarding settings. |
| `vpnctl` | Initializes server/client configuration, creates client configuration files, registers peers, and displays redacted configuration. |
| Admin API | Exposes status and peer-management operations over a loopback-bound, bearer-token-protected REST API. |
| Peer store | Persists peer state with atomic file replacement and restrictive file permissions. |

### Operational features

- **Peer lifecycle management:** create, configure, reconcile, and remove peers through `wgctrl`.
- **Address management:** allocates addresses from the configured VPN subnet and restores allocations from persisted peer state after restart.
- **Firewall orchestration:** renders deterministic, idempotent iptables rules for forwarding and NAT.
- **Plan before apply:** `vpnd --dry-run` reports the intended network changes without mutating the host.
- **Safer administration:** loopback API binding, bearer-token authentication, redacted configuration display, and graceful shutdown.
- **Deployment artifacts:** systemd unit, Dockerfile, CI workflow, threat model, architecture notes, ADRs, and operator runbook.

## Architecture

```mermaid
flowchart LR
    CLI["vpnctl"] -->|admin requests| API["Loopback REST API"]
    API --> DAEMON["vpnd orchestrator"]
    DAEMON --> WG["WireGuard interface"]
    DAEMON --> IPAM["IP address manager"]
    DAEMON --> FW["iptables / forwarding"]
    DAEMON --> STORE["Atomic peer store"]
    DAEMON --> SYS["Kernel settings"]
```

The API and daemon are part of the host control plane; the data-plane tunnel is handled by WireGuard in the Linux kernel.

## Quick start

The commands below build and test the project, generate configuration, and preview the server-side plan. Applying the plan changes host networking and requires the appropriate Linux capabilities.

```bash
make build test

./build/vpnctl init-server \
  --output server.json \
  --token-path token \
  --store peers.json

# Review the planned changes first. This does not mutate the host.
./build/vpnd --config server.json --dry-run

# Apply on a Linux host with the required network privileges.
sudo ./build/vpnd --config server.json
```

On a client machine:

```bash
./build/vpnctl init-client \
  --name laptop \
  --output laptop.conf \
  --server-endpoint <server-ip> \
  --server-public-key <server-public-key>

VPND_TOKEN="$(cat token)" ./build/vpnctl register \
  --name laptop \
  --public-key <client-public-key>
```

See [`docs/runbook.md`](docs/runbook.md) for operational setup, configuration, and recovery guidance.

## Validation and current limits

The repository's execution record reports successful `go build ./...`, `go vet ./...`, and `go test ./...` runs. The exact environment and remaining work are tracked in [`EXECUTION_PLAN.md`](EXECUTION_PLAN.md).

Live kernel integration is deliberately separate from unit testing. The WireGuard/iptables integration suite is gated and **has not been verified in the development sandbox**; it requires a disposable Linux VM with the relevant kernel module and network privileges:

```bash
RUN_INTEGRATION=1 scripts/integration-check.sh
```

Treat the project as an engineering implementation under validation, not as a security-audited VPN distribution. Review the [STRIDE threat model](docs/) and execution debt ledger before using it on a network that matters.

## Engineering documentation

- [Execution plan and validation ledger](EXECUTION_PLAN.md)
- [Architecture, threat model, ADRs, and runbook](docs/)
- [Agent and review conventions](AGENTS.md)
- [Build targets](Makefile)

## Project governance

- [Contributing guidelines](CONTRIBUTING.md)
- [Security policy and private vulnerability reporting](SECURITY.md)

## License

This project is licensed under the **MIT License**. You may use, modify, distribute, and sublicense the project in accordance with the terms in [`LICENSE`](LICENSE).

Third-party dependencies, model weights, datasets, and other bundled assets may be governed by separate licenses. See their respective notices and terms.

## Repository metadata, releases, and deployment

- [GitHub About description and topic tags](.github/REPOSITORY_METADATA.md)
- [Release process](RELEASE.md) · [Changelog](CHANGELOG.md)
- [Deployment guide](DEPLOYMENT.md)
- [CI workflow](.github/workflows/)
- [Dependency update automation](.github/dependabot.yml)
