# Deployment guide

## Deployment target

This project is a Linux host networking service, not a stateless web app. Deployment requires a Linux machine with a supported WireGuard kernel/userspace implementation, network administration privileges, firewall access, and a carefully reviewed server configuration.

## Build or obtain the container

After a tagged release, the workflow publishes:

```text
ghcr.io/devansh1012007/vpn-golang:<version>
```

The development Dockerfile is `deploy/Dockerfile`. Review its capabilities, health check, exposed UDP port, and runtime user before using it on a production host.

## Host checklist

- Use a dedicated Linux VM or server; test first on a disposable VM.
- Generate server and client key material with `vpnctl`; never commit it.
- Keep `server.json`, the admin token, and the peer store outside the image and under restrictive filesystem permissions.
- Provide the capabilities and device access required by the selected WireGuard backend. The repository's Docker instructions use `NET_ADMIN` and `NET_RAW`; do not grant broader privileges without a reason.
- Open only the configured WireGuard UDP port at the host firewall.
- Keep the administrative API bound to loopback or a private management interface; never expose it publicly.
- Back up peer state and test restart/reconciliation behavior.

## Validation before production

Run unit tests and `vpnd --dry-run`, then verify interface setup, peer registration, packet flow, restart, and firewall teardown in a disposable environment. The documented live integration suite is not a substitute for testing the actual target kernel and network.

## Automated deployment

The repository publishes versioned GHCR images but does not automatically change host networking. Deploy by an operator after reviewing the target configuration and change window. A remote deployment workflow is intentionally not enabled until the target host, secret delivery, and WireGuard privilege model are defined.
