# Security Policy

## Scope

This repository manages WireGuard interfaces, peer configuration, host networking, firewall rules, and an administrative API. Security-relevant reports include authentication bypasses, privilege-boundary failures, peer/key exposure, unsafe firewall reconciliation, state corruption, and vulnerabilities in supported dependencies.

## Reporting a vulnerability

Please do not publish exploit details, credentials, private keys, or affected network configurations in a public issue.

Use GitHub's **Private vulnerability reporting / Security Advisories** for this repository when that feature is enabled. If it is not enabled, contact the maintainer through the GitHub profile and request a private reporting channel before sharing technical details.

Include the affected commit or version, impact, prerequisites, a minimal reproduction, and any suggested mitigation. Do not include real customer or peer data.

## Security expectations

- WireGuard is responsible for tunnel cryptography; this project must not introduce custom cryptographic protocols.
- Treat server configuration, peer stores, private keys, and admin tokens as sensitive.
- Run privileged integration tests only in disposable Linux environments.
- A passing unit suite is not a security audit. Review the STRIDE threat model and operational debt ledger before deployment.

## Supported versions

The default branch is the only development line. No formal release-support or patch-SLA commitment is currently published.