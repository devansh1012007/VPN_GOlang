# Contributing

Thanks for taking an interest in the WireGuard VPN control-plane project. Contributions should improve correctness, operability, or security without weakening the project's safety boundaries.

## Before making a change

- For a substantial feature or architectural change, open an issue first so the scope and compatibility impact can be discussed.
- Keep pull requests focused and explain the operational problem being solved.
- Update the relevant documentation, threat-model notes, ADRs, or runbook when behavior changes.

## Local verification

Run the build and unit-test targets before opening a pull request:

```bash
make build test
go vet ./...
```

The live integration suite changes host networking and requires Linux kernel and network privileges. Run it only in a disposable VM:

```bash
RUN_INTEGRATION=1 scripts/integration-check.sh
```

Do not run privileged integration tests on a workstation or production host.

## Security and compatibility expectations

- Do not implement custom tunnel cryptography. Keep cryptographic operations delegated to WireGuard and its supported tooling.
- Preserve dry-run behavior, deterministic firewall rendering, atomic peer-store writes, and redaction of private key material.
- Add tests for error paths, restart behavior, malformed input, and partial network-state failures.
- Never commit private keys, admin tokens, real peer configurations, or production network details.

## Pull requests

Include the rationale, implementation summary, tests executed, operational impact, and any known limitations. Mark tests that require a privileged Linux VM as not run when they were not executed.