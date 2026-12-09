# Release process

1. Merge the intended release changes to `main` and confirm the CI workflow is green.
2. Review `EXECUTION_PLAN.md` and the remaining live-integration debt. Run privileged integration checks only in a disposable Linux VM.
3. Update this changelog and the version number in the release notes.
4. Create and push an annotated SemVer tag:

   ```bash
   git tag -a v0.1.0 -m "VPN Go v0.1.0"
   git push origin v0.1.0
   ```

The tag workflow reruns build, vet, and race-enabled tests, creates Linux x86-64 `vpnd`/`vpnctl` binaries, publishes `ghcr.io/devansh1012007/vpn-golang`, and creates a GitHub Release.

Do not use a release as evidence of production security certification. Live kernel integration and an operational security review remain separate gates.
