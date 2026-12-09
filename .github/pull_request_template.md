## Problem
Describe the operational or engineering problem this change addresses.

## Change
- 

## Safety and networking impact
- [ ] Dry-run behavior is preserved or updated with tests.
- [ ] Firewall/network mutations are deterministic and reversible.
- [ ] Secrets, private keys, and admin tokens are never logged or committed.
- [ ] No custom tunnel cryptography was introduced.

## Verification
- [ ] `go build ./...`
- [ ] `go vet ./...`
- [ ] `go test ./... -count=1 -race`
- [ ] Privileged integration tests run only in a disposable Linux VM (or clearly marked not run).

## Operational notes
Configuration changes, migration/upgrade steps, rollback notes, and known limitations:
