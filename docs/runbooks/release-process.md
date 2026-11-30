# Release Process

`AnoPKI` is pre-1.0. This process creates a reviewed release candidate; it
does not publish packages by itself.

## Enterprise Product Profiles

Enterprise/OpenSSL reuses Community Core and its OpenSSL adapter without a fork.
Enterprise/AnoCrypto-C consumes only the external SDK boundary and remains
production-blocked until trusted SDK and parity evidence exist. Neither profile
permits automatic OpenSSL fallback.

## Preconditions

- Roadmap completed items have been removed from [ROADMAP](../ROADMAP.md).
- Release scope is aligned with
  [Release readiness action plan](../reference/release-readiness-action-plan.md).
- `README.md`, `SECURITY.md`, service docs, and runbooks match behavior.
- No real secrets, private keys, DB dumps, or production certificates are in the
  working tree.
- Owner has decided whether the release is internal-only or public.
- The tag name matches the repository `VERSION` file.

## Build And Test

Run Enterprise supported-Go checks from the repository root:

```powershell
python scripts\test_verify_go_release.py
python scripts\verify-go-release.py --profile full --out-dir .tmp\go-evidence\enterprise-full
python scripts\test_verify_recovery_drill.py
python scripts\verify-recovery-drill.py --out-dir .tmp\recovery-evidence\full
python scripts\test_verify_status_outage_drill.py
python scripts\verify-status-outage-drill.py --out-dir .tmp\status-outage-evidence\full
python scripts\test_verify_audit_replay_drill.py
python scripts\verify-audit-replay-drill.py --out-dir .tmp\audit-replay-evidence\full
python scripts\test_verify_audit_integrity_drill.py
$env:ANOPKI_POSTGRES_TEST_DSN = "postgres://anopki:anopki@localhost:5432/anopki_test?sslmode=disable"
python scripts\verify-audit-integrity-drill.py --require-postgres --out-dir .tmp\audit-integrity-evidence\full
python scripts\test_verify_authorization_boundary.py
python scripts\verify-authorization-boundary.py --out-dir .tmp\authorization-boundary-evidence\full
python scripts\test_verify_issuer_rollover_drill.py
python scripts\verify-issuer-rollover-drill.py --out-dir .tmp\issuer-rollover-evidence\full
python scripts\test_verify_multi_node_reliability.py
python scripts\verify-multi-node-reliability.py --out-dir .tmp\multi-node-evidence\full
python scripts\test_verify_postgres_recovery_drill.py
$env:ANOPKI_POSTGRES_RECOVERY_DSN = "postgres://anopki:anopki@localhost:5432/anopki_recovery_control?sslmode=disable"
python scripts\verify-postgres-recovery-drill.py --out-dir .tmp\postgres-recovery-evidence\full
```

The full profile runs baseline test/vet/build plus race, Staticcheck, gosec,
and govulncheck with pinned versions. Evidence records Enterprise commit and
Community baseline separately. Local output is not commercial release,
AnoCrypto-C SDK/parity, hosted CI, or KCMVP evidence.

Run core checks:

```powershell
$env:OPENSSL_ROOT_DIR = "C:\vcpkg\installed\x64-windows"
cmake -S . -B build -DOPENSSL_ROOT_DIR="$env:OPENSSL_ROOT_DIR"
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

On Windows, `OPENSSL_ROOT_DIR` must point to a root containing
`bin\libcrypto*.dll`. CMake copies detected runtime DLLs beside `anopki-core`.
For direct test execution, either keep those copied DLLs beside test binaries or
prepend that `bin` directory to PATH for the current shell only. Do not modify
global PATH. `scripts\verify-local.ps1` detects common vcpkg locations, applies
a process-local PATH, restores it afterward, and fails early with setup guidance
instead of allowing CTest exit `0xc0000135`.

Run optional smoke checks when tools are available:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\acme-smoke\test-run-certbot-smoke.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1 -Client lego -LegoPath .tmp\lego-bin\lego.exe -StartService -Run
```

Certbot smoke requires Linux/WSL or elevated Windows with certbot installed.

## Release Candidate Checklist

1. Confirm `git status --short` contains only intended files.
2. Run `git diff --check`.
3. Run the root README quickstart smoke checklist.
4. Confirm the Community release checklist:
   - docs validation passed,
   - service contract validation passed,
   - core CLI contract validation passed,
   - secret baseline scan passed,
   - Go service tests and build passed,
   - CMake configure/build and CTest passed,
   - compatibility matrix evidence is current,
   - known gaps are recorded.
5. Review endpoint, config, migration, and runbook changes.
6. Record exact verification commands and results in `CHANGELOG.md` or release
   notes.
7. Record known gaps from [ROADMAP](../ROADMAP.md), especially compatibility
   matrix updates and deferred EAB/DNS-01 conditions.
8. Attach the GitHub Actions run URL for `.github/workflows/ci.yml`. If this
   repository is published on GitHub, add a README badge/link using the
   canonical remote slug:

   ```markdown
   [![CI](https://github.com/OWNER/REPO/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/ci.yml)
   ```

9. Attach compatibility evidence from
   [ACME client compatibility](../acme-client-compatibility.md) when ACME
   behavior changed.
10. Attach RFC 8555 evidence from
   [ACME conformance](../acme-rfc8555-conformance.md) when ACME behavior
   changed.
11. Attach route/OpenAPI, operation ID, path/query parameter, config/docs, API error
   mapping, docs validation, and secret baseline scan evidence from CI.
12. Hold internal candidate execution until the owner separately approves an
    isolated private runner and restricted evidence vault. Record the exact
    candidate commit and evidence location in the approved private channel.
    Required evidence includes validated service/core archives, full-profile
    `anopki-enterprise-go-verification.tar.gz`,
    `anopki-recovery-verification.tar.gz`,
    `anopki-status-outage-verification.tar.gz`,
    `anopki-audit-replay-verification.tar.gz`,
    `anopki-audit-integrity-verification.tar.gz`,
    `anopki-authorization-boundary-verification.tar.gz`,
    `anopki-issuer-rollover-verification.tar.gz`,
    `anopki-postgres-recovery-verification.tar.gz`,
    `anopki-multi-node-verification.tar.gz`, `anopki-backend-info.json`,
    `anopki-release-metadata.json`, `SHA256SUMS`, CycloneDX SBOM, and
    `SIGNING-STATUS.txt`. Enterprise/OpenSSL metadata must record
    `anocrypto_used=false`, `fallback_enabled=false`, `fallback_used=false`, and
    `kcmvp_status=not_applicable` without raw `key_ref` values. The manual dry-run
    route is historical. Do not manually dispatch `.github/workflows/release.yml`.
    Its preflight fails manual runs before checkout, package generation, or
    artifact upload. If the approved private runner or vault is unavailable,
    keep internal validation on hold.
13. Copy and complete the compatibility evidence template from
   [Release evidence](../reference/release-evidence.md).
14. Keep candidate-specific command results, known gaps, and tag blockers in a
    versioned evidence draft such as
    [v0.1.0-alpha.0 candidate evidence](../reference/release-candidate-v0.1.0-alpha.0.md).

## Version Metadata

Builds should set:

- `serviceVersion`
- `serviceCommit`
- `serviceBuildTime`

The release workflow reads `VERSION`, checks that the tag without leading `v`
matches it, and injects the value into `serviceVersion`.

The publish job is not reachable from `workflow_dispatch`. It runs only for a
matching `v*` tag push, rejects tags without an embedded PGP or SSH signature,
and uses the protected `release` environment before write/OIDC permissions are
available. Configure required reviewers for that environment before any release
tag is pushed.

Verify the running service reports the expected values:

```powershell
curl.exe http://localhost:8080/version
```

## Approval

Before tagging or distributing:

- security-sensitive changes reviewed,
- deployment and rollback plan reviewed,
- backup and restore path confirmed,
- owner accepts remaining roadmap gaps,
- MPL-2.0 license status confirmed.

## Post-Release

1. Monitor `/readyz`, audit failures, outbox dead letters, expiration scan
   results, CRL publication, and OCSP health.
2. Record any release-specific operational notes in the next release candidate.
3. Move completed roadmap items out of the future roadmap.
