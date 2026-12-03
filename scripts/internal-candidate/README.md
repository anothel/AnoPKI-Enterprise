# Private candidate final-output index

K-INDEX records the bytes present at handoff for the
`enterprise-openssl/internal-validation` profile. Use it offline on an isolated,
quiescent private Linux scratch directory dedicated to one candidate. Keep the
directory under the custody of a single writer for the entire operation. The
validator checks for observable changes while it works. Run existing package,
release artifact, checksum and SBOM validators before indexing authorized
candidate output.

## Generate and verify

Use the exact approved Enterprise source SHA and the frozen Community baseline
`ab9d76597df93ac1ac8b7938f4d25ba64f59f8dc`. The Enterprise SHA in these examples
is synthetic. Set `CANDIDATE_DIR` to the scratch directory.

```sh
python3 scripts/internal-candidate/validate-private-output.py generate \
  --root "$CANDIDATE_DIR" \
  --profile enterprise-openssl/internal-validation \
  --enterprise-commit 0123456789abcdef0123456789abcdef01234567 \
  --community-baseline-commit ab9d76597df93ac1ac8b7938f4d25ba64f59f8dc
```

Generation creates `final-output-index.json` using an exclusive temporary file
and atomic publication. Start with exactly the required artifacts and no
existing index. On success the command prints the lowercase SHA-256 of the
index. Record that digest in the separate approved custody receipt and keep the
receipt outside the indexed root.

```sh
python3 scripts/internal-candidate/validate-private-output.py verify \
  --root "$CANDIDATE_DIR" \
  --profile enterprise-openssl/internal-validation \
  --enterprise-commit 0123456789abcdef0123456789abcdef01234567 \
  --community-baseline-commit ab9d76597df93ac1ac8b7938f4d25ba64f59f8dc \
  --expected-index-sha256 "$RECEIPT_SHA256"
```

Verification is read-only. It recomputes the complete inventory and compares its
canonical bytes with the supplied index. It also compares the digest with the
custody receipt when `--expected-index-sha256` is supplied. Use the receipt to
verify custody. Verification without it establishes consistency within the
directory.

## Output contract

- The 14 legacy payload basenames and their existing `SHA256SUMS` are required.
  The checksum file covers exactly those payloads.
- The remaining required files are `anopki.sbom.cdx.json`,
  `anopki-enterprise-openssl-internal.zip`, its
  `anopki-enterprise-openssl-internal.zip.sha256` and
  `anopki-enterprise-openssl-internal.build.json` sidecars,
  `SIGNING-STATUS.txt`, `toolchain-lock.json`, `dependency-scan.json` and
  `license-review.json`. Signing status is the exact line `unsigned/internal`
  or the repository's historical unsigned dry-run sentence, followed by LF.
  The ZIP sidecars bind its exact basename, digest and size, the source and
  baseline SHAs, and the package manifest digest.
- The three additional JSON sidecars each carry `schema_version` (integer
  `1`), `profile`, `enterprise_commit` and `community_baseline_commit`.
  `toolchain-lock.json` also carries `tools`, a nonempty array of records with
  `name`, `version` and lowercase `sha256`. `dependency-scan.json` also carries
  `status` of `completed`. `license-review.json` also carries `status` of
  `reviewed`. These fields record that the activity occurred. The approved
  scan evidence, findings, license evidence and rights require separate review.
- The index repeats these four identity fields and lists 23 `artifacts` sorted
  by exact basename. Each record has `path`, integer byte `size` and lowercase
  `sha256`. The index uses compact ASCII JSON with sorted object keys and one
  terminal LF. Its own digest belongs in the external receipt.
- Entries must be nonempty, single-link regular files. The root and its parent
  path must be free of symlinks and traversal components. Unknown entries and
  case variants fail validation. Each archive is capped at 512 MiB, the SBOM
  at 8 MiB, the index at 16 KiB, other metadata at 1 MiB and the whole input at
  2 GiB. Archive bytes are streamed without extraction. Keep raw logs,
  databases, private keys, JWS and all unlisted output outside the root.

The index covers file integrity. Independently verify archive members, access
controls, retention, and restoration under the approved private K/V3–V5
procedure. The repository fixtures use harmless bytes and exercise index
behavior only.

```sh
python3 -B scripts/internal-candidate/test_validate_private_output.py
```
