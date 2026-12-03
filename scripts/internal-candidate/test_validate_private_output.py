#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Synthetic offline fixtures for the private candidate index."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("validate-private-output.py")
ENTERPRISE = "0123456789abcdef" * 2 + "01234567"
COMMUNITY = "ab9d76597df93ac1ac8b7938f4d25ba64f59f8dc"
PROFILE = "enterprise-openssl/internal-validation"
INDEX = "final-output-index.json"
ZIP = "anopki-enterprise-openssl-internal.zip"
BUILD = "anopki-enterprise-openssl-internal.build.json"
BACKEND = "anopki-backend-info.json"
RELEASE = "anopki-release-metadata.json"
MANIFEST = "package-manifest.json"
LEGACY = (
    "anopki-service-v0.1.0-alpha.0-linux-amd64.tar.gz",
    "anopki-core-v0.1.0-alpha.0-linux-amd64.tar.gz",
    "anopki-enterprise-go-verification.tar.gz",
    "anopki-recovery-verification.tar.gz",
    "anopki-status-outage-verification.tar.gz",
    "anopki-audit-replay-verification.tar.gz",
    "anopki-audit-integrity-verification.tar.gz",
    "anopki-authorization-boundary-verification.tar.gz",
    "anopki-issuer-rollover-verification.tar.gz",
    "anopki-postgres-recovery-verification.tar.gz",
    "anopki-multi-node-verification.tar.gz",
    BACKEND,
    RELEASE,
    MANIFEST,
)
FINAL = (*LEGACY, "SHA256SUMS", "anopki.sbom.cdx.json", ZIP, ZIP + ".sha256",
         BUILD, "SIGNING-STATUS.txt", "toolchain-lock.json", "dependency-scan.json",
         "license-review.json")
IDENTITY = {
    "schema_version": 1, "profile": PROFILE,
    "enterprise_commit": ENTERPRISE, "community_baseline_commit": COMMUNITY,
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PrivateOutputTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "candidate"
        self.root.mkdir()
        for name in (*LEGACY[:11], ZIP):
            (self.root / name).write_bytes(("synthetic " + name + "\n").encode())
        common = dict(edition="enterprise", product_profile="enterprise-openssl", fallback_enabled=False)
        backend = dict(
            id="openssl", dependency="OpenSSL", version="fixture", readiness="ready",
            capabilities=["fixture"], abi_version=1, build_fingerprint="fixture",
        )
        self.write_json(BACKEND, dict(common, selected_backend="openssl", **{
            "backend_" + key: value for key, value in backend.items()
        }))
        product = dict(common, schema_version=1, product="AnoPKI Enterprise",
                       production_ready=False, fallback_used=False)
        self.write_json(RELEASE, dict(
            product, version="0.1.0-alpha.0", commit=ENTERPRISE, build_time="2026-01-01T00:00:00Z",
            selected_backend="openssl", anocrypto_used=False, backend=backend,
            kcmvp_status="not_applicable", key_provider_policy={
                "supported_classes": ["file"], "file_provider_exportability": "exportable",
                "file_provider_allowed_in_production": False,
                "core_signing_evidence_required": True, "automatic_provider_fallback": False,
            },
        ))
        self.write_json(MANIFEST, dict(
            product, enterprise_commit=ENTERPRISE, community_baseline_commit=COMMUNITY,
            package_class="internal-validation", archive_format="zip",
            customer_distribution_authorized=False, commercial_license_status="incomplete",
            selected_adapter="openssl", kcmvp_status="not_validated", source_date_epoch=0,
            dependency_inventory_sha256="1" * 64, third_party_notices_sha256="2" * 64,
            files=[{"path": "VERSION", "mode": "0644", "size": 1, "sha256": "3" * 64,
                    "ownership": "fixture", "license_expression": "MPL-2.0",
                    "distribution_scope": "internal-validation"}],
            licenses=[{"component": "fixture", "license_expression": "MPL-2.0",
                       "license_file": "LICENSES/MPL-2.0.txt", "evidence_status": "fixture"}],
            notices=["LICENSES/MPL-2.0.txt"],
        ))
        self.checksums()
        zip_bytes = (self.root / ZIP).read_bytes()
        (self.root / (ZIP + ".sha256")).write_text(f"{digest(zip_bytes)}  {ZIP}\n", encoding="ascii")
        self.write_json(BUILD, {
            "archive_filename": ZIP, "archive_sha256": digest(zip_bytes),
            "archive_size": len(zip_bytes), "archive_format": "zip", "reproducible": True,
            "enterprise_commit": ENTERPRISE, "community_baseline_commit": COMMUNITY,
            "package_manifest_sha256": digest((self.root / MANIFEST).read_bytes()),
        })
        self.write_json("anopki.sbom.cdx.json", {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"type": "library", "name": "fixture"}],
        })
        (self.root / "SIGNING-STATUS.txt").write_bytes(b"unsigned/internal\n")
        self.write_json("toolchain-lock.json", dict(IDENTITY, tools=[
            {"name": "fixture", "version": "0.0.0", "sha256": "3" * 64},
        ]))
        self.write_json("dependency-scan.json", dict(IDENTITY, status="completed"))
        self.write_json("license-review.json", dict(IDENTITY, status="reviewed"))

    def write_json(self, name, value):
        (self.root / name).write_text(json.dumps(value), encoding="utf-8")

    def change_json(self, name, **fields):
        value = json.loads((self.root / name).read_bytes())
        value.update(fields)
        self.write_json(name, value)
        if name in LEGACY:
            self.checksums()

    def checksums(self):
        # Order is deliberately independent of the final index's canonical order.
        (self.root / "SHA256SUMS").write_text("".join(
            f"{digest((self.root / name).read_bytes())}  {name}\n" for name in LEGACY
        ), encoding="ascii")

    def cli(self, mode="generate", *extra, root=None, enterprise=ENTERPRISE,
            community=COMMUNITY, profile=PROFILE):
        return subprocess.run(
            [sys.executable, str(SCRIPT), mode, "--root", str(root or self.root),
             "--profile", profile, "--enterprise-commit", enterprise,
             "--community-baseline-commit", community, *extra],
            capture_output=True, text=True, check=False, timeout=5,
        )

    def assert_rejected(self, result):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(str(self.root), result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_canonical_inventory_and_receipt(self):
        original = (self.root / "SHA256SUMS").read_bytes()
        expected = dict(IDENTITY, artifacts=[
            {"path": name, "size": len((self.root / name).read_bytes()),
             "sha256": digest((self.root / name).read_bytes())}
            for name in sorted(FINAL)
        ])
        oracle = (json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n").encode()
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, digest(oracle) + "\n")
        self.assertEqual((self.root / INDEX).read_bytes(), oracle)
        verified = self.cli("verify", "--expected-index-sha256", digest(oracle))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(verified.stdout, result.stdout)
        self.assertEqual((self.root / "SHA256SUMS").read_bytes(), original)
        self.assertEqual(len(original.splitlines()), 14)
        self.assert_rejected(self.cli())  # Existing index is never overwritten.
        self.assertEqual((self.root / INDEX).read_bytes(), oracle)
        (self.root / INDEX).unlink()
        self.assertEqual(self.cli().stdout, result.stdout)
        self.assertEqual((self.root / INDEX).read_bytes(), oracle)

    def test_wrong_identities(self):
        for args in (
            {"enterprise": "f" * 40}, {"enterprise": ENTERPRISE.upper()},
            {"community": "f" * 40}, {"profile": "enterprise-openssl/customer-release"},
            {"profile": "enterprise-anocrypto-c/internal-validation"},
        ):
            with self.subTest(args=args):
                self.assert_rejected(self.cli(**args))
        self.assertFalse((self.root / INDEX).exists())

    def test_unsafe_or_extra_root_entries(self):
        for name in ("RAW-SECRET.log", LEGACY[0].upper(), ZIP + ".signature", ".stale.tmp"):
            with self.subTest(name=name):
                path = self.root / name
                path.touch()
                result = self.cli()
                self.assert_rejected(result)
                self.assertNotIn(name, result.stderr)
                path.unlink()
        target = self.root / ZIP
        original = target.read_bytes()
        for kind in ("missing", "symlink", "directory", "fifo", "hardlink"):
            with self.subTest(kind=kind):
                target.unlink()
                if kind == "symlink":
                    target.symlink_to(self.root / LEGACY[0])
                if kind == "directory":
                    target.mkdir()
                if kind == "fifo":
                    os.mkfifo(target)
                if kind == "hardlink":
                    os.link(self.root / LEGACY[0], target)
                self.assert_rejected(self.cli())
                if kind == "directory":
                    target.rmdir()
                elif kind != "missing":
                    target.unlink()
                target.write_bytes(original)
        alias = self.root.parent / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.assert_rejected(self.cli(root=alias))
        self.assert_rejected(self.cli(root=alias / ".." / self.root.name))
        self.assertFalse((self.root / INDEX).exists())

    def test_bad_checksums(self):
        target = self.root / "SHA256SUMS"
        original = target.read_bytes()
        lines = original.splitlines(keepends=True)
        for corrupt in (b"".join(lines[1:]), original + lines[0],
                        original + b"0" * 64 + b"  " + ZIP.encode() + b"\n",
                        original.replace(b"  anopki-service", b"  ../anopki-service"),
                        b"0" * 64 + original[64:]):
            with self.subTest(corrupt=corrupt[:65]):
                target.write_bytes(corrupt)
                self.assert_rejected(self.cli())
        self.assertFalse((self.root / INDEX).exists())

    def test_malformed_or_claiming_sidecars(self):
        for name, fields in (
            (BUILD, {"archive_size": True}), (BUILD, {"archive_size": 0}),
            (BUILD, {"package_manifest_sha256": "0" * 64}),
            (BUILD, {"archive_filename": "../" + ZIP}),
            (BUILD, {"extra": True}),
            (MANIFEST, {"customer_distribution_authorized": True}),
            (MANIFEST, {"package_class": "customer-release"}),
            (RELEASE, {"anocrypto_used": True}),
            (BACKEND, {"selected_backend": "anocrypto-c"}),
            (BACKEND, {"backend_dependency": "AnoCrypto-C SDK"}),
            (RELEASE, {"commercial_release_authorized": True}),
            ("dependency-scan.json", {"status": None}),
            ("license-review.json", {"customer_distribution_authorized": False}),
            ("anopki.sbom.cdx.json", {"metadata": {"component": {"purl": "pkg:generic/anocrypto-c"}}}),
            ("anopki.sbom.cdx.json", {"metadata": {"commercial_release_authorized": True}}),
            ("anopki.sbom.cdx.json", {"metadata": {"package_class": "customer-release"}}),
            ("anopki.sbom.cdx.json", {"properties": [
                {"name": "anopki:product_profile", "value": "enterprise-anocrypto-c"},
            ]}),
            ("toolchain-lock.json", {"tools": [
                {"name": "Tool", "version": "1", "sha256": "a" * 64},
                {"name": "tool", "version": "1", "sha256": "a" * 64},
            ]}),
        ):
            with self.subTest(name=name, fields=fields):
                original = (self.root / name).read_bytes()
                self.change_json(name, **fields)
                self.assert_rejected(self.cli())
                (self.root / name).write_bytes(original)
                self.checksums()
        scan = self.root / "dependency-scan.json"
        original = scan.read_bytes()
        for corrupt in (b"{}", b'{"status":"failed",' + original[1:], b"\xff",
                        b'{"status": NaN}', b"[" * 2000 + b"]" * 2000):
            scan.write_bytes(corrupt)
            self.assert_rejected(self.cli())
        scan.write_bytes(original)
        sign = self.root / "SIGNING-STATUS.txt"
        original = sign.read_bytes()
        sign.write_bytes(b"Signing pending: tag-only publish job must sign these artifacts.\n")
        self.assert_rejected(self.cli())
        sign.write_bytes(original)
        with (self.root / (ZIP + ".sha256")).open("ab") as stream:
            stream.write(b"extra\n")
        self.assert_rejected(self.cli())

    def test_consistent_metadata_cannot_claim_customer_scope_or_sdk_use(self):
        manifest = json.loads((self.root / MANIFEST).read_bytes())
        original = (self.root / MANIFEST).read_bytes()
        for scope in ("customer-release", "external-sdk-not-copied"):
            with self.subTest(scope=scope):
                manifest["files"][0]["distribution_scope"] = scope
                self.write_json(MANIFEST, manifest)
                self.checksums()
                self.change_json(BUILD, package_manifest_sha256=digest((self.root / MANIFEST).read_bytes()))
                self.assert_rejected(self.cli())
        (self.root / MANIFEST).write_bytes(original)
        self.checksums()
        self.change_json(BUILD, package_manifest_sha256=digest(original))

        release = json.loads((self.root / RELEASE).read_bytes())
        release["backend"]["dependency"] = "AnoCrypto-C SDK"
        self.change_json(RELEASE, backend=release["backend"])
        self.change_json(BACKEND, backend_dependency="AnoCrypto-C SDK")
        self.assert_rejected(self.cli())

    def test_verify_rejects_index_or_payload_changes(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        path = self.root / INDEX
        original = path.read_bytes()
        for field, value in (("size", True), ("size", 0), ("sha256", "F" * 64),
                             ("path", "../outside"), ("path", "/outside"),
                             ("path", r"folder\outside"), ("path", "C:outside"),
                             ("path", INDEX), ("path", "anopki.sbom.cdx.json")):
            with self.subTest(field=field, value=value):
                index = json.loads(original)
                index["artifacts"][0][field] = value
                path.write_text(json.dumps(index, sort_keys=True, separators=(",", ":")) + "\n")
                self.assert_rejected(self.cli("verify"))
        for corrupt in (original.replace(b'"schema_version":1', b'"schema_version":1.0'),
                        b'{"profile":"wrong",' + original[1:], original + b"\n"):
            path.write_bytes(corrupt)
            self.assert_rejected(self.cli("verify"))
        path.write_bytes(original)
        self.assert_rejected(self.cli("verify", "--expected-index-sha256", "0" * 64))
        sbom = self.root / "anopki.sbom.cdx.json"
        sbom.write_bytes(sbom.read_bytes().replace(b"fixture", b"changed"))
        self.assert_rejected(self.cli("verify"))  # Same size, valid metadata, different digest.

    def test_size_bounds_and_missing_index(self):
        self.assert_rejected(self.cli("verify"))
        module = self.load_script()
        for limit in ("MAX_ARCHIVE_BYTES", "MAX_METADATA_BYTES", "MAX_TOTAL_BYTES"):
            with self.subTest(limit=limit), mock.patch.object(module, limit, 8):
                with self.assertRaisesRegex(module.InvalidOutput, "size"):
                    module.run("generate", self.root, PROFILE, ENTERPRISE, COMMUNITY)
        self.assertFalse((self.root / INDEX).exists())

    def load_script(self):
        spec = importlib.util.spec_from_file_location("private_output", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_detected_mutation_aborts_publish(self):
        module = self.load_script()
        original = module.read_artifact

        def mutate(fd, name, snapshot, **kwargs):
            result = original(fd, name, snapshot, **kwargs)
            if name == ZIP:
                target = self.root / ZIP
                target.write_bytes(target.read_bytes().replace(b"synthetic", b"modified!"))
            return result

        with mock.patch.object(module, "read_artifact", side_effect=mutate):
            with self.assertRaisesRegex(module.InvalidOutput, "changed"):
                module.run("generate", self.root, PROFILE, ENTERPRISE, COMMUNITY)
        self.assertEqual(set(os.listdir(self.root)), set(FINAL))

    def test_failed_temp_sync_cleans_up(self):
        module = self.load_script()
        with mock.patch.object(module.os, "fsync", side_effect=OSError):
            with self.assertRaises(OSError):
                module.run("generate", self.root, PROFILE, ENTERPRISE, COMMUNITY)
        self.assertEqual(set(os.listdir(self.root)), set(FINAL))

    def test_publish_failure_cleans_exclusive_temp_and_keeps_existing_index(self):
        module = self.load_script()

        def competing_index(src, dst, **kwargs):
            self.assertEqual(stat.S_IMODE((self.root / src).stat().st_mode), 0o600)
            (self.root / dst).write_bytes(b"competing index")
            raise FileExistsError()

        with mock.patch.object(module.os, "link", side_effect=competing_index):
            with self.assertRaises(FileExistsError):
                module.run("generate", self.root, PROFILE, ENTERPRISE, COMMUNITY)
        self.assertEqual(set(os.listdir(self.root)), {*FINAL, INDEX})
        self.assertEqual((self.root / INDEX).read_bytes(), b"competing index")


if __name__ == "__main__":
    unittest.main()
