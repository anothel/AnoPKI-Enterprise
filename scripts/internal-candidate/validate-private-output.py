#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Inventory the fixed final output of a private Enterprise/OpenSSL candidate."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import sys


PROFILE = "enterprise-openssl/internal-validation"
FROZEN_COMMUNITY = "ab9d76597df93ac1ac8b7938f4d25ba64f59f8dc"
VERSION = "0.1.0-alpha.0"
INDEX = "final-output-index.json"
ZIP = "anopki-enterprise-openssl-internal.zip"
ZIP_CHECKSUM = ZIP + ".sha256"
BUILD = "anopki-enterprise-openssl-internal.build.json"
BACKEND = "anopki-backend-info.json"
RELEASE = "anopki-release-metadata.json"
MANIFEST = "package-manifest.json"
SBOM = "anopki.sbom.cdx.json"
CHECKSUMS = "SHA256SUMS"
SIGNING = "SIGNING-STATUS.txt"
TOOLCHAIN = "toolchain-lock.json"
SCAN = "dependency-scan.json"
LICENSE = "license-review.json"

ARCHIVES = {
    f"anopki-service-v{VERSION}-linux-amd64.tar.gz",
    f"anopki-core-v{VERSION}-linux-amd64.tar.gz",
    "anopki-enterprise-go-verification.tar.gz",
    "anopki-recovery-verification.tar.gz",
    "anopki-status-outage-verification.tar.gz",
    "anopki-audit-replay-verification.tar.gz",
    "anopki-audit-integrity-verification.tar.gz",
    "anopki-authorization-boundary-verification.tar.gz",
    "anopki-issuer-rollover-verification.tar.gz",
    "anopki-postgres-recovery-verification.tar.gz",
    "anopki-multi-node-verification.tar.gz",
}
LEGACY = ARCHIVES | {BACKEND, RELEASE, MANIFEST}
ARTIFACTS = LEGACY | {CHECKSUMS, SBOM, ZIP, ZIP_CHECKSUM, BUILD, SIGNING, TOOLCHAIN, SCAN, LICENSE}
OPAQUE = ARCHIVES | {ZIP}

MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_METADATA_BYTES = 1024 * 1024
MAX_SBOM_BYTES = 8 * 1024 * 1024
MAX_INDEX_BYTES = 16 * 1024
CHUNK_BYTES = 128 * 1024
SHA1 = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
CHECKSUM_LINE = re.compile(rb"([0-9a-f]{64})  ([A-Za-z0-9._-]+)")
INTERNAL_FILE_SCOPES = {
    "internal-validation", "private-evidence", "internal-validation-test-only",
    "build-only-not-redistributed", "candidate-customer-documentation",
    "source-available-subject-to-mpl", "external-runtime-dependency",
    "external-build-and-runtime-dependencies",
}
UNSIGNED = {
    b"unsigned/internal\n",
    b"Signing skipped: manual dry-run has no publishing or signing authority.\n",
}


class InvalidOutput(Exception):
    """An input failed validation. Messages contain only fixed labels."""


def require(condition, message):
    if not condition:
        raise InvalidOutput(message)


@contextmanager
def open_root(root):
    # Walk every component with no-follow, including parents of the supplied root.
    require(all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")),
            "directory-relative no-follow I/O is required")
    require(".." not in root.parts, "unsafe output root")
    root = Path.cwd() / root
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for component in root.parts[1:]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def file_limit(name):
    if name in OPAQUE:
        return MAX_ARCHIVE_BYTES
    if name == SBOM:
        return MAX_SBOM_BYTES
    if name == INDEX:
        return MAX_INDEX_BYTES
    return MAX_METADATA_BYTES


def inventory(fd, expected, *, temp=None):
    before = fingerprint(os.fstat(fd))
    found = {}
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name == temp:
                continue
            require(entry.name in expected and entry.name not in found,
                    "unexpected or duplicate output entry")
            info = entry.stat(follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    "output entries must be single-link regular files")
            require(0 < info.st_size <= file_limit(entry.name), "file size outside permitted bounds")
            found[entry.name] = fingerprint(info)
    require(found.keys() == expected, "missing required output entry")
    require(sum(item[4] for item in found.values()) <= MAX_TOTAL_BYTES, "total size exceeds limit")
    require(before == fingerprint(os.fstat(fd)), "output directory changed during validation")
    return found, before


def read_artifact(fd, name, snapshot, *, capture):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as source:
        require(fingerprint(os.fstat(source.fileno())) == snapshot, "output file changed before read")
        digest = hashlib.sha256()
        size = snapshot[4]
        remaining = size
        data = bytearray()
        while remaining:
            chunk = source.read(min(CHUNK_BYTES, remaining))
            require(chunk, "output file changed during read")
            digest.update(chunk)
            if capture:
                data.extend(chunk)
            remaining -= len(chunk)
        require(not source.read(1) and fingerprint(os.fstat(source.fileno())) == snapshot,
                "output file changed during read")
    return {"path": name, "size": size, "sha256": digest.hexdigest()}, bytes(data)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def finite_number(value):
    number = float(value)
    require(math.isfinite(number), "non-finite JSON number")
    return number


def json_object(raw):
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                           parse_float=finite_number, parse_constant=finite_number)
    except (ValueError, RecursionError) as exc:
        raise InvalidOutput("malformed metadata JSON") from exc
    require(isinstance(value, dict), "metadata JSON must be an object")
    return value


def fields(value, required, additional=()):
    # Type-sensitive equality prevents equivalent JSON booleans/floats from
    # satisfying integer fields or numeric values from satisfying booleans.
    require(isinstance(value, dict) and value.keys() == required.keys() | set(additional),
            "invalid metadata fields")
    for key, expected in required.items():
        require(type(value[key]) is type(expected) and value[key] == expected,
                "metadata identity, claim or digest mismatch")


def text(value):
    return isinstance(value, str) and bool(value.strip())


def safe_relative(value):
    return (text(value) and not re.search(r"[\\:\x00-\x1f\x7f]", value)
            and all(part not in {"", ".", ".."} for part in value.split("/")))


def sha256(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def validate_legacy_metadata(metadata, enterprise, community):
    product = {"edition": "enterprise", "product_profile": "enterprise-openssl",
               "fallback_enabled": False}
    backend = metadata[BACKEND]
    adapter = {"id": "openssl", "readiness": "ready", "dependency": "OpenSSL"}
    details = ("version", "capabilities", "abi_version", "build_fingerprint")
    fields(backend, dict(product, selected_backend="openssl",
                         **{"backend_" + key: value for key, value in adapter.items()}),
           ("backend_" + key for key in details))
    for key in details:
        adapter[key] = backend["backend_" + key]
    require(all(text(adapter[key]) for key in ("version", "build_fingerprint"))
            and type(adapter["abi_version"]) is int and adapter["abi_version"] > 0
            and isinstance(adapter["capabilities"], list) and adapter["capabilities"]
            and all(text(item) for item in adapter["capabilities"]),
            "invalid backend metadata")

    product = dict(product, schema_version=1, product="AnoPKI Enterprise",
                   fallback_used=False, production_ready=False)
    release = metadata[RELEASE]
    fields(release, dict(product, version=VERSION, commit=enterprise, selected_backend="openssl",
                         anocrypto_used=False, kcmvp_status="not_applicable"),
           ("backend", "build_time", "key_provider_policy"))
    fields(release["backend"], adapter)
    fields(release["key_provider_policy"], {
        "supported_classes": ["file"], "file_provider_exportability": "exportable",
        "file_provider_allowed_in_production": False, "core_signing_evidence_required": True,
        "automatic_provider_fallback": False,
    })
    require(text(release["build_time"]), "missing release build time")

    manifest = metadata[MANIFEST]
    fields(manifest, dict(product, enterprise_commit=enterprise, community_baseline_commit=community,
                          package_class="internal-validation", archive_format="zip",
                          commercial_license_status="incomplete", customer_distribution_authorized=False,
                          selected_adapter="openssl", kcmvp_status="not_validated"),
           ("source_date_epoch", "dependency_inventory_sha256", "third_party_notices_sha256",
            "files", "licenses", "notices"))
    require(type(manifest["source_date_epoch"]) is int and manifest["source_date_epoch"] >= 0
            and sha256(manifest["dependency_inventory_sha256"])
            and sha256(manifest["third_party_notices_sha256"]), "invalid package manifest metadata")
    for key in ("files", "licenses", "notices"):
        require(isinstance(manifest[key], list) and manifest[key], "invalid package manifest inventory")
    seen = set()
    for item in manifest["files"]:
        fields(item, {}, ("path", "sha256", "size", "ownership", "license_expression",
                          "distribution_scope", "mode"))
        require(safe_relative(item["path"]) and sha256(item["sha256"]) and type(item["size"]) is int
                and item["size"] >= 0 and item["mode"] in ("0644", "0755")
                and all(text(item[key]) for key in ("ownership", "license_expression"))
                and text(item["distribution_scope"]) and item["distribution_scope"] in INTERNAL_FILE_SCOPES,
                "invalid package manifest file record")
        folded = item["path"].casefold()
        require(folded not in seen, "duplicate package manifest path")
        seen.add(folded)
    for item in manifest["licenses"]:
        fields(item, {}, ("component", "license_expression", "license_file", "evidence_status"))
        require(all(text(item[key]) for key in ("component", "license_expression", "evidence_status"))
                and (item["license_file"] is None or safe_relative(item["license_file"])),
                "invalid package manifest license record")
        require("anocrypto" not in item["component"].casefold(), "unexpected SDK claim")
    require(all(safe_relative(name) for name in manifest["notices"]), "invalid package manifest notice")


def validate_checksums(raw, records):
    seen = set()
    expected = {name.encode("ascii"): records[name]["sha256"].encode("ascii") for name in LEGACY}
    for line in raw.splitlines():
        match = CHECKSUM_LINE.fullmatch(line)
        require(match is not None, "invalid legacy checksum entry")
        digest, name = match.groups()
        require(name in expected and name not in seen and digest == expected[name],
                "legacy checksum entry does not match the fixed inventory")
        seen.add(name)
    require(seen == expected.keys(), "missing legacy checksum entry")


def validate_sbom(sbom):
    require(sbom.get("bomFormat") == "CycloneDX" and text(sbom.get("specVersion"))
            and isinstance(sbom.get("components"), list) and sbom["components"]
            and all(isinstance(item, dict) and text(item.get("name")) for item in sbom["components"]),
            "invalid CycloneDX inventory")
    # Check structured component identities and boundary claims, including
    # CycloneDX properties and nested component metadata.
    claims = dict.fromkeys(("customer_distribution_authorized", "commercial_release_authorized",
                            "production_ready", "anocrypto_used", "fallback_enabled", "fallback_used"),
                           False)
    claims.update(package_class="internal-validation", product_profile="enterprise-openssl",
                  profile=PROFILE)
    pending = [sbom]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            property_name = item.get("name")
            if isinstance(property_name, str):
                property_name = property_name.rsplit(":", 1)[-1]
            for key, expected in claims.items():
                if key in item:
                    require(type(item[key]) is type(expected) and item[key] == expected,
                            "unexpected SBOM boundary claim")
                if property_name == key and "value" in item:
                    require(item["value"] == ("false" if expected is False else expected),
                            "unexpected SBOM boundary claim")
            for key in ("name", "purl", "bom-ref"):
                value = item.get(key)
                require(not isinstance(value, str) or "anocrypto" not in value.casefold(),
                        "unexpected SDK claim")
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def validate_artifacts(captured, records, identity):
    validate_checksums(captured[CHECKSUMS], records)
    require(captured[SIGNING] in UNSIGNED, "signing status must be unsigned and internal")
    expected_checksum = f"{records[ZIP]['sha256']}  {ZIP}\n".encode("ascii")
    require(captured[ZIP_CHECKSUM] == expected_checksum, "ZIP checksum sidecar mismatch")

    json_names = (BACKEND, RELEASE, MANIFEST, BUILD, SBOM, TOOLCHAIN, SCAN, LICENSE)
    metadata = {name: json_object(captured[name]) for name in json_names}
    enterprise = identity["enterprise_commit"]
    community = identity["community_baseline_commit"]
    validate_legacy_metadata(metadata, enterprise, community)
    fields(metadata[BUILD], {
        "archive_filename": ZIP, "archive_sha256": records[ZIP]["sha256"],
        "archive_size": records[ZIP]["size"], "enterprise_commit": enterprise,
        "community_baseline_commit": community, "package_manifest_sha256": records[MANIFEST]["sha256"],
        "archive_format": "zip", "reproducible": True,
    })
    validate_sbom(metadata[SBOM])

    fields(metadata[SCAN], dict(identity, status="completed"))
    fields(metadata[LICENSE], dict(identity, status="reviewed"))
    toolchain = metadata[TOOLCHAIN]
    fields(toolchain, identity, ("tools",))
    tools = toolchain["tools"]
    require(isinstance(tools, list) and 1 <= len(tools) <= 128, "invalid toolchain lock inventory")
    seen = set()
    for tool in tools:
        fields(tool, {}, ("name", "version", "sha256"))
        require(all(isinstance(tool[key], str) and TOKEN.fullmatch(tool[key]) for key in ("name", "version"))
                and sha256(tool["sha256"]), "invalid toolchain lock entry")
        name = tool["name"].casefold()
        require(name not in seen and "anocrypto" not in name, "duplicate tool or unexpected SDK claim")
        seen.add(name)


def require_same_root(root, fd):
    with open_root(root) as current:
        require(os.path.samestat(os.fstat(current), os.fstat(fd)), "output root changed")


def publish(root, fd, data, snapshot):
    temp = ".final-output-index." + secrets.token_hex(16) + ".tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(temp, flags, 0o600, dir_fd=fd), "wb") as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            temp_state = fingerprint(os.fstat(stream.fileno()))
            require(temp_state[3] == 1 and temp_state[4] == len(data), "temporary index changed")
            found, _ = inventory(fd, ARTIFACTS, temp=temp)
            require(found == snapshot, "output files changed before publication")
            require(temp_state == fingerprint(os.stat(temp, dir_fd=fd, follow_symlinks=False)),
                    "temporary index changed")
            require_same_root(root, fd)
            # Linking the completed file publishes it atomically without replacing
            # a pre-existing destination. Both names stay inside the opened root.
            os.link(temp, INDEX, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=fd)
    os.fsync(fd)


def run(mode, root, profile, enterprise, community, expected_digest=None):
    require(mode in ("generate", "verify"), "invalid mode")
    require(profile == PROFILE, "unsupported candidate profile")
    require(SHA1.fullmatch(enterprise) is not None, "Enterprise commit must be an exact lowercase SHA")
    require(community == FROZEN_COMMUNITY, "incorrect frozen Community commit")
    require(expected_digest is None or (mode == "verify" and sha256(expected_digest)),
            "expected index digest requires verify mode and a lowercase SHA-256")

    identity = {"schema_version": 1, "profile": profile, "enterprise_commit": enterprise,
                "community_baseline_commit": community}
    expected = ARTIFACTS | {INDEX} if mode == "verify" else ARTIFACTS
    with open_root(root) as fd:
        snapshot, root_state = inventory(fd, expected)
        records = {}
        captured = {}
        for name in sorted(ARTIFACTS):
            record, data = read_artifact(fd, name, snapshot[name], capture=name not in OPAQUE)
            records[name] = record
            if name not in OPAQUE:
                captured[name] = data
        validate_artifacts(captured, records, identity)
        index = dict(identity, artifacts=list(records.values()))
        canonical = (json.dumps(index, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        receipt = hashlib.sha256(canonical).hexdigest()
        if mode == "verify":
            _, observed = read_artifact(fd, INDEX, snapshot[INDEX], capture=True)
            # Byte comparison enforces the schema, ordering and canonical form.
            # The supplied index is never used to select paths.
            require(observed == canonical, "index is not the canonical inventory of these outputs")
            require(expected_digest is None or receipt == expected_digest, "index receipt digest mismatch")

        require_same_root(root, fd)
        require(inventory(fd, expected) == (snapshot, root_state), "output changed during validation")
        if mode == "generate":
            publish(root, fd, canonical, snapshot)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("generate", "verify"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--enterprise-commit", required=True)
    parser.add_argument("--community-baseline-commit", required=True)
    parser.add_argument("--expected-index-sha256")
    args = parser.parse_args()
    try:
        receipt = run(args.mode, args.root, args.profile, args.enterprise_commit,
                      args.community_baseline_commit, args.expected_index_sha256)
    except InvalidOutput as exc:
        print(f"Private output rejected: {exc}", file=sys.stderr)
        return 1
    except (OSError, NotImplementedError, ValueError):
        print("Private output rejected: safe filesystem operation failed", file=sys.stderr)
        return 1
    print(receipt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
