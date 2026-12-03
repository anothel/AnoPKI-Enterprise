#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check the release CycloneDX SBOM for the approved Go module inventory."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


GO_MOD = Path(__file__).resolve().parents[1] / "service" / "go.mod"
MAX_GO_MOD_BYTES = 65_536
MAX_SBOM_BYTES = 25_000_000

# The reviewed Syft PURL for a Go major-version suffix uses a subpath.
REQUIRED_MODULES = {
    "github.com/jackc/pgx/v5": ("v5.9.2", "pkg:golang/github.com/jackc/pgx@v5.9.2#v5"),
    "modernc.org/sqlite": ("v1.34.5", "pkg:golang/modernc.org/sqlite@v1.34.5"),
}
MODULE_PATH = re.compile(r"[A-Za-z0-9._~/-]+")
MODULE_VERSION = re.compile(r"v[0-9][A-Za-z0-9.+-]*")
GO_VERSION = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?")


class ValidationError(Exception):
    """An input failed validation with a diagnostic safe for release logs."""


def read_utf8(path: Path, limit: int, label: str) -> str:
    try:
        if not path.is_file():
            raise ValidationError(f"cannot read {label}")
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except OSError:
        raise ValidationError(f"cannot read {label}") from None
    if len(data) > limit:
        raise ValidationError(f"{label} exceeds the size limit")
    try:
        return data.decode("utf-8")
    except UnicodeError:
        raise ValidationError(f"invalid {label} encoding") from None


def validate_go_mod(path: Path) -> None:
    """Accept the repo's literal require syntax and reject dependency overrides."""
    source = read_utf8(path, MAX_GO_MOD_BYTES, "service/go.mod")
    in_require_block = False
    seen = set()
    for line in source.split("\n"):
        declaration, _, comment = line.removesuffix("\r").partition("//")
        declaration = declaration.strip(" \t")
        if not declaration:
            continue

        fields = re.split(r"[ \t]+", declaration)
        if in_require_block and fields == [")"]:
            in_require_block = False
            continue
        if not in_require_block:
            if fields == ["require", "("]:
                in_require_block = True
                continue
            if len(fields) == 2 and (
                (fields[0] == "module" and MODULE_PATH.fullmatch(fields[1]))
                or (fields[0] == "go" and GO_VERSION.fullmatch(fields[1]))
            ):
                continue
            if fields[0] != "require":
                raise ValidationError("unsupported declaration in service/go.mod")
            fields = fields[1:]

        if len(fields) != 2 or not MODULE_PATH.fullmatch(fields[0]) or not MODULE_VERSION.fullmatch(fields[1]):
            raise ValidationError("invalid require declaration in service/go.mod")
        name, version = fields
        if name not in REQUIRED_MODULES:
            continue
        if name in seen:
            raise ValidationError(f"duplicate required module in service/go.mod: {name}")
        if version != REQUIRED_MODULES[name][0] or comment.split()[:1] == ["indirect"]:
            raise ValidationError(f"invalid required module pin in service/go.mod: {name}")
        seen.add(name)

    if in_require_block:
        raise ValidationError("unclosed require block in service/go.mod")
    for name in REQUIRED_MODULES:
        if name not in seen:
            raise ValidationError(f"missing required module in service/go.mod: {name}")


def unique_object(entries: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(entries)
    if len(obj) != len(entries):
        raise ValidationError("duplicate JSON key in release SBOM")
    return obj


def reject_nonstandard_number(_: str) -> None:
    raise ValueError("nonstandard JSON number")


def purl_identity(purl: object) -> tuple[str, str] | None:
    """Return the package and subpath used to detect conflicting records."""
    if not isinstance(purl, str):
        return None
    coordinate, _, subpath = purl.partition("#")
    package = coordinate.split("?", 1)[0].split("@", 1)[0]
    return package, subpath


def validate_sbom(path: Path) -> None:
    source = read_utf8(path, MAX_SBOM_BYTES, "release SBOM")
    try:
        bom = json.loads(source, object_pairs_hook=unique_object, parse_constant=reject_nonstandard_number)
    except (ValueError, RecursionError):
        raise ValidationError("invalid release SBOM JSON") from None

    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.6":
        raise ValidationError("invalid CycloneDX identity")
    components = bom.get("components")
    if not isinstance(components, list) or not components:
        raise ValidationError("invalid or empty release SBOM components")
    if not all(isinstance(component, dict) for component in components):
        raise ValidationError("invalid release SBOM component shape")

    for name, (version, purl) in REQUIRED_MODULES.items():
        # Detect conflicts across versions while keeping Go major-version
        # subpaths distinct. Acceptance below still requires every exact field.
        identity = purl_identity(purl)
        matches = [
            component
            for component in components
            if component.get("name") == name or purl_identity(component.get("purl")) == identity
        ]
        if not matches:
            raise ValidationError(f"missing required module {name}")
        if len(matches) != 1:
            raise ValidationError(f"duplicate required module {name}")

        expected_fields = {"name": name, "type": "library", "version": version, "purl": purl}
        for field, expected in expected_fields.items():
            if matches[0].get(field) != expected:
                raise ValidationError(f"required module {name} has invalid {field}")

    for component in components:
        for field in ("name", "type"):
            if not isinstance(component.get(field), str) or not component[field]:
                raise ValidationError("invalid release SBOM component shape")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: validate-release-sbom.py path/to/anopki.sbom.cdx.json", file=sys.stderr)
        return 1
    try:
        validate_go_mod(GO_MOD)
        validate_sbom(Path(sys.argv[1]))
    except ValidationError as exc:
        print(exc, file=sys.stderr)
        return 1
    print("release SBOM ok: two required Go modules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
