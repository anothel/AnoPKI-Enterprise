#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise the Enterprise release SBOM guard with synthetic offline fixtures."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().with_name("validate-release-sbom.py")
PGX = {
    "type": "library",
    "name": "github.com/jackc/pgx/v5",
    "version": "v5.9.2",
    "purl": "pkg:golang/github.com/jackc/pgx@v5.9.2#v5",
}
SQLITE = {
    "type": "library",
    "name": "modernc.org/sqlite",
    "version": "v1.34.5",
    "purl": "pkg:golang/modernc.org/sqlite@v1.34.5",
}
UNRELATED = {
    "type": "library",
    "name": "github.com/google/uuid",
    "version": "v1.6.0",
    "purl": "pkg:golang/github.com/google/uuid@v1.6.0",
}
VALID = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [PGX, SQLITE, UNRELATED]}
GO_MOD_HEADER = "module example.com/service\n\ngo 1.26.11\n"
GO_MOD_REQUIRE = "require (\n\tgithub.com/jackc/pgx/v5 v5.9.2\n\tmodernc.org/sqlite v1.34.5\n)\n"
SECRET_MARKER = "fixture-value-must-stay-private"


class ReleaseSBOMTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def run_validator(
        self,
        payload: object = VALID,
        *,
        raw: bytes | None = None,
        missing: bool = False,
        go_mod: str | bytes | None = None,
    ) -> subprocess.CompletedProcess[str]:
        filename = f"{SECRET_MARKER}-missing.json" if missing else f"{SECRET_MARKER}.json"
        path = self.root / filename
        if not missing:
            path.write_bytes(raw if raw is not None else json.dumps(payload).encode("utf-8"))

        script = SCRIPT
        if go_mod is not None:
            script = self.root / "scripts" / SCRIPT.name
            script.parent.mkdir(exist_ok=True)
            shutil.copyfile(SCRIPT, script)
            declaration = self.root / "service" / "go.mod"
            declaration.parent.mkdir(exist_ok=True)
            declaration.write_bytes(go_mod.encode("utf-8") if isinstance(go_mod, str) else go_mod)

        return subprocess.run(
            [sys.executable, str(script), str(path)],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def assert_success(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("release SBOM ok", result.stdout)

    def assert_rejected(self, result: subprocess.CompletedProcess[str], diagnostic: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(diagnostic, result.stderr)
        self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
        self.assertLess(len(result.stderr), 200, result.stderr)
        self.assertNotIn(SECRET_MARKER, result.stderr)
        self.assertNotIn(str(self.root), result.stderr)

    def test_accepts_exact_shipped_modules_with_unrelated_library(self) -> None:
        self.assert_success(self.run_validator())

    def test_rejects_missing_either_module(self) -> None:
        for module, remaining in [(PGX, SQLITE), (SQLITE, PGX)]:
            with self.subTest(module=module["name"]):
                self.assert_rejected(
                    self.run_validator({**VALID, "components": [remaining, UNRELATED]}),
                    "missing required module " + module["name"],
                )

    def test_rejects_wrong_patch_and_inconsistent_or_invalid_versions(self) -> None:
        for module, other, wrong_version, wrong_purl in [
            (PGX, SQLITE, "v5.9.3", "pkg:golang/github.com/jackc/pgx@v5.9.3#v5"),
            (SQLITE, PGX, "v1.34.6", "pkg:golang/modernc.org/sqlite@v1.34.6"),
        ]:
            absent = {key: value for key, value in module.items() if key != "version"}
            for record in [
                absent,
                {**module, "version": None},
                {**module, "version": wrong_version},
                {**module, "version": wrong_version, "purl": wrong_purl},
                {**module, "version": module["version"][1:]},
            ]:
                with self.subTest(module=module["name"], record=record):
                    self.assert_rejected(
                        self.run_validator({**VALID, "components": [record, other]}),
                        f"{module['name']} has invalid version",
                    )

    def test_rejects_wrong_type_name_and_noncanonical_purls(self) -> None:
        for field, value in [
            ("type", "application"),
            ("name", "github.com/jackc/pgx"),
            ("purl", "pkg:golang/github.com/jackc/pgx@v5.9.2"),
            ("purl", "pkg:golang/github.com/jackc/pgx@v5.9.2#v4"),
            ("purl", "pkg:golang/github.com/jackc/pgx@v5.9.2#v5/extra"),
            ("purl", "pkg:golang/github.com/jackc/pgx@v5.9.2?arch=amd64#v5"),
            ("purl", "pkg:golang/github.com/jackc/%70gx@v5.9.2#v5"),
            ("purl", "pkg:golang/github.com/jackc/PGX@v5.9.2#v5"),
            ("purl", "pkg:golang/github.com/jackc/pgx/v5@v5.9.2"),
            ("purl", "pkg:golang/github.com/jackc/pgx@v5.9.3#v5"),
            ("purl", 5902),
        ]:
            with self.subTest(field=field, value=value):
                record = {**PGX, field: value}
                self.assert_rejected(
                    self.run_validator({**VALID, "components": [record, SQLITE]}),
                    f"{PGX['name']} has invalid {field}",
                )

    def test_rejects_duplicate_required_records_and_purl_conflicts(self) -> None:
        for duplicate in [
            PGX,
            {**PGX, "version": "v5.9.3"},
            {**PGX, "name": SECRET_MARKER},
        ]:
            with self.subTest(record=duplicate):
                for components in [[PGX, SQLITE, duplicate], [duplicate, SQLITE, PGX]]:
                    self.assert_rejected(
                        self.run_validator({**VALID, "components": components}),
                        "duplicate required module " + PGX["name"],
                    )

    def test_rejects_alternate_name_and_wrong_version_conflicts_in_either_order(self) -> None:
        for module, other, conflict in [
            (
                PGX,
                SQLITE,
                {
                    "type": "library",
                    "name": "github.com/jackc/pgx",
                    "version": "v5.9.3",
                    "purl": "pkg:golang/github.com/jackc/pgx@v5.9.3#v5",
                },
            ),
            (
                SQLITE,
                PGX,
                {
                    "type": "library",
                    "name": "sqlite",
                    "version": "v1.34.6",
                    "purl": "pkg:golang/modernc.org/sqlite@v1.34.6",
                },
            ),
        ]:
            for first, second in [(module, conflict), (conflict, module)]:
                with self.subTest(module=module["name"], first=first["name"]):
                    self.assert_rejected(
                        self.run_validator({**VALID, "components": [first, other, second]}),
                        "duplicate required module " + module["name"],
                    )
            with self.subTest(module=module["name"], conflict_only=True):
                self.assert_rejected(
                    self.run_validator({**VALID, "components": [conflict, other]}),
                    f"{module['name']} has invalid name",
                )

    def test_accepts_distinct_modules_with_related_purl_paths(self) -> None:
        unrelated = [
            {
                "type": "library",
                "name": "github.com/jackc/pgx/v4",
                "version": "v4.18.3",
                "purl": "pkg:golang/github.com/jackc/pgx@v4.18.3#v4",
            },
            {
                "type": "library",
                "name": "modernc.org/sqlite-extra",
                "version": "v1.34.6",
                "purl": "pkg:golang/modernc.org/sqlite-extra@v1.34.6",
            },
        ]
        self.assert_success(self.run_validator({**VALID, "components": [PGX, SQLITE, *unrelated]}))

    def test_rejects_wrong_bom_identity(self) -> None:
        for key, value in [("bomFormat", "SPDX"), ("specVersion", "1.5"), ("specVersion", 1.6)]:
            with self.subTest(key=key, value=value):
                self.assert_rejected(
                    self.run_validator({**VALID, key: value}),
                    "invalid CycloneDX identity",
                )

    def test_rejects_malformed_or_empty_component_inventory(self) -> None:
        for payload in [
            [],
            {"bomFormat": "CycloneDX", "specVersion": "1.6"},
            {**VALID, "components": {}},
            {**VALID, "components": []},
            {**VALID, "components": [PGX, SQLITE, None]},
            {**VALID, "components": [PGX, SQLITE, {}]},
        ]:
            with self.subTest(payload=payload):
                self.assert_rejected(self.run_validator(payload), "invalid ")

    def test_rejects_duplicate_json_keys_anywhere(self) -> None:
        bom = json.dumps(VALID)
        for data in [
            bom.replace('"bomFormat":', '"bomFormat":"CycloneDX","bomFormat":', 1),
            bom.replace('"type":', '"type":"library","type":', 1),
            bom.replace('"components":', '"metadata":{"duplicate":0,"duplicate":1},"components":', 1),
        ]:
            with self.subTest(data=data):
                self.assert_rejected(
                    self.run_validator(raw=data.encode("utf-8")),
                    "duplicate JSON key",
                )

    def test_rejects_malformed_truncated_or_nonstandard_json(self) -> None:
        for raw in [
            b"",
            b"{",
            b'{"metadata":"' + SECRET_MARKER.encode("ascii") + b'","broken":}',
            json.dumps(VALID).encode("utf-8")[:-1],
            b'{"bad": NaN}',
        ]:
            with self.subTest(raw=raw[:60]):
                self.assert_rejected(self.run_validator(raw=raw), "invalid release SBOM JSON")

    def test_rejects_non_utf8_sbom(self) -> None:
        for raw in [json.dumps(VALID).encode("utf-16"), b'{"bad": "\xff"}']:
            with self.subTest(raw=raw[:10]):
                self.assert_rejected(self.run_validator(raw=raw), "invalid release SBOM encoding")

    def test_rejects_oversized_and_missing_sbom_files(self) -> None:
        oversized = json.dumps(VALID).encode("utf-8").ljust(25_000_001, b" ")
        self.assert_rejected(self.run_validator(raw=oversized), "release SBOM exceeds the size limit")
        self.assert_rejected(self.run_validator(missing=True), "cannot read release SBOM")

    def test_accepts_single_require_lines_with_comments_and_crlf(self) -> None:
        declaration = (
            GO_MOD_HEADER
            + "require github.com/jackc/pgx/v5 v5.9.2 // release dependency\n"
            + "require modernc.org/sqlite v1.34.5\n"
            + "require example.com/indirect v1.0.0 // indirect\n"
        )
        self.assert_success(self.run_validator(go_mod=declaration.replace("\n", "\r\n")))

    def test_rejects_go_mod_pin_or_declaration_drift(self) -> None:
        for change in [
            GO_MOD_REQUIRE.replace("v5.9.2", "v5.9.3"),
            GO_MOD_REQUIRE.replace("github.com/jackc/pgx/v5", "github.com/jackc/pgx/v4"),
            GO_MOD_REQUIRE.replace("\tmodernc.org/sqlite v1.34.5\n", ""),
            GO_MOD_REQUIRE + "require modernc.org/sqlite v1.34.5\n",
            GO_MOD_REQUIRE + "replace modernc.org/sqlite => ../" + SECRET_MARKER + "\n",
            GO_MOD_REQUIRE + "replace (\n\tgithub.com/jackc/pgx/v5 => ../pgx\n)\n",
            GO_MOD_REQUIRE + "exclude modernc.org/sqlite v1.34.5\n",
            GO_MOD_REQUIRE.replace("v5.9.2", "v5.9.2 // indirect"),
            GO_MOD_REQUIRE.replace("v5.9.2", '"v5.9.2"'),
            GO_MOD_REQUIRE.replace(")\n", ""),
        ]:
            with self.subTest(change=change):
                self.assert_rejected(self.run_validator(go_mod=GO_MOD_HEADER + change), "go.mod")

        for raw in [b"\xff", b" " * 65_537]:
            with self.subTest(size=len(raw)):
                self.assert_rejected(self.run_validator(go_mod=raw), "go.mod")

    def test_unrelated_and_nested_records_cannot_satisfy_required_inventory(self) -> None:
        for components in [[UNRELATED], [{**UNRELATED, "components": [PGX]}, SQLITE]]:
            with self.subTest(components=components):
                self.assert_rejected(
                    self.run_validator({**VALID, "components": components}),
                    "missing required module " + PGX["name"],
                )


if __name__ == "__main__":
    unittest.main()
