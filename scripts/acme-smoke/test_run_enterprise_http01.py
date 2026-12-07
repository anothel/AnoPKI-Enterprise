#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Synthetic regression tests. No external commands, sockets or live keys."""

import argparse
import base64
from contextlib import closing, nullcontext, redirect_stdout
from datetime import datetime, timezone
from io import StringIO
import json
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
import run_enterprise_http01 as harness

COMMIT = "c5bb9c8f0a0e29a7d0aad7cd9383322a264a0d84"
TOKEN = "A" * 32
LEAF = ssl.DER_cert_to_PEM_cert(b"synthetic leaf")
ISSUER = ssl.DER_cert_to_PEM_cert(b"synthetic issuer")
NOW = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
BEFORE = "2026-12-06T11:00:00Z"
AFTER = "2026-12-07T11:00:00Z"


def directory(origin):
    return {name: origin + route for name, route in harness.ENDPOINTS.items()} | {
        "meta": {"externalAccountRequired": False},
    }


def insert(db, table, **fields):
    columns = ", ".join(fields)
    values = ", ".join("?" for _ in fields)
    db.execute(f"INSERT INTO {table} ({columns}) VALUES ({values})", tuple(fields.values()))


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.work = self.root / "work"
        self.evidence = self.root / "evidence"
        for path in (self.work, self.evidence):
            path.mkdir(mode=0o700)

    def deadline(self):
        return harness.time.monotonic() + 30

    def budget(self):
        now = harness.time.monotonic()
        return harness.Budget(now + 30, now + 60, now + 62)

    def test_client_commands_keep_scope_and_key_types(self):
        tools = {name: Path("/staged") / name for name in ("python", "certbot", "lego")}
        web = self.work / "webroot"
        for name, scheme in (("certbot", "http"), ("lego", "https")):
            origin = f"{scheme}://127.0.0.1:4567"
            argv = harness.client_command(name, tools, self.work, web, origin)
            self.assertEqual(argv[argv.index("--server") + 1], origin + "/acme/directory")
            self.assertIn(harness.DNS, argv)
            self.assertIn(web, argv)
            self.assertEqual("--tls-skip-verify" in argv, name == "lego")
            self.assertEqual(argv[argv.index("--key-type") + 1], "rsa2048" if name == "lego" else "ecdsa")
            for external in ("https://example.test:4567", "https://127.0.0.1:0",
                             "https://127.0.0.1:65536", "https://127.0.0.1:4567@external.test"):
                with self.subTest(external=external), self.assertRaises(harness.CheckFailed):
                    harness.client_command(name, tools, self.work, web, external)

    def test_directory_rejects_wrong_scheme_host_port_route_and_eab(self):
        origin = "https://127.0.0.1:4567"
        harness.verify_directory(directory(origin), origin)
        for replacement in ("http://127.0.0.1:4567/acme/new-order", origin + "/other",
                            origin + "/acme/new-order?x=1", "https://127.0.0.1:4568/acme/new-order",
                            "https://external.test/acme/new-order"):
            with self.subTest(replacement=replacement), self.assertRaises(harness.CheckFailed):
                harness.verify_directory(directory(origin) | {"newOrder": replacement}, origin)
        with self.assertRaises(harness.CheckFailed):
            harness.verify_directory(directory(origin) | {"meta": {"externalAccountRequired": True}}, origin)

    def test_wheelhouse_exact_closure(self):
        versions = harness.locked_versions()
        self.assertEqual((versions["certbot"], versions["acme"]), ("5.6.0", "5.6.0"))
        wheels = [f"wheelhouse/{name.replace('-', '_')}-{version}-py3-none-any.whl"
                  for name, version in versions.items()]
        harness.verify_wheelhouse(wheels, versions)
        for broken in (wheels[1:], wheels + ["wheelhouse/extra-1-py3-none-any.whl"],
                       wheels + ["wheelhouse/nested/acme-5.6.0-py3-none-any.whl"]):
            with self.assertRaises(harness.CheckFailed):
                harness.verify_wheelhouse(broken, versions)

    def test_staged_closure_rejects_writable_missing_and_extra_inputs(self):
        file = self.root / "fixture"
        file.write_bytes(b"fixture")
        files = {"fixture": harness.digest(b"fixture")}
        with patch.object(harness.os, "statvfs", return_value=argparse.Namespace(f_flag=0)):
            with self.assertRaises(harness.CheckFailed):
                harness.staged_files(self.root, files, self.deadline())
        with patch.object(harness.os, "statvfs", return_value=argparse.Namespace(f_flag=harness.os.ST_RDONLY)):
            staged = self.root / "inputs"
            staged.mkdir()
            file = file.rename(staged / "fixture")
            harness.staged_files(staged, files, self.deadline())
            with self.assertRaises(harness.CheckFailed):
                harness.staged_files(staged, files | {"missing": "0" * 64}, self.deadline())
            file.write_bytes(b"tampered")
            with self.assertRaises(harness.CheckFailed):
                harness.staged_files(staged, files, self.deadline())
            file.unlink()
            file.symlink_to(self.work)
            with self.assertRaises(harness.CheckFailed):
                harness.staged_files(staged, files, self.deadline())

    def test_inventory_rejects_count_and_size_before_any_hashing(self):
        (self.work / "a").write_bytes(b"1234")
        (self.work / "b").write_bytes(b"5678")
        files = {name: "0" * 64 for name in ("a", "b")}
        with patch.object(harness.os, "statvfs", return_value=argparse.Namespace(f_flag=harness.os.ST_RDONLY)), \
             patch.object(harness, "sha256") as hashed:
            for limit, value, message in (
                ("MAX_STAGED_ENTRIES", 1, "inventory size"),
                ("MAX_FILE_BYTES", 3, "file type, size"),
                ("MAX_STAGED_BYTES", 7, "total byte"),
                ("MAX_STAGED_DEPTH", 0, "entry count or depth"),
            ):
                with self.subTest(limit=limit), patch.object(harness, limit, value), \
                     self.assertRaisesRegex(harness.CheckFailed, message):
                    harness.staged_files(self.work, files, self.deadline())
            hashed.assert_not_called()

    def test_hash_checks_budget_between_chunks(self):
        path = self.work / "fixture"
        path.write_bytes(b"12345678")
        with patch.object(harness, "MAX_BODY", 4), \
             patch.object(harness.time, "monotonic", side_effect=[0, 2]):
            with self.assertRaises(harness.DeadlineExpired):
                harness.sha256(path, 1)

    def test_subprocess_uses_budget_remaining_after_spawn(self):
        time_now = [10.0]
        proc = Mock(returncode=0)
        proc.communicate.return_value = (b"output", b"")
        budget = harness.Budget(20, 50, 52)

        def spawn(*_args, **_kwargs):
            time_now[0] = 16.0
            return proc

        with patch.object(harness.time, "monotonic", side_effect=lambda: time_now[0]), \
             patch.object(harness.subprocess, "Popen", side_effect=spawn), \
             patch.object(harness, "stop_process", return_value=True) as stop:
            self.assertEqual(harness.run(["fixture"], self.work, budget)[0], 0)
            proc.communicate.assert_called_once_with(input=None, timeout=4.0)
            stop.assert_called_once_with(proc, 50)
            proc.communicate.reset_mock()
            stop.reset_mock()
            time_now[0] = 10
            with self.assertRaises(harness.DeadlineExpired):
                harness.run(["fixture"], self.work, budget, start=lambda: time_now.__setitem__(0, 20.0))
            proc.communicate.assert_not_called()
            stop.assert_called_once_with(proc, 50)

    def test_subprocess_cleanup_shares_absolute_deadline(self):
        time_now = [1.0]
        proc = Mock(pid=1234)
        proc.poll.return_value = None

        def wait(timeout):
            time_now[0] += timeout
            raise subprocess.TimeoutExpired("fixture", timeout)

        proc.wait.side_effect = wait
        with patch.object(harness.time, "monotonic", side_effect=lambda: time_now[0]), \
             patch.object(harness.os, "killpg") as kill:
            self.assertFalse(harness.stop_process(proc, 3.5))
        self.assertEqual([call.kwargs["timeout"] for call in proc.wait.call_args_list], [2, 0.5])
        self.assertEqual([call.args[1] for call in kill.call_args_list],
                         [harness.signal.SIGTERM, harness.signal.SIGKILL])

    def test_http_request_does_not_receive_a_fresh_timeout(self):
        time_now = [10.0]
        conn = Mock()
        conn.request.side_effect = lambda *_args, **_kwargs: time_now.__setitem__(0, 10.5)
        with patch.object(harness.time, "monotonic", side_effect=lambda: time_now[0]), \
             patch.object(harness.http.client, "HTTPConnection", return_value=conn) as connect:
            with self.assertRaises(harness.DeadlineExpired):
                harness.request(4321, "GET", "/version", 200, 10.5)
        connect.assert_called_once_with(harness.IP, 4321, timeout=0.5)
        conn.getresponse.assert_not_called()
        conn.close.assert_called_once()

    def test_scratch_removal_fails_closed_on_cleanup_deadline(self):
        time_now = [10.0]
        scratch = self.work / "scratch"
        scratch.mkdir()
        with patch.object(harness.time, "monotonic", side_effect=lambda: time_now[0]), \
             patch.object(harness.shutil, "rmtree", side_effect=lambda _path: time_now.__setitem__(0, 12.0)):
            self.assertFalse(harness.remove_scratch(scratch, 12))
        self.assertTrue(scratch.exists())

    def test_webroot_cleanup_respects_deadline_without_blocking_shutdown(self):
        class Server:
            server_port = 4321

            def __init__(self, *_args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                pass

            def server_close(self):
                pass

        time_now = [10.0]
        thread = Mock()
        thread.is_alive.return_value = True
        cleanup = []
        with patch.object(harness.time, "monotonic", side_effect=lambda: time_now[0]), \
             patch.object(harness, "HTTPServer", Server), \
             patch.object(harness.threading, "Thread", return_value=thread), \
             patch.object(harness.os, "open", return_value=321), \
             patch.object(harness.os, "close") as close, patch.object(harness, "port_closed") as closed:
            with harness.webroot_listener(self.work, harness.Budget(11, 14, 16), cleanup):
                time_now[0] = 13.75
        thread.join.assert_called_once_with(timeout=0.25)
        self.assertEqual(cleanup, [False])
        closed.assert_not_called()
        close.assert_not_called()

    def test_evidence_directory_replacement_blocked_before_any_write(self):
        path = self.evidence
        original = harness.file_identity(path.stat())
        path.rename(self.root / "previous-evidence")
        path.mkdir(mode=0o700)
        custody = {"work": harness.file_identity(self.work.stat()), "evidence": original}
        args = argparse.Namespace(work_dir=self.work, evidence_dir=path)
        with patch.object(harness, "verify_approval", return_value=(None, {}, self.budget(), {}, custody)), \
             patch.object(harness.subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(harness.CheckFailed, "directory changed"):
                harness.execute(args, {})
        spawn.assert_not_called()
        self.assertEqual(list(path.iterdir()), [])

    def test_authority_record_cannot_be_owned_by_runner_user(self):
        path = harness.TRUST_ROOT / "PKI-28.approval.json"
        with patch.object(Path, "lstat", return_value=argparse.Namespace(st_uid=1001, st_mode=0o40755)), \
             patch.object(harness, "read_limited") as read:
            with self.assertRaisesRegex(harness.CheckFailed, "controlled by root"):
                harness.trusted_record(path, self.deadline())
        read.assert_not_called()

    def approval_fixture(self):
        manifest = {
            "approval": "PKI-28", "commit": COMMIT, "clients": ["certbot", "lego"], "build": harness.BUILD,
            "runner": "isolated-runner", "custodian": "vault-custodian", "reviewer": "independent-reviewer",
            "retention": "expiry-policy", "budget_ref": "budget-approval", "vault": "private-vault",
            "image_sha256": "a" * 64, "go_closure_sha256": "b" * 64, "build_receipt_sha256": "c" * 64,
            "expires_at": "2099-01-01T00:00:00Z", "max_seconds": 120, "cleanup_seconds": 30,
        }
        path = self.root / "manifest.json"
        data = json.dumps(manifest).encode()
        path.write_bytes(data)
        args = argparse.Namespace(approval="PKI-28", commit=COMMIT, manifest=path,
                                  manifest_sha256=harness.digest(data), client="certbot,lego",
                                  work_dir=self.work, evidence_dir=self.evidence)
        common = {"schema": 1, "approval": args.approval, "manifest_sha256": args.manifest_sha256}
        identity = {"boot_id": "boot-fixture", "netns": 100, "mountns": 101,
                    "cgroup_sha256": "d" * 64, "uid": 1001}
        runner = common | {key: manifest[key] for key in
                           ("runner", "image_sha256", "budget_ref", "build_receipt_sha256")} | {
            "egress": "denied", "scope": "dedicated-cgroup", "identity": identity.copy(),
            "watchdog": {"policy": harness.WATCHDOG_POLICY, "armed_ns": 90 * 10**9, "kill_ns": 210 * 10**9,
                         "pid": 1234, "start_ticks": 1000},
        }
        custody = common | {key: manifest[key] for key in ("vault", "custodian", "reviewer", "retention")} | {
            "access": "private", "work": harness.file_identity(self.work.stat()),
            "evidence": harness.file_identity(self.evidence.stat()),
        }
        approval = common | {"verified_by": manifest["reviewer"]}
        return args, identity, runner, custody, approval

    def check_approval_fixture(self, fixture, error=None, *, drop=None, alter=None, now_boot=100):
        args, identity, runner, custody, approval = fixture
        records = {name: json.dumps(value).encode() for name, value in (("runner", runner), ("custody", custody))}
        records["approval"] = json.dumps(approval | {
            name + "_sha256": harness.digest(raw) for name, raw in records.items()
        }).encode()
        if drop:
            records.pop(drop)
        if alter:
            records[alter] += b" "
        real_read = harness.read_limited

        def read(path, *limits):
            if path == Path("/proc/self/uid_map"):
                return b"0 0 4294967295"
            return real_read(path, *limits)

        def trusted(path, _deadline):
            try:
                return records[path.name.split(".")[-2]]
            except KeyError:
                raise FileNotFoundError from None

        with patch.object(harness.platform, "system", return_value="Linux"), \
             patch.object(harness.platform, "machine", return_value="x86_64"), \
             patch.object(harness.os, "getuid", return_value=1001), \
             patch.object(harness.os, "geteuid", return_value=1001), \
             patch.object(harness.time, "monotonic", return_value=100), \
             patch.object(harness.time, "clock_gettime_ns", return_value=now_boot * 10**9), \
             patch.object(harness, "read_limited", side_effect=read), \
             patch.object(harness, "trusted_record", side_effect=trusted), \
             patch.object(harness, "check_watchdog") as watchdog, \
             patch.object(harness, "local_isolation", return_value=identity), \
             patch.object(harness, "private_directory", side_effect=lambda path: path), \
             patch.object(harness.subprocess, "Popen") as spawn:
            if error is None:
                _, _, budget, proofs, _ = harness.verify_approval(args, self.work, self.evidence, 100)
                self.assertEqual(budget, harness.Budget(175, 203, 205))
                self.assertEqual(set(proofs), {"runner_sha256", "custody_sha256", "approval_sha256"})
                watchdog.assert_called_once()
            else:
                with self.assertRaises(error):
                    harness.execute(args, {})
                self.assertEqual(list(self.evidence.iterdir()), [])
                self.assertEqual(list(self.work.iterdir()), [])
            spawn.assert_not_called()

    def test_approval_receipts_bind_watchdog_and_reserve_cleanup(self):
        self.check_approval_fixture(self.approval_fixture())
        self.check_approval_fixture(self.approval_fixture(), harness.DeadlineExpired, now_boot=180)

    def test_missing_or_tampered_receipt_blocks_every_subprocess(self):
        for name in ("approval", "runner", "custody"):
            with self.subTest(name=name):
                self.check_approval_fixture(self.approval_fixture(), FileNotFoundError, drop=name)
        for name in ("runner", "custody"):
            with self.subTest(name=name):
                self.check_approval_fixture(self.approval_fixture(), harness.CheckFailed, alter=name)

    def test_receipt_field_mismatches_block_even_with_matching_receipt_hashes(self):
        for subject, field, wrong in (
            (2, "identity", {"netns": 999}),
            (2, "image_sha256", "0" * 64),
            (2, "egress", "allowed"),
            (3, "evidence", {"inode": 0}),
            (3, "vault", "different-vault"),
            (3, "retention", "different-retention"),
            (4, "verified_by", "runner-user"),
        ):
            fixture = self.approval_fixture()
            fixture[subject][field] = wrong
            with self.subTest(field=field):
                self.check_approval_fixture(fixture, harness.CheckFailed)
        self.check_approval_fixture(self.approval_fixture(), harness.CheckFailed, now_boot=210)

    def test_isolation_rejects_extra_address_route_and_existing_socket(self):
        fixture = {
            "net/fib_trie": "  |-- 127.0.0.1\n     /32 host LOCAL\n",
            "net/route": "header\n",
            "net/if_inet6": "00000000000000000000000000000001 01 80 10 80 lo\n",
            "net/ipv6_route": "",
            **{f"net/{name}": "header\n" for name in ("tcp", "tcp6", "udp", "udp6")},
            "self/cgroup": "0::/isolated-run\n", "sys/kernel/random/boot_id": "fixture-boot\n",
        }
        bad_entries = {
            "net/fib_trie": "  |-- 192.0.2.1\n     /32 host LOCAL\n",
            "net/route": "lo 00000000 00000000 0001 0 0 0 00000000 0 0 0\n",
            "net/ipv6_route": "20010db8000000000000000000000000 40 0 00 0 0 0 0 00000001 lo\n",
            "net/tcp": "0: 0100007F:1234 00000000:0000 0A 0 0 0 0 0 0\n",
            "net/udp6": "0: 00000000000000000000000000000001:1234 0 07 0 0 0 0 0 0\n",
        }

        def read(path, *_limits):
            return fixture[str(path.relative_to("/proc"))].encode()

        with patch.object(harness.socket, "if_nameindex", return_value=[(1, "lo")]), \
             patch.object(harness, "read_limited", side_effect=read), \
             patch.object(Path, "stat", return_value=argparse.Namespace(st_ino=100)):
            self.assertEqual(harness.local_isolation(self.deadline())["netns"], 100)
            for field, line in bad_entries.items():
                with self.subTest(field=field), patch.dict(fixture, {field: fixture[field] + line}), \
                     self.assertRaises(harness.CheckFailed):
                    harness.local_isolation(self.deadline())

    def test_watchdog_must_be_live_and_outside_run_cgroup(self):
        watchdog = {"pid": 1234, "start_ticks": 1000}
        files = {"/proc/1234/stat": b"1234 (fixture) S " + b"0 " * 18 + b"1000",
                 "/proc/1234/cgroup": b"0::/supervisor\n", "/proc/self/cgroup": b"0::/run\n"}
        with patch.object(harness.os, "getpid", return_value=10), \
             patch.object(Path, "stat", return_value=argparse.Namespace(st_uid=0)), \
             patch.object(harness, "read_limited", side_effect=lambda path, *_limits: files[str(path)]):
            harness.check_watchdog(watchdog, self.deadline())
            with patch.dict(files, {"/proc/1234/cgroup": b"0::/run/child\n"}), \
                 self.assertRaisesRegex(harness.CheckFailed, "outside"):
                harness.check_watchdog(watchdog, self.deadline())
            with self.assertRaisesRegex(harness.CheckFailed, "absent"):
                harness.check_watchdog(watchdog | {"start_ticks": 1001}, self.deadline())

    def test_missing_manifest_leaves_clients_not_run_and_redacts_receipt(self):
        stream = StringIO()
        with patch.object(harness.platform, "system", return_value="Linux"), \
             patch.object(harness.platform, "machine", return_value="x86_64"), \
             patch.object(harness.os, "getuid", return_value=1001), \
             patch.object(harness.os, "geteuid", return_value=1001), \
             patch.object(harness.socket, "if_nameindex", return_value=[(1, "lo")]), \
             patch.object(harness, "private_directory", side_effect=lambda path: path), \
             patch.object(harness, "read_limited", return_value=b"0 0 4294967295"), \
             patch.object(harness.signal, "signal"), patch.object(harness.os, "umask"), \
             patch.object(harness.subprocess, "Popen") as process, redirect_stdout(stream):
            result = harness.main(["--commit", COMMIT, "--approval", "PKI-28",
                                   "--manifest", str(self.root / "private-missing-input"),
                                   "--manifest-sha256", "0" * 64, "--work-dir", str(self.work),
                                   "--evidence-dir", str(self.evidence), "--client", "certbot,lego"])
        self.assertEqual(result, 1)
        process.assert_not_called()
        body = stream.getvalue()
        self.assertNotIn(str(self.root), body)
        evidence = json.loads(body)
        self.assertEqual(list(self.evidence.iterdir()), [])
        self.assertEqual(evidence["preflight"], "FAIL")
        self.assertEqual(evidence["cleanup"], "NOT_RUN")
        self.assertTrue(all(case["status"] == "NOT_RUN" for case in evidence["cases"].values()))
        self.assertEqual(list(self.work.iterdir()), [])

    def test_isolation_gate_precedes_manifest_and_processes(self):
        with patch.object(harness.platform, "system", return_value="Linux"), \
             patch.object(harness.platform, "machine", return_value="x86_64"), \
             patch.object(harness.os, "getuid", return_value=1001), \
             patch.object(harness.os, "geteuid", return_value=1001), \
             patch.object(harness.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]), \
             patch.object(harness.subprocess, "Popen") as process:
            with self.assertRaisesRegex(harness.CheckFailed, "loopback-only"):
                harness.local_isolation(self.deadline())
            process.assert_not_called()

    def test_nonzero_first_client_exit_stops_case_before_readback(self):
        case = {"status": "NOT_RUN", "client_invoked": False}
        origin = "http://127.0.0.1:4567"
        tools = {name: Path("/staged") / name for name in ("python", "certbot", "service", "core")}
        replies = [
            (b"", {}), (json.dumps({"commit": COMMIT, "backend": {}}).encode(), {}),
            (b"", {}), (b"", {}), (b'[{"id":"profile"}]', {}),
            (json.dumps(directory(origin)).encode(), {}),
            (b"", {"Replay-Nonce": TOKEN, "Cache-Control": "no-store"}),
        ]

        def client_run(_argv, _work, _deadline, *, start, cleanup):
            start()
            cleanup.append(True)
            return 17, None, None

        with patch.object(harness, "webroot_listener", return_value=nullcontext((4321, set()))), \
             patch.object(harness, "available_port", return_value=4567), \
             patch.object(harness, "owned_listener", return_value=nullcontext()) as service, \
             patch.object(harness, "request", side_effect=replies), \
             patch.object(harness, "verify_backend", return_value={}), \
             patch.object(harness, "verify_issuer", return_value=("issuer", "profile", "issuer.pem")), \
             patch.object(harness, "run", side_effect=client_run) as client, \
             patch.object(harness, "verify_rows") as readback:
            with self.assertRaisesRegex(harness.CheckFailed, "first client invocation"):
                harness.exercise("certbot", self.work, tools, {}, COMMIT, self.budget(), case, [])
        env = service.call_args.args[-1]
        self.assertEqual(env["ANOPKI_AUTH_MODE"], "api_key")
        self.assertEqual(env["ANOPKI_ACME_HTTP01_BASE_URL"], "http://127.0.0.1:4321")
        self.assertEqual(env["ANOPKI_ACME_NONCE_STORE"], "sql")
        self.assertEqual(env["ANOPKI_DB_DRIVER"], "sqlite")
        self.assertEqual((case["status"], case["stage"], case["client_exit"]), ("FAIL", "client", 17))
        client.assert_called_once()
        readback.assert_not_called()

    def test_case_statuses_and_fresh_scratch(self):
        def simulate(client, work, _tools, _backend, _commit, _deadline, case, _cleanup):
            self.assertEqual(list(work.iterdir()), [])
            (work / "synthetic-credential").write_text("fixture-secret")
            case["stage"] = "first_stage"
            if client == "certbot":
                raise harness.CheckFailed("setup failed")
            case.update(client_invoked=True, status="FAIL")
            raise harness.MissingEvidence("receipt missing")

        with patch.object(harness, "preflight", return_value=({}, {})), \
             patch.object(harness, "exercise", side_effect=simulate):
            evidence = self.execute_fixture()
        first, second = evidence["cases"].values()
        self.assertEqual([case["status"] for case in (first, second)], ["NOT_RUN", "INCONCLUSIVE"])
        self.assertEqual(first["stage"], "first_stage")
        self.assertNotIn("fixture-secret", json.dumps(evidence))
        self.assertEqual(list(self.work.iterdir()), [])

    def test_cleanup_failure_blocks_subsequent_case(self):
        def simulate(_client, _work, _tools, _backend, _commit, _deadline, case, cleanup):
            case.update(status="PASS", client_invoked=True)
            cleanup.append(False)

        with patch.object(harness, "preflight", return_value=({}, {})), \
             patch.object(harness, "exercise", side_effect=simulate) as exercise:
            evidence = self.execute_fixture()
        exercise.assert_called_once()
        first, second = evidence["cases"].values()
        self.assertEqual((first["status"], first["cleanup"]), ("FAIL", "FAIL"))
        self.assertEqual(second["status"], "NOT_RUN")

    def execute_fixture(self):
        evidence = {"cases": {case: {"status": "NOT_RUN", "client_invoked": False, "cleanup": "NOT_RUN"}
                              for case in harness.CASES.values()}}
        args = argparse.Namespace(client="certbot,lego", commit=COMMIT,
                                  work_dir=self.work, evidence_dir=self.evidence)
        custody = {"work": harness.file_identity(self.work.stat()),
                   "evidence": harness.file_identity(self.evidence.stat())}
        with patch.object(harness, "verify_approval", return_value=(None, {}, self.budget(), {}, custody)):
            harness.execute(args, evidence)
        return evidence

    def make_db(self, client):
        path = self.work / "fixture.sqlite"
        jwk = {"kty": "RSA", "n": "AQ", "e": "AQAB"} if client == "certbot" else {
            "kty": "EC", "crv": "P-256", "x": "AQ", "y": "Ag",
        }
        thumbprint = base64.urlsafe_b64encode(bytes.fromhex(harness.digest(
            json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()))).decode().rstrip("=")
        # Mirror the relevant columns and values of the real schema, with no fixture keys.
        ids = dict(identity_id="identity", issuer_id="issuer", certificate_profile_id="profile")
        binding = dict(enrollment_id="enrollment", certificate_id="leaf")
        names = json.dumps([harness.DNS])
        with closing(sqlite3.connect(path)) as db, db:
            rows = {
                "acme_accounts": dict(id="account", status="valid", terms_of_service_agreed=1,
                                      key_jwk_json=json.dumps(jwk), key_thumbprint=thumbprint),
                "identities": dict(id="identity"),
                "acme_orders": dict(id="order", status="valid", account_id="account", **ids, **binding,
                                    requested_dns_names=names, requested_ip_addresses="null", csr_pem="CSR",
                                    requested_not_after=AFTER),
                "acme_authorizations": dict(id="authorization", status="valid", order_id="order",
                                            identifier_type="dns", identifier_value=harness.DNS),
                "acme_challenges": dict(status="valid", authorization_id="authorization", type="http-01",
                                        token=TOKEN, validated_at=BEFORE),
                "enrollments": dict(id="enrollment", status="issued", **ids, csr_pem="CSR"),
                "certificates": dict(id="leaf", status="valid", **ids, enrollment_id="enrollment",
                                     serial_number="42", certificate_pem=LEAF, dns_names=names, ip_addresses="[]",
                                     not_before=BEFORE, not_after=AFTER),
                "certificate_issuance_attempts": dict(status="finalized", **binding, serial_number="42",
                                                      certificate_pem=LEAF, finalized_at=BEFORE),
            }
            for table, row in rows.items():
                db.execute(f"CREATE TABLE {table} ({', '.join(row)})")
                insert(db, table, **row)
        return path, {(TOKEN, harness.digest(f"{TOKEN}.{thumbprint}".encode()))}

    def test_sqlite_independent_key_and_webroot_oracles(self):
        path, observations = self.make_db("certbot")
        with harness.read_db(path) as db:
            _, _, algorithm = harness.verify_rows(db, "certbot", "issuer", "profile", observations)
            self.assertEqual(algorithm, "RSA")
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("UPDATE acme_orders SET status='pending'")
            for client, seen, error in (("lego", observations, harness.CheckFailed),
                                        ("certbot", set(), harness.MissingEvidence),
                                        ("certbot", {(TOKEN, "0" * 64)}, harness.CheckFailed)):
                with self.subTest(client=client, seen=seen), self.assertRaises(error):
                    harness.verify_rows(db, client, "issuer", "profile", seen)

    def test_sqlite_rejects_duplicate_issuance_and_wrong_binding(self):
        path, observations = self.make_db("lego")
        with harness.read_db(path) as db:
            self.assertEqual(harness.verify_rows(db, "lego", "issuer", "profile", observations)[2], "P-256")
            with self.assertRaises(harness.CheckFailed):
                harness.verify_rows(db, "lego", "issuer", "unrelated-profile", observations)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("INSERT INTO certificates SELECT * FROM certificates")
        with harness.read_db(path) as db, self.assertRaisesRegex(harness.CheckFailed, "one certificates"):
            harness.verify_rows(db, "lego", "issuer", "profile", observations)

    def test_certificate_checks_for_both_clients(self):
        for client in harness.CASES:
            with self.subTest(client=client):
                self.check_certificate(client)

    def check_certificate(self, client):
        work = self.work / client
        issuer = work / "issuer.pem"
        if client == "certbot":
            output = work / "config/live" / harness.DNS
            output.mkdir(parents=True)
            files = {"cert.pem": LEAF, "chain.pem": ISSUER, "fullchain.pem": LEAF + ISSUER, "privkey.pem": "fixture"}
        else:
            output = work / "lego/certificates"
            output.mkdir(parents=True)
            files = {harness.DNS + suffix: contents for suffix, contents in
                     ((".crt", LEAF + ISSUER), (".issuer.crt", ISSUER), (".key", "fixture"))}
        for name, contents in files.items():
            (output / name).write_text(contents)
        issuer.write_text(ISSUER)
        key_info = ("id-ecPublicKey\nASN1 OID: prime256v1" if client == "certbot"
                    else "rsaEncryption\nPublic-Key: (2048 bit)")
        outputs = {"-serial": b"serial=2A\nnotBefore=Dec  6 11:00:00 2026 GMT\nnotAfter=Dec  7 11:00:00 2026 GMT\n",
                   "-ext": f"X509v3 Subject Alternative Name:\n DNS:{harness.DNS}\n".encode(),
                   "-text": b"Signature Algorithm: sha256WithRSAEncryption\n" * 2,
                   "-pubkey": b"shared SPKI"}

        def openssl(command, *args, **kwargs):
            if command == "verify":
                self.assertIn("-trusted", args)
                self.assertIn(harness.DNS, args)
                return b""
            if command == "req":
                self.assertEqual(kwargs["input_data"], b"CSR")
                if "-text" in args:
                    return ("Public Key Algorithm: " + key_info).encode()
                self.assertTrue(kwargs["csr_signature"])
                return b"shared SPKI"
            if command == "pkey":
                return b"shared SPKI"
            return next(outputs[flag] for flag in outputs if flag in args)

        order = {"csr_pem": "CSR", "requested_not_after": AFTER}
        cert = {"certificate_pem": LEAF, "serial_number": "42", "not_before": BEFORE, "not_after": AFTER}
        args = (client, work, issuer, order, cert, openssl, NOW)
        self.assertEqual(harness.verify_leaf(*args)["leaf_der_sha256"], harness.digest(b"synthetic leaf"))
        for flag, replacement in (("-text", b"Signature Algorithm: ecdsa-with-SHA256\n" * 2),
                                  ("-ext", f"X509v3 Subject Alternative Name:\n DNS:{harness.DNS}, DNS:extra.test".encode()),
                                  ("-serial", outputs["-serial"].replace(b"2A", b"2B")),
                                  ("-pubkey", b"wrong SPKI")):
            previous = outputs[flag]
            outputs[flag] = replacement
            with self.subTest(flag=flag), self.assertRaises(harness.CheckFailed):
                harness.verify_leaf(*args)
            outputs[flag] = previous
        issuer.write_text(LEAF)
        with self.assertRaisesRegex(harness.CheckFailed, "differs from SQLite"):
            harness.verify_leaf(*args)

    def test_missing_or_escaping_artifacts_fail_closed(self):
        with self.assertRaises(harness.MissingEvidence):
            harness.output_file(self.work / "missing", self.work)
        outside = self.root / "private-fixture"
        outside.write_bytes(b"fixture")
        link = self.work / "outside"
        link.symlink_to(outside)
        with self.assertRaises(harness.CheckFailed):
            harness.output_file(link, self.work)


if __name__ == "__main__":
    unittest.main()
