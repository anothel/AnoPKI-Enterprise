#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run the approved Enterprise/OpenSSL single-name HTTP-01 comparison.

Provide --manifest and its owner-approved --manifest-sha256. Before launch,
the independent reviewer and runner administrator must provision the root-owned
/etc/anopki-enterprise-http01/<approval>.{approval,runner,custody}.json records.
The approval record pins the manifest and both receipts. The runner receipt
binds the reviewed image and network, mount and cgroup identity to this boot.
The custody receipt binds the approved vault and owner-only directories to the
observed filesystem objects. See verify_approval() for the version 1 fields.

The runner administrator must arm a root watchdog outside the dedicated
cgroup before launch. Its approved CLOCK_BOOTTIME cutoff is
armed_ns + max_seconds * 1e9. Record its PID and /proc start ticks.
At that cutoff it must kill the entire dedicated cgroup and dispose of the
scratch volume. The harness stops work cleanup_seconds before its local
cutoff (itself five seconds before the watchdog). Only an independent
supervisor can certify forced containment, including after an uninterruptible
system call. The local receipt records observed process, port and scratch
cleanup. The supervisor must separately verify destruction and custody.

Put the work and evidence roots outside the checkout in separate owner-only
directories. Stage a read-only tree beside the manifest under inputs/. Its
files map includes the complete staged toolchain and client closure.

Stage the service and core built from --commit with the serviceCommit stamp.
Include build-receipt.json recording the Debug/static enterprise-openssl build,
Go 1.26.11, CMake/compiler versions, source commit and both binary digests.
For lego include the reviewed Go closure lock as lego-closure.json. Use a
copied Python environment with regular files for the Certbot stage. The approved runner image must supply the manifest's pinned OpenSSL,
libcrypto and ldd. See preflight() for the manifest fields and checks.
"""

import argparse
import base64
from collections import namedtuple
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import errno
import hashlib
import http.client
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/m2-openssl-acceptance"))
from accept import verify_backend  # noqa: E402
from lifecycle import CheckFailed, owns_listener, require  # noqa: E402

HERE = Path(__file__).resolve().parent
DNS = "edge-01.example.test"
IP = "127.0.0.1"
CASES = {"certbot": "E-ACME-01", "lego": "E-ACME-02"}
ENDPOINTS = {
    "newNonce": "/acme/new-nonce", "newAccount": "/acme/new-account",
    "newOrder": "/acme/new-order", "keyChange": "/acme/key-change",
    "revokeCert": "/acme/revoke-cert",
}
BUILD = {"profile": "enterprise-openssl", "type": "Debug", "shared": False,
         "go": "1.26.11"}
SHA256 = re.compile(r"[a-f0-9]{64}")
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{22,128}")
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)"
                 rb"-----END CERTIFICATE-----\s*")
MAX_BODY = 1024 * 1024
MAX_MANIFEST = 16 * MAX_BODY
MAX_STAGED_ENTRIES = 50_000
MAX_STAGED_BYTES = 2 * 1024**3
MAX_FILE_BYTES = 256 * MAX_BODY
MAX_STAGED_DEPTH = 32
TRUST_ROOT = Path("/etc/anopki-enterprise-http01")
WATCHDOG_POLICY = "cgroup-kill-and-scratch-disposal"
WATCHDOG_MARGIN = 5
RECEIPT_RESERVE = 2
Budget = namedtuple("Budget", ("work", "cleanup", "receipt"))


class DeadlineExpired(CheckFailed):
    """A phase exhausted its approved time budget."""


class CleanupFailed(CheckFailed):
    """An owned process or scratch directory failed to clean up."""


class MissingEvidence(RuntimeError):
    """An independent observation needed for a result is unavailable."""


def remaining(deadline, cap=None):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise DeadlineExpired("approved deadline expired")
    return seconds if cap is None else min(seconds, cap)


@contextmanager
def bounded(deadline):
    """Bound main-thread blocking operations with a monotonic phase deadline."""
    def expired(_signal, _frame):
        raise DeadlineExpired("approved deadline expired")

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
        yield
        remaining(deadline)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def read_limited(path, limit, deadline):
    with bounded(deadline), os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "input type or size limit exceeded")
        raw = stream.read(limit + 1)
        require(len(raw) <= limit, "input size limit exceeded")
        return raw


def sha256(path, deadline, limit=MAX_FILE_BYTES):
    hashed = hashlib.sha256()
    with bounded(deadline), os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "hash input type or size limit exceeded")
        total = 0
        while block := stream.read(MAX_BODY):
            remaining(deadline)
            total += len(block)
            require(total <= limit, "hash input grew past size limit")
            hashed.update(block)
        require(total == info.st_size, "hash input size changed")
    return hashed.hexdigest()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private_directory(path):
    path = path.resolve(strict=True)
    info = path.stat()
    require(path.is_dir() and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "private owner-only directory required")
    return path


def inventory(root, approved, deadline):
    require(isinstance(approved, dict) and 0 < len(approved) <= MAX_STAGED_ENTRIES,
            "invalid staged manifest inventory size")
    actual = {}
    pending = [(root, 0)]
    count = total = 0
    device = root.stat().st_dev
    with bounded(deadline):
        while pending:
            parent, depth = pending.pop()
            require(os.statvfs(parent).f_flag & os.ST_RDONLY, "staging must be read-only")
            with os.scandir(parent) as entries:
                for entry in entries:
                    remaining(deadline)
                    count += 1
                    require(count <= MAX_STAGED_ENTRIES and depth < MAX_STAGED_DEPTH,
                            "staged entry count or depth limit exceeded")
                    path = Path(entry.path)
                    relative = path.relative_to(root).as_posix()
                    info = entry.stat(follow_symlinks=False)
                    require(len(relative) <= 1024 and info.st_dev == device
                            and not stat.S_ISLNK(info.st_mode)
                            and os.statvfs(path).f_flag & os.ST_RDONLY,
                            "staged input path, type or mount mismatch")
                    if stat.S_ISDIR(info.st_mode):
                        pending.append((path, depth + 1))
                        continue
                    require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_FILE_BYTES
                            and SHA256.fullmatch(approved.get(relative, "")),
                            "staged file type, size or inventory mismatch")
                    total += info.st_size
                    require(total <= MAX_STAGED_BYTES, "staged total byte limit exceeded")
                    actual[relative] = info.st_size
    require(actual.keys() == approved.keys(), "staged closure is incomplete")
    return actual


def staged_files(root, approved, deadline):
    """Bound the entire inventory before hashing any file."""
    for name, size in inventory(root, approved, deadline).items():
        require(sha256(root / name, deadline, size) == approved[name], "staged file digest mismatch")


def locked_versions():
    return dict(line.split("==") for line in
                (HERE / "certbot-requirements.txt").read_text().splitlines()
                if line and not line.startswith("#"))


def verify_wheelhouse(files, versions):
    def normalize(name):
        return re.sub(r"[-_.]+", "-", name).lower()

    expected = sorted((normalize(name), version) for name, version in versions.items())
    observed = []
    for path in files:
        if path.startswith("wheelhouse/"):
            name = PurePosixPath(path)
            parts = name.stem.split("-")
            require(name.parent == PurePosixPath("wheelhouse") and name.suffix == ".whl"
                    and len(parts) in (5, 6), "invalid staged wheel name")
            observed.append((normalize(parts[0]), parts[1]))
    require(sorted(observed) == expected, "wheelhouse differs from the complete version lock")


def minimal_env(work):
    return {"HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C", "PATH": "/usr/bin:/bin",
            "GIT_OPTIONAL_LOCKS": "0"}


def stop_process(process, deadline):
    """Stop the owned session, reap the direct child and detect surviving children."""
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        if process.poll() is None:
            process.wait(timeout=remaining(deadline, 2))
    except (subprocess.TimeoutExpired, DeadlineExpired):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=remaining(deadline, 2))
        except (subprocess.TimeoutExpired, DeadlineExpired):
            pass
        return False
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return time.monotonic() < deadline
    return False


def run(argv, work, budget, *, env=None, input_data=None, start=None, cleanup=None):
    deadline = min(budget.work, time.monotonic() + 240)
    remaining(deadline)
    process = subprocess.Popen(argv, cwd=work, env=env or minimal_env(work),
                               start_new_session=True, stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE if start is None else subprocess.DEVNULL,
                               stderr=subprocess.PIPE if start is None else subprocess.DEVNULL)
    try:
        if start is not None:
            start()
        output, error = process.communicate(input=input_data, timeout=remaining(deadline))
        remaining(deadline)
        return process.returncode, output, error
    finally:
        try:
            stopped = stop_process(process, budget.cleanup)
        except (OSError, subprocess.SubprocessError):
            stopped = False
        if cleanup is not None:
            # Preserve any client failure while carrying the teardown failure separately.
            cleanup.append(stopped)
        elif not stopped:
            raise CleanupFailed("subprocess cleanup failed")


def checked(argv, work, budget, **kwargs):
    status, output, _ = run(argv, work, budget, **kwargs)
    require(status == 0, "preflight or verification command failed")
    return output


def elf_amd64(path):
    with path.open("rb") as stream:
        header = stream.read(20)
    return header.startswith(b"\x7fELF\x02\x01") and header[18:20] == b"\x3e\x00"


def file_identity(info):
    return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid}


def trusted_record(path, deadline):
    # Runner users cannot supply or replace approval/receipt files or their parents.
    require(path.parent == TRUST_ROOT, "unexpected authority record location")
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "authority directory must be controlled by root")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o222,
            "authority record must be root-owned and read-only")
    return read_limited(path, 64 * 1024, deadline)


def check_watchdog(watchdog, deadline):
    pid = watchdog["pid"]
    require(type(pid) is int and pid > 0 and pid != os.getpid(), "invalid watchdog process identity")
    proc = Path("/proc") / str(pid)
    require(proc.stat().st_uid == 0, "watchdog must be runner-admin owned")
    fields = read_limited(proc / "stat", 64 * 1024, deadline).decode().rsplit(")", 1)[-1].split()
    require(len(fields) > 19 and fields[0] not in ("Z", "X", "x")
            and int(fields[19]) == watchdog["start_ticks"], "approved watchdog process is absent")
    scope = read_limited(Path("/proc/self/cgroup"), MAX_BODY, deadline).decode().strip()
    supervisor = read_limited(proc / "cgroup", MAX_BODY, deadline).decode().strip()
    require(re.fullmatch(r"0::/[^\n]+", scope) and re.fullmatch(r"0::/[^\n]*", supervisor)
            and supervisor != scope and not supervisor.startswith(scope + "/"),
            "watchdog must be outside the dedicated run cgroup")


def local_isolation(deadline):
    def proc(name):
        return read_limited(Path("/proc") / name, MAX_BODY, deadline).decode("ascii")

    require(socket.if_nameindex() == [(1, "lo")], "loopback-only network namespace required")
    addresses = set(re.findall(r"(?:\+--|\|--) (\d+\.\d+\.\d+\.\d+)\n\s+/32 host LOCAL",
                               proc("net/fib_trie")))
    require(addresses == {IP}, "unexpected local IPv4 addresses")
    routes = [line.split() for line in proc("net/route").splitlines()[1:]]
    require(all(len(row) == 11 and row[:3] == ["lo", "0000007F", "00000000"] and row[7] == "000000FF"
                for row in routes), "unexpected IPv4 route")
    require(all(len(row) == 6 and row[0] == "0" * 31 + "1" and row[-1] == "lo"
                for row in map(str.split, proc("net/if_inet6").splitlines())), "unexpected IPv6 address")
    for route in map(str.split, proc("net/ipv6_route").splitlines()):
        require(len(route) == 10 and route[-1] == "lo"
                and (int(route[8], 16) & 0x200 or
                     (ipaddress.IPv6Address(int(route[0], 16)).is_loopback and route[1] == "80")),
                "unexpected IPv6 route")
    for name in ("tcp", "tcp6", "udp", "udp6"):
        rows = [line.split() for line in proc("net/" + name).splitlines()[1:]]
        require(not rows, "runner network namespace has preexisting TCP or UDP sockets")
    cgroup = proc("self/cgroup")
    require(re.fullmatch(r"0::/[^\n]+\n", cgroup), "dedicated cgroup v2 scope required")
    return {"boot_id": proc("sys/kernel/random/boot_id").strip(),
            "netns": Path("/proc/self/ns/net").stat().st_ino,
            "mountns": Path("/proc/self/ns/mnt").stat().st_ino,
            "cgroup_sha256": digest(cgroup.encode()), "uid": os.getuid()}


def verify_approval(args, work_root, evidence_root, started):
    """Verify root-provisioned receipts and local identities before any subprocess."""
    bootstrap_deadline = started + 15
    require(platform.system() == "Linux" and platform.machine() == "x86_64"
            and os.getuid() != 0 and os.geteuid() == os.getuid(), "nonroot Linux amd64 required")
    require(REFERENCE.fullmatch(args.approval) and SHA256.fullmatch(args.manifest_sha256),
            "approved reference and manifest digest required")
    require(read_limited(Path("/proc/self/uid_map"), 4096, bootstrap_deadline).split()
            == [b"0", b"0", b"4294967295"], "runner authority requires the initial user namespace")
    source = args.manifest.resolve(strict=True)
    raw = read_limited(source, MAX_MANIFEST, bootstrap_deadline)
    require(digest(raw) == args.manifest_sha256, "approval manifest digest mismatch")
    manifest = json.loads(raw)
    require(manifest["approval"] == args.approval and manifest["commit"] == args.commit
            and manifest["clients"] == args.client.split(",")
            and manifest["build"] == BUILD, "approval does not cover this run")
    require(all(REFERENCE.fullmatch(manifest[key]) for key in
                ("runner", "custodian", "reviewer", "retention", "budget_ref", "vault"))
            and all(SHA256.fullmatch(manifest[key]) for key in
                    ("image_sha256", "go_closure_sha256", "build_receipt_sha256")),
            "runner, budget, custody, review or build provenance missing")
    expires = datetime.fromisoformat(manifest["expires_at"])
    max_seconds, cleanup_seconds = manifest["max_seconds"], manifest["cleanup_seconds"]
    require(type(max_seconds) is int and type(cleanup_seconds) is int
            and 30 <= cleanup_seconds <= 300 and cleanup_seconds + WATCHDOG_MARGIN < max_seconds <= 7200,
            "invalid approved runtime or cleanup budget")

    def record(kind):
        raw = trusted_record(TRUST_ROOT / f"{args.approval}.{kind}.json", bootstrap_deadline)
        return json.loads(raw), digest(raw)

    approval, approval_sha = record("approval")
    runner, runner_sha = record("runner")
    custody, custody_sha = record("custody")
    common = {"schema": 1, "approval": args.approval, "manifest_sha256": args.manifest_sha256}
    require(all(all(receipt[key] == value for key, value in common.items())
                for receipt in (approval, runner, custody))
            and approval["verified_by"] == manifest["reviewer"]
            and approval["runner_sha256"] == runner_sha and approval["custody_sha256"] == custody_sha,
            "independent approval or receipt digest mismatch")
    require(all(runner[key] == manifest[key] for key in
                ("runner", "image_sha256", "budget_ref", "build_receipt_sha256"))
            and runner["egress"] == "denied" and runner["scope"] == "dedicated-cgroup"
            and runner["watchdog"]["policy"] == WATCHDOG_POLICY,
            "runner provenance, isolation or watchdog receipt mismatch")
    require(all(custody[key] == manifest[key] for key in ("vault", "custodian", "reviewer", "retention"))
            and custody["custodian"] != custody["reviewer"] and custody["access"] == "private"
            and custody["work"] == file_identity(work_root.stat())
            and custody["evidence"] == file_identity(evidence_root.stat()),
            "evidence custody or directory identity mismatch")

    armed = runner["watchdog"]["armed_ns"]
    cutoff = runner["watchdog"]["kill_ns"]
    now_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    require(type(armed) is int and type(cutoff) is int and armed <= now_boot < cutoff
            and cutoff - armed == max_seconds * 10**9, "watchdog window absent, expired or mismatched")
    live_at = time.monotonic()
    end = min(started + max_seconds, live_at + (cutoff - now_boot) / 10**9,
              live_at + (expires - datetime.now(timezone.utc)).total_seconds()) - WATCHDOG_MARGIN
    budget = Budget(end - cleanup_seconds, end - RECEIPT_RESERVE, end)
    remaining(budget.work)
    local_deadline = min(bootstrap_deadline, budget.work)
    check_watchdog(runner["watchdog"], local_deadline)
    require(runner["identity"] == local_isolation(local_deadline),
            "local runner or namespace identity differs from independent receipt")
    proofs = {"approval_sha256": approval_sha, "runner_sha256": runner_sha, "custody_sha256": custody_sha}
    return source, manifest, budget, proofs, custody


def preflight(args, work, evidence, source, manifest, budget):
    deadline = budget.work
    require(manifest["harness_sha256"] == sha256(Path(__file__), deadline)
            and manifest["requirements_sha256"] == sha256(HERE / "certbot-requirements.txt", deadline),
            "harness or requirement lock digest mismatch")
    root = source.parent / "inputs"
    require(root.is_dir() and not root.is_symlink(), "read-only input tree missing")
    staged_files(root, manifest["files"], deadline)
    require(checked(["git", "rev-parse", "HEAD"], ROOT, budget).decode().strip() == args.commit
            and not checked(["git", "status", "--porcelain", "--untracked-files=all"], ROOT, budget),
            "exact clean source checkout required")
    tools = {}
    names = {"core", "service"}
    if "certbot" in args.client.split(","):
        names.update(("certbot", "python"))
    if "lego" in args.client.split(","):
        names.update(("lego", "go"))
    for name in names:
        path = manifest["tools"][name]
        require(path in manifest["files"] and os.access(root / path, os.X_OK),
                "approved executable missing")
        tools[name] = root / path
        if name != "certbot":
            require(elf_amd64(tools[name]), "unexpected staged binary architecture")

    receipt_path = "build-receipt.json"
    require(manifest["files"].get(receipt_path) == manifest["build_receipt_sha256"],
            "approved build receipt missing")
    receipt = json.loads(read_limited(root / receipt_path, MAX_BODY, deadline))
    require(receipt["commit"] == args.commit and receipt["build"] == BUILD
            and all(isinstance(receipt[name], str) and receipt[name] for name in ("cmake", "compiler"))
            and all(receipt[name + "_sha256"] == manifest["files"][manifest["tools"][name]]
                    for name in ("core", "service")), "build receipt does not bind the staged binaries")

    for name in ("openssl", "ldd"):
        tools[name] = Path("/usr/bin") / name
        require(sha256(tools[name], deadline) == manifest["system_sha256"][name],
                "runner tool digest mismatch")
    linked = checked([tools["ldd"], tools["core"]], work, budget).decode()
    libraries = re.findall(r"^\s*(libcrypto\.\S+)\s+=>\s+(/\S+)", linked, re.M)
    require(len(libraries) == 1 and "anocrypto" not in linked.lower() and "not found" not in linked
            and sha256(Path(libraries[0][1]), deadline) == manifest["system_sha256"]["libcrypto"],
            "unexpected core linkage")
    backend = verify_backend(json.loads(checked([tools["core"], "backend", "info"], work, budget)))
    require(backend["backend_build_fingerprint"] == manifest["backend_build_fingerprint"],
            "unapproved core build fingerprint")
    openssl_version = checked([tools["openssl"], "version"], work, budget).decode().strip()
    require(openssl_version == manifest["openssl_version"], "unexpected OpenSSL CLI version")

    if "certbot" in tools:
        venv = tools["python"].parent.parent
        config = venv / "pyvenv.cfg"
        require(config.relative_to(root).as_posix() in manifest["files"]
                and re.search(r"^include-system-site-packages\s*=\s*false\s*$",
                              read_limited(config, 64 * 1024, deadline).decode(), re.M | re.I), "isolated Certbot virtual environment required")
        interpreter = checked([tools["python"], "-I", "-B", "--version"], work, budget).decode().strip()
        require(interpreter == "Python " + manifest["python_version"], "unexpected Certbot interpreter")
        versions = locked_versions()
        verify_wheelhouse(manifest["files"], versions)
        metadata = ("import importlib.metadata as m, json, sys; from pathlib import Path; "
                    "p=Path(sys.prefix).resolve(); "
                    "d={n:m.distribution(n) for n in sys.argv[2:]}; "
                    "assert p == Path(sys.argv[1]) and all("
                    "Path(v.locate_file('')).resolve().is_relative_to(p) for v in d.values()); "
                    "print(json.dumps({n:v.version for n,v in d.items()}))")
        observed = checked([tools["python"], "-I", "-B", "-c", metadata, venv, *versions], work, budget)
        require(versions["certbot"] == versions["acme"] == "5.6.0"
                and json.loads(observed) == versions, "installed Certbot closure differs from lock")
        code, output, error = run([tools["python"], "-I", "-B", tools["certbot"], "--version"], work, budget)
        require(code == 0 and (output + error).strip() == b"certbot 5.6.0", "unexpected Certbot CLI version")

    if "lego" in tools:
        require(manifest["files"].get("lego-closure.json") == manifest["go_closure_sha256"],
                "approved lego closure lock missing")
        closure = json.loads(read_limited(root / "lego-closure.json", MAX_BODY, deadline))
        modules = closure["modules"]
        require(closure["version"] == "4.35.2" and closure["go"] == BUILD["go"]
                and closure["lego_sha256"] == manifest["files"][manifest["tools"]["lego"]]
                and isinstance(modules, dict) and modules
                and all(SHA256.fullmatch(module_digest) for module_digest in modules.values()),
                "lego closure does not bind the staged binary")
        version = checked([tools["lego"], "--version"], work, budget).decode().strip()
        require(re.fullmatch(r"lego version v?4\.35\.2(?:\+dev-release)? linux/amd64", version),
                "unexpected lego CLI version")
        env = minimal_env(work) | {"GOTOOLCHAIN": "local", "GOENV": "off", "GOWORK": "off",
                                   "GO111MODULE": "off", "GOPROXY": "off", "GOSUMDB": "off",
                                   "GOCACHE": str(work / "go-cache"), "CGO_ENABLED": "0"}
        require(checked([tools["go"], "version"], work, budget, env=env).strip()
                == b"go version go1.26.11 linux/amd64", "unexpected Go version")
        tools["proxy"] = work / "acme-https-proxy"
        checked([tools["go"], "build", "-trimpath", "-o", tools["proxy"],
                 HERE / "acme-https-proxy.go"], work, budget, env=env)

    evidence.update(backend=backend, approval=args.approval, manifest_sha256=args.manifest_sha256,
                    harness_sha256=manifest["harness_sha256"],
                    binaries={name: sha256(path, deadline) for name, path in tools.items()},
                    closure_sha256={"lego": manifest["go_closure_sha256"],
                                    "libcrypto": manifest["system_sha256"]["libcrypto"]})
    return tools, backend


def available_port(deadline):
    with bounded(deadline), socket.socket() as listener:
        listener.bind((IP, 0))
        return listener.getsockname()[1]


def port_closed(port, deadline):
    with bounded(deadline), socket.socket() as probe:
        probe.settimeout(remaining(deadline, 1))
        return probe.connect_ex((IP, port)) == errno.ECONNREFUSED


@contextmanager
def owned_listener(argv, port, work, budget, cleanup, env=None):
    ready_by = min(budget.work, time.monotonic() + 20)
    remaining(ready_by)
    process = subprocess.Popen(argv, cwd=work, env=env or minimal_env(work), start_new_session=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with bounded(ready_by):
            while not owns_listener(process.pid, port):
                require(process.poll() is None, "owned listener did not start")
                time.sleep(remaining(ready_by, 0.05))
        yield
        require(process.poll() is None, "owned listener exited before verification completed")
    finally:
        cleanup.append(False)
        try:
            cleanup[-1] = stop_process(process, budget.cleanup) and port_closed(port, budget.cleanup)
        except (CheckFailed, OSError, subprocess.SubprocessError):
            pass


@contextmanager
def webroot_listener(webroot, budget, cleanup):
    observations = set()
    challenge_dir = webroot / ".well-known/acme-challenge"
    stop = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            prefix = "/.well-known/acme-challenge/"
            token = self.path.removeprefix(prefix)
            if not self.path.startswith(prefix) or not TOKEN.fullmatch(token):
                self.send_error(404)
                return
            try:
                with os.fdopen(os.open(token, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                       dir_fd=directory_fd), "rb") as stream:
                    body = stream.read(513) if stat.S_ISREG(os.fstat(stream.fileno()).st_mode) else b""
            except OSError:
                body = b""
            if not 0 < len(body) <= 512:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            observations.add((token, digest(body.strip())))

        def setup(self):
            self.request.settimeout(remaining(budget.work, 2))
            super().setup()

    class QuietServer(HTTPServer):
        timeout = 0.05

        def handle_error(self, *_args):
            pass

    def serve(server):
        while not stop.is_set() and time.monotonic() < budget.work:
            server.handle_request()

    remaining(budget.work)
    directory_fd = os.open(challenge_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    thread = None
    try:
        with QuietServer((IP, 0), Handler) as server:
            port = server.server_port
            thread = threading.Thread(target=serve, args=(server,), daemon=True)
            thread.start()
            try:
                remaining(budget.work)
                yield port, observations
            finally:
                cleanup.append(False)
                stop.set()
                try:
                    thread.join(timeout=remaining(budget.cleanup, 3))
                    server.server_close()
                    cleanup[-1] = not thread.is_alive() and port_closed(port, budget.cleanup)
                except (CheckFailed, OSError):
                    pass
    finally:
        if thread is None or not thread.is_alive():
            os.close(directory_fd)


def request(port, method, route, expected, deadline, *, proxy=False, token=None):
    request_end = min(deadline, time.monotonic() + 3)
    with bounded(request_end):
        timeout = remaining(request_end)
        if proxy:
            # Only the owned self-signed loopback proxy uses unverified TLS.
            connection = http.client.HTTPSConnection(IP, port, timeout=timeout,
                                                      context=ssl._create_unverified_context())
        else:
            connection = http.client.HTTPConnection(IP, port, timeout=timeout)
        try:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            connection.request(method, route, headers=headers)
            remaining(request_end)
            response = connection.getresponse()
            remaining(request_end)
            data = response.read(MAX_BODY + 1)
            require(response.status == expected and len(data) <= MAX_BODY, "unexpected HTTP response")
            return data, response.headers
        finally:
            connection.close()


def verify_directory(directory, origin):
    require(set(directory) == {*ENDPOINTS, "meta"}
            and all(directory[name] == origin + route for name, route in ENDPOINTS.items())
            and directory["meta"] == {"externalAccountRequired": False},
            "unexpected ACME directory endpoints or metadata")


def client_command(client, tools, work, webroot, origin):
    scheme = {"certbot": "http", "lego": "https"}[client]
    require(re.fullmatch(rf"{scheme}://127\.0\.0\.1:[1-9][0-9]{{0,4}}", origin)
            and int(origin.rsplit(":", 1)[1]) <= 65535, "client requires its owned loopback origin")
    directory = origin + "/acme/directory"
    if client == "certbot":
        return [tools["python"], "-I", "-B", tools["certbot"], "certonly",
                "--server", directory, "--webroot", "--webroot-path", webroot,
                "--non-interactive", "--agree-tos", "--email", "ops@example.test", "--no-eff-email",
                "--config", work / "certbot.ini", "--config-dir", work / "config",
                "--work-dir", work / "work", "--logs-dir", work / "logs",
                "--key-type", "ecdsa", "--elliptic-curve", "secp256r1", "-d", DNS]
    return [tools["lego"], "--path", work / "lego", "--server", directory,
            "--email", "ops@example.test", "--domains", DNS, "--tls-skip-verify",
            "--http", "--http.webroot", webroot, "--accept-tos", "--key-type", "rsa2048", "run"]


@contextmanager
def read_db(path):
    if path.is_symlink() or not path.is_file():
        raise MissingEvidence("disposable SQLite evidence unavailable")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only = ON")
        db.execute("BEGIN")
        yield db


def one(db, table):
    # Callers supply fixed schema names only.
    rows = db.execute(f"SELECT * FROM {table} LIMIT 2").fetchall()
    require(len(rows) == 1, f"expected exactly one {table} row")
    return rows[0]


def pem_chain(data):
    certificates = []
    while data.strip():
        match = PEM.match(data.lstrip())
        require(match, "invalid PEM certificate chain")
        certificates.append(base64.b64decode(b"".join(match[1].split()), validate=True))
        data = data.lstrip()[match.end():]
    return certificates


def account_key(account, client):
    jwk = json.loads(account["key_jwk_json"])
    fields = ("kty", "n", "e") if client == "certbot" else ("kty", "crv", "x", "y")
    required = {key: jwk.get(key) for key in fields}
    require(all(isinstance(value, str) and value for value in required.values())
            and (required["kty"] == "RSA" if client == "certbot" else
                 required["kty"] == "EC" and required["crv"] == "P-256"),
            "unexpected observed account key algorithm")
    thumbprint = base64.urlsafe_b64encode(hashlib.sha256(
        json.dumps(required, sort_keys=True, separators=(",", ":")).encode()).digest()).decode().rstrip("=")
    require(thumbprint == account["key_thumbprint"], "account JWK thumbprint mismatch")
    return "RSA" if client == "certbot" else "P-256"


def only_dns(row, dns_field, ip_field):
    return json.loads(row[dns_field]) == [DNS] and json.loads(row[ip_field]) in ([], None)


def verify_rows(db, client, issuer_id, profile_id, observations):
    account = one(db, "acme_accounts")
    order = one(db, "acme_orders")
    authz = one(db, "acme_authorizations")
    challenge = one(db, "acme_challenges")
    enrollment = one(db, "enrollments")
    certificate = one(db, "certificates")
    attempt = one(db, "certificate_issuance_attempts")
    identity = one(db, "identities")
    require(account["status"] == "valid" and account["terms_of_service_agreed"] == 1
            and order["account_id"] == account["id"], "invalid account or order binding")
    algorithm = account_key(account, client)
    require(order["status"] == authz["status"] == challenge["status"] == certificate["status"] == "valid"
            and enrollment["status"] == "issued" and attempt["status"] == "finalized"
            and authz["order_id"] == order["id"] and authz["identifier_type"] == "dns"
            and authz["identifier_value"] == DNS and challenge["authorization_id"] == authz["id"]
            and challenge["type"] == "http-01" and challenge["validated_at"]
            and only_dns(order, "requested_dns_names", "requested_ip_addresses"),
            "invalid order, authorization, challenge or issuance state")
    token = challenge["token"]
    expected = digest(f'{token}.{account["key_thumbprint"]}'.encode())
    if not observations:
        raise MissingEvidence("successful HTTP-01 request was not observed")
    require(observations == {(token, expected)}, "webroot observation differs from committed challenge")

    require(all(row["identity_id"] == identity["id"] and row["issuer_id"] == issuer_id
                and row["certificate_profile_id"] == profile_id
                for row in (order, enrollment, certificate))
            and order["enrollment_id"] == certificate["enrollment_id"] == attempt["enrollment_id"] == enrollment["id"]
            and order["certificate_id"] == attempt["certificate_id"] == certificate["id"]
            and attempt["serial_number"] == certificate["serial_number"]
            and attempt["certificate_pem"] == certificate["certificate_pem"]
            and attempt["finalized_at"] and order["csr_pem"] == enrollment["csr_pem"]
            and order["csr_pem"] and only_dns(certificate, "dns_names", "ip_addresses"),
            "committed certificate, enrollment or CSR binding mismatch")
    return order, certificate, algorithm


def verify_issuer(work, db_file, openssl, deadline):
    with bounded(deadline), read_db(db_file) as db:
        issuer = one(db, "issuers")
        profile = one(db, "certificate_profiles")
    key = work / "issuer.key"
    require(Path(issuer["key_ref"]) == key and not key.is_symlink()
            and stat.S_IMODE(key.stat().st_mode) == 0o600
            and profile["issuer_id"] == issuer["id"] and profile["validity_period_seconds"] == 86400
            and json.loads(profile["allowed_signature_algorithms"]) == ["rsa_with_sha256"]
            and json.loads(profile["allowed_key_algorithms"]) in (None, []),
            "unexpected disposable issuer or profile policy")
    path = work / "issuer.pem"
    path.write_text(issuer["certificate_pem"])
    require(len(pem_chain(path.read_bytes())) == 1, "expected one bootstrap issuer")
    details = openssl("x509", "-in", path, "-noout", "-text").decode()
    require("CA:TRUE" in details and "Certificate Sign" in details
            and re.search(r"Subject Key Identifier:\s*\n\s*(?:[0-9A-F]{2}:){19}[0-9A-F]{2}\s", details)
            and "Public Key Algorithm: rsaEncryption" in details and "Public-Key: (2048 bit)" in details
            and openssl("x509", "-in", path, "-pubkey", "-noout") == openssl("pkey", "-in", key, "-pubout"),
            "issuer RSA key, CA extensions or SKI mismatch")
    openssl("verify", "-check_ss_sig", "-trusted", path, path)
    return issuer["id"], profile["id"], path


def output_file(path, work):
    try:
        target = path.resolve(strict=True)
    except FileNotFoundError:
        raise MissingEvidence("expected client artifact unavailable") from None
    require(target.is_relative_to(work) and target.is_file() and target.stat().st_size <= MAX_BODY,
            "client artifact escaped the owned case or exceeded its size bound")
    return target


def verify_leaf(client, work, issuer, order, certificate, openssl, now):
    if client == "certbot":
        live = work / "config/live" / DNS
        leaf, chain, full, key = (output_file(live / name, work) for name in
                                 ("cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"))
        leaf_der, chain_der = pem_chain(leaf.read_bytes()), pem_chain(chain.read_bytes())
        require(len(leaf_der) == len(chain_der) == 1
                and pem_chain(full.read_bytes()) == leaf_der + chain_der, "Certbot chain assembly mismatch")
    else:
        live = work / "lego/certificates" / DNS
        full, chain, key = (output_file(live.parent / (DNS + suffix), work)
                            for suffix in (".crt", ".issuer.crt", ".key"))
        chain_der = pem_chain(chain.read_bytes())
        bundle = pem_chain(full.read_bytes())
        require(len(chain_der) == 1 and len(bundle) == 2 and bundle[1:] == chain_der,
                "lego chain assembly mismatch")
        leaf_der = bundle[:1]
        leaf = work / "leaf.pem"
        leaf.write_text(ssl.DER_cert_to_PEM_cert(leaf_der[0]))

    require(leaf_der == pem_chain(certificate["certificate_pem"].encode())
            and chain_der == pem_chain(issuer.read_bytes()), "downloaded leaf or issuer differs from SQLite")
    openssl("verify", "-trusted", issuer, "-verify_hostname", DNS, "-purpose", "sslserver", leaf)
    details = openssl("x509", "-in", leaf, "-noout", "-text").decode()
    require(re.findall(r"Signature Algorithm: (\S+)", details) == ["sha256WithRSAEncryption"] * 2,
            "leaf signature algorithm mismatch")
    san = openssl("x509", "-in", leaf, "-noout", "-ext", "subjectAltName").decode().splitlines()
    require(len(san) == 2 and "Subject Alternative Name" in san[0] and san[1].strip() == f"DNS:{DNS}",
            "leaf SAN set mismatch")
    csrpem = order["csr_pem"].encode()
    csr_public = openssl("req", "-verify", "-pubkey", "-noout", input_data=csrpem, csr_signature=True)
    csr_text = openssl("req", "-text", "-noout", input_data=csrpem).decode()
    expected = ("id-ecPublicKey", "ASN1 OID: prime256v1") if client == "certbot" else (
        "rsaEncryption", "Public-Key: (2048 bit)")
    require(f"Public Key Algorithm: {expected[0]}" in csr_text and expected[1] in csr_text
            and csr_public == openssl("pkey", "-in", key, "-pubout")
            == openssl("x509", "-in", leaf, "-pubkey", "-noout"),
            "CSR or client key differs from the issued SPKI")
    data = openssl("x509", "-in", leaf, "-noout", "-serial", "-dates").decode().splitlines()
    values = dict(line.split("=", 1) for line in data)
    before, after = (parsedate_to_datetime(values[name]) for name in ("notBefore", "notAfter"))
    require(int(values["serial"], 16) == int(certificate["serial_number"]) > 0
            and before == datetime.fromisoformat(certificate["not_before"])
            and after == datetime.fromisoformat(certificate["not_after"])
            and abs((after - datetime.fromisoformat(order["requested_not_after"])).total_seconds()) < 1
            and before <= now < after and 82800 <= (after - before).total_seconds() <= 86400
            and (after - now).total_seconds() >= 3600, "leaf serial or validity mismatch")
    return {"leaf_der_sha256": digest(leaf_der[0]), "issuer_der_sha256": digest(chain_der[0]),
            "spki_pem_sha256": digest(csr_public), "csr_key": "P-256" if client == "certbot" else "RSA-2048"}


def exercise(client, work, tools, backend, commit, budget, case, cleanup):
    remaining(budget.work)
    webroot = work / "webroot"
    (webroot / ".well-known/acme-challenge").mkdir(parents=True)
    (work / "certbot.ini").touch()
    db_file = work / "anopki.db"
    operator = secrets.token_hex(32)
    case["stage"] = "service_setup"

    def openssl(*args, csr_signature=False, **kwargs):
        code, output, error = run([tools["openssl"], *args], work, budget, cleanup=cleanup, **kwargs)
        require(code == 0 and (not csr_signature or b"self-signature verify OK" in error),
                "OpenSSL verification failed")
        return output

    def probe(port, method, route, expected, **kwargs):
        return request(port, method, route, expected, budget.work, **kwargs)

    with ExitStack() as stack:
        webport, observations = stack.enter_context(webroot_listener(webroot, budget, cleanup))
        port = available_port(budget.work)
        base = f"http://{IP}:{port}"
        env = minimal_env(work) | {
            "ANOPKI_ENV": "development", "ANOPKI_AUTH_MODE": "api_key",
            "ANOPKI_BOOTSTRAP_API_KEY": operator, "ANOPKI_API_KEY_PEPPER": secrets.token_hex(32),
            "ANOPKI_ADDR": f"{IP}:{port}", "ANOPKI_DB_DRIVER": "sqlite", "ANOPKI_DB_DSN": str(db_file),
            "ANOPKI_CORE_BIN": str(tools["core"]), "ANOPKI_ACME_BOOTSTRAP_DEFAULTS": "true",
            "ANOPKI_ACME_BOOTSTRAP_ISSUER_KEY_REF": str(work / "issuer.key"),
            "ANOPKI_ACME_DEFAULT_VALIDITY": "24h", "ANOPKI_ACME_NONCE_STORE": "sql",
            "ANOPKI_ACME_HTTP01_BASE_URL": f"http://{IP}:{webport}",
            "ANOPKI_OUTBOX_ENABLED": "false", "ANOPKI_EXPIRATION_SCAN_ENABLED": "false",
        }
        stack.enter_context(owned_listener([tools["service"]], port, work, budget, cleanup, env))
        probe(port, "GET", "/readyz", 200)
        case["stage"] = "backend_identity"
        version = json.loads(probe(port, "GET", "/version", 200)[0])
        require(version["commit"] == commit and verify_backend(version["backend"]) == backend,
                "service and approved core build identities differ")
        case["stage"] = "admin_auth"
        probe(port, "GET", "/certificate-profiles", 401)
        probe(port, "GET", "/certificate-profiles", 401, token=secrets.token_hex(32))
        profiles = json.loads(probe(port, "GET", "/certificate-profiles", 200, token=operator)[0])
        require(len(profiles) == 1, "authenticated profile readback did not return the bootstrap profile")
        case["stage"] = "issuer_policy"
        issuer_id, profile_id, issuer = verify_issuer(work, db_file, openssl, budget.work)
        require(profiles[0]["id"] == profile_id, "profile API and SQLite readback differ")
        case["stage"] = "directory"
        verify_directory(json.loads(probe(port, "GET", "/acme/directory", 200)[0]), base)

        origin = base
        if client == "lego":
            case["stage"] = "proxy_setup"
            proxy_port = available_port(budget.work)
            stack.enter_context(owned_listener(
                [tools["proxy"], "-listen", f"{IP}:{proxy_port}", "-target", base],
                proxy_port, work, budget, cleanup))
            port = proxy_port
            origin = f"https://{IP}:{port}"
            verify_directory(json.loads(probe(port, "GET", "/acme/directory", 200, proxy=True)[0]), origin)

        case["stage"] = "nonce_preflight"
        _, headers = probe(port, "HEAD", ENDPOINTS["newNonce"], 200, proxy=client == "lego")
        require(TOKEN.fullmatch(headers.get("Replay-Nonce", "")) and headers.get("Cache-Control") == "no-store",
                "public ACME nonce response mismatch")
        case["stage"] = "client"

        def invoked():
            case["status"] = "FAIL"
            case["client_invoked"] = True

        code, _, _ = run(client_command(client, tools, work, webroot, origin),
                         work, budget, start=invoked, cleanup=cleanup)
        case["client_exit"] = code
        require(code == 0, "first client invocation returned nonzero")
        require(all(cleanup), "client process cleanup failed")

        case["stage"] = "independent_readback"
        with bounded(budget.work), read_db(db_file) as db:
            order, certificate, algorithm = verify_rows(db, client, issuer_id, profile_id, observations)
        case["stage"] = "certificate_verification"
        case.update(verify_leaf(client, work, issuer, order, certificate, openssl,
                                datetime.now(timezone.utc)), account_key=algorithm)
        remaining(budget.work)
    case["stage"] = "cleanup"
    require(all(cleanup), "owned listener cleanup failed")
    case.update(status="PASS", stage="complete")



def remove_scratch(path, deadline):
    try:
        with bounded(deadline):
            if os.path.lexists(path):
                shutil.rmtree(path)
            return not os.path.lexists(path)
    except (OSError, DeadlineExpired):
        return False


def execute(args, evidence):
    started = time.monotonic()
    evidence["preflight"] = "FAIL"
    with bounded(started + 15):
        work_root = private_directory(args.work_dir)
        evidence_root = private_directory(args.evidence_dir)
        require(not work_root.is_relative_to(ROOT) and not evidence_root.is_relative_to(ROOT)
                and not evidence_root.is_relative_to(work_root) and not work_root.is_relative_to(evidence_root),
                "scratch and evidence require separate private directories outside the source tree")
    source, manifest, budget, proofs, custody = verify_approval(args, work_root, evidence_root, started)
    evidence["verified_receipts"] = proofs
    # The custody gate precedes all writes. An existing receipt prevents replay.
    remaining(budget.work)
    evidence_fd = os.open(evidence_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(evidence_fd)
        require(file_identity(info) == custody["evidence"] and stat.S_IMODE(info.st_mode) == 0o700,
                "approved evidence directory changed")
        remaining(budget.work)
        fd = os.open("enterprise-http01.json",
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600, dir_fd=evidence_fd)
    finally:
        os.close(evidence_fd)
    with os.fdopen(fd, "w") as receipt:
        scratch = None
        safe_to_remove = True
        try:
            with bounded(budget.work):
                info = work_root.stat(follow_symlinks=False)
                require(file_identity(info) == custody["work"] and stat.S_IMODE(info.st_mode) == 0o700,
                        "approved work directory changed")
                scratch = Path(tempfile.mkdtemp(prefix="enterprise-http01-", dir=work_root))
            tools, backend = preflight(args, scratch, evidence, source, manifest, budget)
            evidence["preflight"] = "PASS"
            for client in args.client.split(","):
                case = evidence["cases"][CASES[client]]
                work = scratch / client
                cleanup = []
                case_started = time.monotonic()
                try:
                    with bounded(budget.work):
                        work.mkdir(mode=0o700)
                    exercise(client, work, tools, backend, args.commit, budget, case, cleanup)
                except (MissingEvidence, sqlite3.Error) as exc:
                    if case["client_invoked"]:
                        case["status"] = "INCONCLUSIVE"
                    case["failure"] = str(exc) if isinstance(exc, MissingEvidence) else "SQLite evidence unreadable"
                except (CheckFailed, OSError, ValueError, KeyError, IndexError, TypeError,
                        http.client.HTTPException, subprocess.SubprocessError, KeyboardInterrupt) as exc:
                    case["failure"] = str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__
                    if isinstance(exc, (DeadlineExpired, KeyboardInterrupt)):
                        break
                finally:
                    safe_to_remove = all(cleanup)
                    try:
                        clean = safe_to_remove and remove_scratch(work, budget.cleanup)
                    except KeyboardInterrupt:
                        clean = False
                    case["cleanup"] = "PASS" if clean else "FAIL"
                    case["cleanup_checks"] = {"owned_checks_passed": sum(cleanup),
                                              "owned_checks_total": len(cleanup),
                                              "scratch_removed": clean}
                    case["elapsed_seconds"] = round(time.monotonic() - case_started, 3)
                    if not clean:
                        case["status"] = "FAIL"
                if not clean:
                    break
        except (CheckFailed, OSError, ValueError, KeyError, TypeError,
                subprocess.SubprocessError, KeyboardInterrupt) as exc:
            safe_to_remove = not isinstance(exc, CleanupFailed)
            evidence["failure"] = str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__
        finally:
            if scratch is not None:
                removed = safe_to_remove and remove_scratch(scratch, budget.cleanup)
                case_cleanup_failed = any(case["cleanup"] == "FAIL" for case in evidence["cases"].values())
                evidence["cleanup"] = "PASS" if removed and not case_cleanup_failed else "FAIL"
            evidence["elapsed_seconds"] = round(time.monotonic() - started, 3)
            try:
                with bounded(budget.receipt):
                    json.dump(evidence, receipt, indent=2)
                    receipt.write("\n")
                    receipt.flush()
                    os.fsync(receipt.fileno())
            except (OSError, DeadlineExpired, KeyboardInterrupt):
                evidence["cleanup"] = "FAIL"
                evidence["receipt_failure"] = "approved custody receipt could not be persisted"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--approval", required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--client", required=True, choices=("certbot", "lego", "certbot,lego"))
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit):
        parser.error("--commit requires a full lowercase SHA")
    os.umask(0o077)

    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    evidence = {
        "schema_version": 1, "commit": args.commit, "profile": BUILD["profile"],
        "preflight": "NOT_RUN", "cleanup": "NOT_RUN",
        "cases": {case: {"status": "NOT_RUN", "client_invoked": False, "cleanup": "NOT_RUN",
                         "stage": "pending"} for case in CASES.values()},
    }
    try:
        execute(args, evidence)
    except (CheckFailed, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt) as exc:
        evidence["failure"] = str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__
    print(json.dumps(evidence, indent=2))
    selected = (evidence["cases"][CASES[client]] for client in args.client.split(","))
    return int(evidence["cleanup"] != "PASS" or
               any(case["status"] != "PASS" or case["cleanup"] != "PASS" for case in selected))


if __name__ == "__main__":
    sys.exit(main())
