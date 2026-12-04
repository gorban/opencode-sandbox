"""Compose acquisition against a local fake Podman with a real synthetic OCI export."""

import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from peer_acquisition_commands import GuestPaths
from peer_acquisition_exec import CommandCustody, run_command
from peer_acquisition_stage import EXPORT_RECEIPT_NAME, SOURCE_RECEIPT_NAME, finalize_stage
from peer_acquisition_transaction import ProxySettlement, run_acquisition_transaction
from peer_origin_server import ServeOutcome
from test_peer_acquisition_plan import _load, _raw, _record
from test_peer_image_archive import _fixture


class _SyntheticGuest:
    """Replace only the VM's independently verified firewall and proxy receipts."""

    def __init__(self):
        self.proxy_active = False
        self.custody = CommandCustody()
        self.command_quiescence_checks = 0

    @staticmethod
    def verify_deny_probe(_plan, _deadline):
        return ProxySettlement("synthetic-denial", ServeOutcome(1, policy_denied=1))

    @contextmanager
    def pull_proxy(self, _plan, _deadline):
        self.proxy_active = True
        try:
            yield self
        finally:
            self.proxy_active = False

    generation = "synthetic-pull"

    def settle(self, _deadline):
        self.proxy_active = False
        return ProxySettlement(self.generation, ServeOutcome(1, authorized_clean=1))

    def execute(self, command, deadline, *, stdout_limit):
        if ("HTTPS_PROXY" in command.env) != self.proxy_active:
            raise AssertionError("Synthetic command reached the wrong proxy phase")
        return run_command(command, stdout_limit=stdout_limit, timeout=deadline - time.monotonic(),
                           custody=self.custody)

    def verify_command_quiescence(self, _deadline):
        # The fake executable has no descendants. Exercise the adapter callback
        # without calling this a process census for a real Podman command.
        if self.custody.pending:
            raise AssertionError("Synthetic command retained a process")
        self.command_quiescence_checks += 1

    @staticmethod
    def verify_export(paths, source_receipt, _source_receipt_sha256, _deadline):
        return finalize_stage(paths.archive, source_receipt)


def _fake_podman(path, plan, archive, source):
    image = "sha256:" + source["image_id"]
    inspect = [{
        "Id": image,
        "RepoDigests": [plan.pull_reference],
        "Os": source["os"],
        "Architecture": source["architecture"],
        "RootFS": {"Type": "layers", "Layers": source["diff_ids"]},
        "Labels": {"ignored": "synthetic metadata"},
    }]
    path.write_text(
        f"""#!/usr/bin/python3
import base64
import os
import sys

arguments = sys.argv[1:]
assert os.environ["PODMAN_NO_PAUSE_PROCESS"] == "1"
if arguments[:2] == ["image", "pull"]:
    assert arguments[-1] == {plan.pull_reference!r}
    assert os.environ["HTTPS_PROXY"] == {plan.proxy_environment["HTTPS_PROXY"]!r}
    print({image!r})
elif arguments == ["image", "inspect", {image!r}]:
    assert "HTTPS_PROXY" not in os.environ
    print({json.dumps(inspect)!r})
elif arguments[:3] == ["image", "save", "--format=oci-archive"]:
    assert arguments[4:] == [{image!r}]
    assert "HTTPS_PROXY" not in os.environ
    destination = arguments[3].removeprefix("--output=")
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(base64.b64decode({base64.b64encode(archive)!r}))
else:
    raise AssertionError("Unexpected command")
""",
        encoding="ascii",
    )
    path.chmod(0o700)


def _synthetic_paths(root, plan, archive, source):
    for child in ("home", "runtime", "tmp", "stage"):
        (root / child).mkdir(mode=0o700)
    executable = root / "fake-podman"
    _fake_podman(executable, plan, archive, source)
    return GuestPaths(*map(str, (
        executable, root / "home", root / "runtime", root / "tmp",
        root / "empty-auth.json", root / "stage" / "image.tar",
    )))


class AcquisitionCompositionTests(unittest.TestCase):
    def test_real_executor_and_stage_consume_the_same_synthetic_transaction(self):
        plan = _load(_raw(_record()))
        archive, source = _fixture()
        with tempfile.TemporaryDirectory(prefix="oc-peer-composition-") as temporary:
            paths = _synthetic_paths(Path(temporary), plan, archive, source)
            destination = Path(paths.archive)
            guest = _SyntheticGuest()
            transaction = run_acquisition_transaction(plan, paths, guest,
                                                      deadline=time.monotonic() + 10)
            self.assertEqual(guest.command_quiescence_checks, 3)
            self.assertEqual(transaction.image_id, "sha256:" + source["image_id"])
            self.assertEqual(destination.read_bytes(), archive)
            self.assertEqual((destination.parent / SOURCE_RECEIPT_NAME).read_bytes(),
                             transaction.source_receipt)
            self.assertEqual((destination.parent / EXPORT_RECEIPT_NAME).read_bytes(),
                             transaction.export_receipt)
            self.assertEqual(transaction.export_receipt_sha256,
                             hashlib.sha256(transaction.export_receipt).hexdigest())

    @unittest.skipIf(os.getuid() == 0 or os.getresuid() != (os.getuid(),) * 3,
                     "The command shim requires an ordinary unprivileged UID")
    def test_command_entrypoint_runs_all_roles_with_exact_private_stdio(self):
        uid = os.getuid()
        raw = _raw(_record(acquisition_uid=uid, proxy_uid=33003 if uid == 33002 else 33002))
        plan = _load(raw)
        archive, source = _fixture()
        image = "sha256:" + source["image_id"]
        entry = Path(__file__).with_name("peer_acquisition_job.py")
        with tempfile.TemporaryDirectory(prefix="oc-peer-command-entry-") as temporary:
            paths = _synthetic_paths(Path(temporary), plan, archive, source)
            command_pins = (plan.sha256, paths.podman, paths.home, paths.runtime_dir,
                            paths.temp_dir, paths.authfile, paths.archive)
            outputs = {}
            for role in ("pull", "inspect", "save"):
                image_arg = () if role == "pull" else (image,)
                result = subprocess.run(
                    ("/usr/bin/python3", "-EBsS", str(entry), role, *command_pins, *image_arg),
                    input=raw, capture_output=True, timeout=10, check=False, cwd="/",
                    env={"PATH": "/usr/bin", "LC_ALL": "C"},
                )
                self.assertEqual(result.returncode, 0, role)
                self.assertEqual(result.stderr, b"", role)
                outputs[role] = result.stdout
            self.assertEqual(outputs["pull"], image.encode("ascii") + b"\n")
            self.assertEqual(json.loads(outputs["inspect"])[0]["Id"], image)
            self.assertEqual(outputs["save"], b"")
            self.assertEqual(Path(paths.archive).read_bytes(), archive)
