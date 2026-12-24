"""A derived seccomp profile on disk, as the launcher stores it, for launch-spec fixtures."""

import atexit
import hashlib
import os
from pathlib import Path
import shutil
import tempfile

BODY = b'{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}'
DIGEST = hashlib.sha256(BODY).hexdigest()
HARDENING = f"seccomp-{DIGEST[:32]}-core0"
_directory = None


def profile_path() -> Path:
    """The stored profile, written once per test process and removed at exit."""
    global _directory
    if _directory is None:
        _directory = Path(tempfile.mkdtemp(prefix="oc-seccomp-fixture-"))
        atexit.register(shutil.rmtree, _directory, ignore_errors=True)
    path = _directory / f"seccomp-{DIGEST[:32]}.json"
    if not path.is_file() or path.read_bytes() != BODY:
        path.unlink(missing_ok=True)
        # The mode is set on the descriptor: some suites patch os.chmod while building a spec.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(BODY)
    return path


def hardening_spec() -> dict:
    return {"seccomp": str(profile_path()), "seccomp_digest": DIGEST, "hardening": HARDENING}
