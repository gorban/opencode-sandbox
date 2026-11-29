"""Private, offline reference for Gate 2 owner ordering.

The caller provisions a trusted, fresh, owner-only scratch directory. Runtime
lineage, writer custody and controller attestations are inputs to this fixture;
this module does not discover or authenticate them.
"""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import threading
import time
from typing import Callable, Iterator

from evidence import AttemptBinding, HEX_256, Unqualified


MAX_REQUEST = 65536
HOST_FENCE_TIMEOUT = 1.0


def _binding_bytes(binding: AttemptBinding) -> str:
    return json.dumps(asdict(binding), sort_keys=True, separators=(",", ":"))


class _Journal:
    def __init__(self, path: Path, binding: AttemptBinding, schema: str, fresh: bool) -> None:
        self._uri = path.as_uri() + "?mode=rw"
        self._binding = _binding_bytes(binding)
        if fresh:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
            os.close(fd)
            with self.transaction(verify=False) as db:
                db.execute(schema)
                db.execute("INSERT INTO state (id, binding) VALUES (1, ?)", (self._binding,))
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        with self.transaction():
            pass

    @contextmanager
    def transaction(self, *, verify: bool = True) -> Iterator[sqlite3.Connection]:
        db = None
        try:
            db = sqlite3.connect(self._uri, uri=True, isolation_level=None, timeout=0)
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("BEGIN IMMEDIATE")
            if verify:
                actual = db.execute("SELECT id, binding FROM state").fetchall()
                if actual != [(1, self._binding)]:
                    raise Unqualified("journal identity mismatch")
            yield db
            db.commit()
        except sqlite3.Error:
            raise Unqualified("unreadable or unsettled journal") from None
        finally:
            if db is not None:
                db.close()


class GuestAttempt:
    """Single-owner local prompt and physical inference reservations."""

    _SCHEMA = """CREATE TABLE state (
        id INTEGER PRIMARY KEY CHECK (id = 1), binding TEXT NOT NULL,
        prompt TEXT NOT NULL DEFAULT 'ready' CHECK (prompt IN ('ready', 'reserved', 'written')),
        digest TEXT CHECK (digest IS NULL OR length(digest) = 64),
        stopped INTEGER NOT NULL DEFAULT 0 CHECK (stopped IN (0, 1))
    )"""

    def __init__(
        self,
        path: Path,
        binding: AttemptBinding,
        deadline: float,
        check_lineage: Callable[[], None],
        *,
        fresh: bool,
    ) -> None:
        self._journal = _Journal(path, binding, self._SCHEMA, fresh)
        self._deadline = deadline
        self._check_lineage = check_lineage
        self._fence = threading.Lock()
        self._pid = os.getpid()
        self._fresh = fresh
        self._closed = False

    def stop(self) -> None:
        with self._fence:
            self._closed = True
            with self._journal.transaction() as db:
                db.execute("UPDATE state SET stopped = 1 WHERE id = 1")

    def _guard(self) -> None:
        if not self._fresh or os.getpid() != self._pid or self._closed:
            raise Unqualified("guest write authority is closed")
        self._check_lineage()
        if not time.monotonic() < self._deadline:
            raise Unqualified("guest dialogue deadline expired")

    def write_prompt(self, fd: int, frame: bytes) -> None:
        with self._fence:
            try:
                self._write_prompt(fd, frame)
            except BaseException:
                self._closed = True
                raise

    def _write_prompt(self, fd: int, frame: bytes) -> None:
        self._guard()
        if (
            not stat.S_ISFIFO(os.fstat(fd).st_mode)
            or os.get_blocking(fd)
            or not 0 < len(frame) <= os.fpathconf(fd, "PC_PIPE_BUF")
        ):
            raise Unqualified("fixture prompt is outside the atomic pipe budget")
        with self._journal.transaction() as db:
            changed = db.execute(
                "UPDATE state SET prompt = 'reserved' WHERE id = 1 AND stopped = 0 AND prompt = 'ready'"
            ).rowcount
            if changed != 1:
                raise Unqualified("fixture prompt reservation unavailable")
        with self._journal.transaction() as db:
            if db.execute("SELECT stopped, prompt FROM state WHERE id = 1").fetchone() != (0, "reserved"):
                raise Unqualified("fixture prompt write state unavailable")
            self._guard()
            if os.write(fd, frame) != len(frame):
                raise Unqualified("partial fixture prompt write")
            db.execute("UPDATE state SET prompt = 'written' WHERE id = 1")

    def dispatch_once(self, writer: socket.socket, request: bytes) -> str:
        """Consume a connected fixture socket with exactly one nonblocking send."""
        with self._fence, writer:
            try:
                return self._dispatch(writer, request)
            except OSError:
                raise Unqualified("fixture writer failed") from None
            finally:
                self._closed = True

    def _dispatch(self, writer: socket.socket, request: bytes) -> str:
        self._guard()
        if os.get_blocking(writer.fileno()) or writer.get_inheritable() or not 0 < len(request) <= MAX_REQUEST:
            raise Unqualified("unexpected fixture writer or request size")
        digest = hashlib.sha256(request).hexdigest()
        with self._journal.transaction() as db:
            changed = db.execute(
                "UPDATE state SET digest = ? WHERE id = 1 AND stopped = 0 AND prompt = 'written' AND digest IS NULL",
                (digest,),
            ).rowcount
            if changed != 1:
                raise Unqualified("fixture inference reservation unavailable")
        with self._journal.transaction() as db:
            if db.execute("SELECT stopped, digest FROM state WHERE id = 1").fetchone() != (0, digest):
                raise Unqualified("fixture inference reservation read-back failed")
            self._guard()
            if os.write(writer.fileno(), request) != len(request):
                raise Unqualified("partial fixture inference write")
        return digest

    def spent_digest(self) -> str | None:
        with self._journal.transaction() as db:
            (digest,) = db.execute("SELECT digest FROM state WHERE id = 1").fetchone()
            if digest is not None and HEX_256.fullmatch(digest) is None:
                raise Unqualified("invalid fixture inference digest")
            return digest


@dataclass(frozen=True)
class GuestSeal:
    binding: AttemptBinding
    settlement_digest: str


@dataclass(frozen=True)
class FinalHostRecord:
    binding: AttemptBinding
    settlement_digest: str


class HostResult:
    """One durable, stop-fenced result slot after verified guest destruction."""

    # Keep honoring a stop recorded by the original offline SQLite-only journal.
    _SCHEMA = """CREATE TABLE state (
        id INTEGER PRIMARY KEY CHECK (id = 1), binding TEXT NOT NULL,
        stopped INTEGER NOT NULL DEFAULT 0 CHECK (stopped IN (0, 1)),
        result TEXT CHECK (result IS NULL OR result = 'ok')
    )"""

    def __init__(self, path: Path, binding: AttemptBinding, *, fresh: bool) -> None:
        self._binding = binding
        self._directory = path.parent
        self._stop_name = path.name + ".stop"
        self._journal = _Journal(path, binding, self._SCHEMA, fresh)

    @contextmanager
    def _publication_fence(self) -> Iterator[int]:
        """Serialize stop and publication on the trusted per-run directory."""
        try:
            fd = os.open(self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                deadline = time.monotonic() + HOST_FENCE_TIMEOUT
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise Unqualified("host publication fence is busy") from None
                        time.sleep(min(0.01, remaining))
                yield fd
            finally:
                os.close(fd)
        except OSError:
            raise Unqualified("host publication state is uncertain") from None

    def stop(self) -> None:
        with self._publication_fence() as directory:
            try:
                marker = os.open(
                    self._stop_name,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC,
                    0o600,
                    dir_fd=directory,
                )
            except FileExistsError:
                # Presence alone holds release, including after an uncertain sync.
                marker = os.open(
                    self._stop_name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=directory,
                )
            try:
                os.fsync(marker)
            finally:
                os.close(marker)
            os.fsync(directory)

    def publish(self, seal: GuestSeal, final: FinalHostRecord) -> bool:
        """Accept only independently verified guest and final host records."""
        if (
            seal.binding != self._binding
            or final.binding != self._binding
            or HEX_256.fullmatch(seal.settlement_digest) is None
            or seal.settlement_digest != final.settlement_digest
        ):
            raise Unqualified("guest seal and host record do not reconcile")
        with self._publication_fence() as directory:
            try:
                os.stat(self._stop_name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                with self._journal.transaction() as db:
                    return db.execute(
                        "UPDATE state SET result = 'ok' WHERE id = 1 AND stopped = 0 AND result IS NULL"
                    ).rowcount == 1
            return False

    def result(self) -> str | None:
        with self._journal.transaction() as db:
            (result,) = db.execute("SELECT result FROM state WHERE id = 1").fetchone()
            if result not in (None, "ok"):
                raise Unqualified("invalid fixture result")
            return result
