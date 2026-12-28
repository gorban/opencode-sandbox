"""Exercise Google registration authority using fake profiles under a scratch home."""

from contextlib import ExitStack
from dataclasses import asdict, replace
import errno
import fcntl
import json
import os
from pathlib import Path
import shutil
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_google import account_binding, connect, registration
from oc_google.oauth_exchange import OAuthExchangeError
from google_registration_fixture import record_cold_observation, record_enrollment_retired
from test_google_oauth_exchange import cold_credential, refresh_form
from oc_google.metadata_destination import MetadataRoute
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


LABEL = "fixture"
BUILD = "a" * 64
FAKE_CREDENTIAL = b"synthetic fixture bytes never copied into the registration"
FAKE_SUBJECT = b'{"id":"408903144981226013344"}'
FAKE_BEARER = b"fixture-enrollment-bearer"
FAKE_REFRESHED = b"fixture-reopened-bearer"
_CATALOG_FIELD = "historical_catalog_models"
_NATIVE_CURRENT = registration._HeldProfile._native_current
_CATALOG_REFUSAL = "historical catalog is unavailable"
_FLASH = "gemini-2.5-flash"


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory(prefix="oc-google-reg-")
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        account = patch.object(registration, "_account_home", return_value=self.home)
        account.start()
        self.addCleanup(account.stop)
        self.root = self.home / ".local/state/oc-sandbox/google"
        self.slot = self.root / "registrations" / LABEL
        self.receipt = self.slot / "registration.json"
        self.lock = self.slot / "registration.lock"
        self.journal = registration.RegistrationJournal(LABEL)
        self.enterContext(patch.object(registration._HeldProfile, "_native_current"))

    def profile_path(self, enrollment):
        return self.root / "profiles" / enrollment.generation

    def fake_credential(self, profile, name="acp_token.json"):
        container = profile / "antigravity-acp"
        container.mkdir(mode=0o700, exist_ok=True)
        credential = container / name
        credential.write_bytes(FAKE_CREDENTIAL)
        credential.chmod(0o600)
        return credential

    def enroll(self):
        enrollment = self.journal.begin(BUILD)
        with self.journal.enrollment_profile(enrollment) as profile:
            self.assertTrue(os.path.samestat(profile.path.stat(), os.fstat(profile.fd)))
            profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
            credential = self.fake_credential(profile.path)
        record_enrollment_retired(self.journal, enrollment)
        return enrollment, credential

    def test_failed_temporary_unlink_preserves_interrupted_journal_sync(self):
        interruption = KeyboardInterrupt("fixture journal sync interruption")
        cleanup = OSError(errno.EIO, "fixture temporary unlink failed")
        real_sync = os.fsync
        real_unlink = os.unlink

        def interrupt_temporary_sync(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(".registration-"):
                raise interruption
            return real_sync(fd)

        def fail_temporary_unlink(path, *args, **kwargs):
            if str(path).startswith(".registration-"):
                raise cleanup
            return real_unlink(path, *args, **kwargs)

        with patch.object(registration.os, "fsync", side_effect=interrupt_temporary_sync), \
                patch.object(registration.os, "unlink", side_effect=fail_temporary_unlink):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.journal.begin(BUILD)
        self.assertIs(caught.exception, interruption)
        uncertainty, = interruption.cleanup_uncertainties
        self.assertIsInstance(uncertainty, registration.RegistrationUnavailable)
        self.assertIs(uncertainty.__cause__, cleanup)
        self.assertEqual(self.lock.read_bytes(), b"!")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            self.journal.status()

    def test_successful_write_skips_obsolete_temporary_cleanup(self):
        cleanup = OSError(errno.EIO, "fixture temporary unlink failed")
        real_unlink = os.unlink
        nested = registration.RegistrationJournal("nested")

        def fail_temporary_unlink(path, *args, **kwargs):
            if str(path).startswith(".registration-"):
                raise cleanup
            return real_unlink(path, *args, **kwargs)

        try:
            raise ValueError("fixture caller error")
        except ValueError:
            with patch.object(registration.os, "unlink", side_effect=fail_temporary_unlink):
                nested.begin(BUILD)
        self.assertEqual(nested.status().phase, registration.Phase.PENDING)

    def test_interrupted_latch_clear_keeps_the_slot_closed(self):
        check, _ = self.checked()
        observation = registration.ColdObservation(check, True, 0, True)
        lock_identity = self.lock.stat()
        interruption = KeyboardInterrupt("fixture latch-clear interruption")
        real_write = os.pwrite

        def interrupt_ready_write(fd, data, offset):
            if os.path.samestat(lock_identity, os.fstat(fd)) and data == b"R":
                raise interruption
            return real_write(fd, data, offset)

        with patch.object(registration.os, "pwrite", side_effect=interrupt_ready_write):
            with self.assertRaises(KeyboardInterrupt) as caught:
                record_cold_observation(self.journal, check, observation)
        self.assertIs(caught.exception, interruption)
        self.assertEqual(self.lock.read_bytes(), b"!")
        fresh = registration.RegistrationJournal(LABEL)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            fresh.status()

    def test_interrupted_relatch_parks_the_unlatched_lock(self):
        check, _ = self.checked()
        observation = registration.ColdObservation(check, True, 0, True)
        lock_identity = self.lock.stat()
        clear_interruption = KeyboardInterrupt("fixture latch clear interruption")
        relatch_interruption = KeyboardInterrupt("fixture relatch interruption")
        real_write = os.pwrite
        clearing_failed = False

        def interrupt_ready_or_relatch(fd, data, offset):
            nonlocal clearing_failed
            if os.path.samestat(lock_identity, os.fstat(fd)):
                if data == b"R":
                    clearing_failed = True
                    raise clear_interruption
                if clearing_failed and data == b"!":
                    raise relatch_interruption
            return real_write(fd, data, offset)

        with patch.object(registration.os, "pwrite", side_effect=interrupt_ready_or_relatch):
            with self.assertRaises(KeyboardInterrupt) as caught:
                record_cold_observation(self.journal, check, observation)
        self.assertIs(caught.exception, relatch_interruption)
        self.assertFalse(self.lock.exists())
        self.assertEqual(len(list(self.slot.glob(".registration-held-*"))), 1)
        fresh = registration.RegistrationJournal(LABEL)
        with self.assertRaises(registration.RegistrationUnavailable):
            fresh.status()

    def test_published_lock_requires_exact_ready_marker(self):
        self.journal.begin(BUILD)
        self.assertEqual(self.lock.read_bytes(), b"R")
        self.lock.write_bytes(b"RX")
        fresh = registration.RegistrationJournal(LABEL)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            fresh.status()

    def test_empty_legacy_lock_does_not_reopen_a_record(self):
        self.journal.begin(BUILD)
        self.lock.write_bytes(b"")
        fresh = registration.RegistrationJournal(LABEL)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            fresh.status()

    def test_failed_clear_relatch_and_park_keep_transition_closed(self):
        check, _ = self.checked()
        observation = registration.ColdObservation(check, True, 0, True)
        lock_identity = self.lock.stat()
        interruption = KeyboardInterrupt("fixture ready transition interruption")
        clearing_failed = False
        real_truncate = os.ftruncate
        real_write = os.pwrite
        real_rename = os.rename

        def interrupt_old_clear(fd, length):
            nonlocal clearing_failed
            if length == 0 and os.path.samestat(lock_identity, os.fstat(fd)):
                real_truncate(fd, length)
                clearing_failed = True
                raise interruption
            return real_truncate(fd, length)

        def interrupt_ready_or_relatch(fd, data, offset):
            nonlocal clearing_failed
            if os.path.samestat(lock_identity, os.fstat(fd)):
                if data == b"R":
                    clearing_failed = True
                    raise interruption
                if clearing_failed and data == b"!":
                    raise OSError(errno.EIO, "fixture relatch failed")
            return real_write(fd, data, offset)

        def refuse_parking(source, destination, *args, **kwargs):
            if source == "registration.lock":
                raise OSError(errno.EIO, "fixture lock parking failed")
            return real_rename(source, destination, *args, **kwargs)

        with patch.object(registration.os, "ftruncate", side_effect=interrupt_old_clear), \
                patch.object(registration.os, "pwrite", side_effect=interrupt_ready_or_relatch), \
                patch.object(registration.os, "rename", side_effect=refuse_parking):
            with self.assertRaises(KeyboardInterrupt) as caught:
                record_cold_observation(self.journal, check, observation)
        self.assertIs(caught.exception, interruption)
        self.assertNotEqual(self.lock.read_bytes(), b"R")
        fresh = registration.RegistrationJournal(LABEL)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            fresh.status()

    def test_ready_marker_reconciles_a_lost_writer_reply(self):
        check, _ = self.checked()
        observation = registration.ColdObservation(check, True, 0, True)
        lock_identity = self.lock.stat()
        interruption = KeyboardInterrupt("fixture ready write reply lost")
        real_write = os.pwrite
        real_rename = os.rename
        ready_written = False

        def write_then_lose_reply(fd, data, offset):
            nonlocal ready_written
            if os.path.samestat(lock_identity, os.fstat(fd)) and data == b"R":
                self.assertTrue(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_DSYNC)
                self.assertEqual(real_write(fd, data, offset), len(data))
                ready_written = True
                raise interruption
            if ready_written and os.path.samestat(lock_identity, os.fstat(fd)) and data == b"!":
                raise OSError(errno.EIO, "fixture relatch failed")
            return real_write(fd, data, offset)

        def fail_parking(source, destination, *args, **kwargs):
            if source == "registration.lock":
                raise OSError(errno.EIO, "fixture lock parking failed")
            return real_rename(source, destination, *args, **kwargs)

        with patch.object(registration.os, "pwrite", side_effect=write_then_lose_reply), \
                patch.object(registration.os, "rename", side_effect=fail_parking):
            with self.assertRaises(KeyboardInterrupt) as caught:
                record_cold_observation(self.journal, check, observation)
        self.assertIs(caught.exception, interruption)
        self.assertEqual(self.lock.read_bytes(), b"R")
        fresh = registration.RegistrationJournal(LABEL)
        self.assertEqual(fresh.status().phase, registration.Phase.COLD_RETIREMENT_OBSERVED)

    def test_storage_refusal_keeps_temporary_cleanup_uncertainty_visible(self):
        real_sync = os.fsync
        real_unlink = os.unlink

        def fail_temporary_sync(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(".registration-"):
                raise OSError(errno.EIO, "fixture temporary sync failed")
            return real_sync(fd)

        def fail_temporary_unlink(path, *args, **kwargs):
            if str(path).startswith(".registration-"):
                raise OSError(errno.EIO, "fixture temporary unlink failed")
            return real_unlink(path, *args, **kwargs)

        with patch.object(registration.os, "fsync", side_effect=fail_temporary_sync), \
                patch.object(registration.os, "unlink", side_effect=fail_temporary_unlink):
            with self.assertRaises(registration.RegistrationUnavailable) as caught:
                self.journal.begin(BUILD)
        self.assertTrue(connect.needs_custody_inspection(caught.exception))
        self.assertEqual(len(caught.exception.cleanup_uncertainties), 1)
        self.assertEqual(self.lock.read_bytes(), b"!")

    def checked(self):
        enrollment, credential = self.enroll()
        check = self.journal.begin_cold_check(enrollment)
        with self.journal.cold_profile(check) as profile:
            self.assertEqual(profile.path, self.profile_path(enrollment))
            self.assertTrue(os.path.samestat(profile.path.stat(), os.fstat(profile.fd)))
            profile.bind_subject(FAKE_REFRESHED, FAKE_SUBJECT, authorized=lambda: True)
        return check, credential

    def test_refresh_is_bound_to_the_live_cold_profile(self):
        enrolled = self.journal.begin(BUILD)
        with self.journal.enrollment_profile(enrolled) as initial:
            with self.assertRaises(registration.RegistrationUnavailable):
                initial.refresh_form(refresh_form())
            initial.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
            self.fake_credential(initial.path).write_bytes(cold_credential())
        record_enrollment_retired(self.journal, enrolled)
        check = self.journal.begin_cold_check(enrolled)
        with self.journal.cold_profile(check) as reopened:
            with self.assertRaises(OAuthExchangeError):
                reopened.refresh_form(refresh_form(refresh_token="different-token"))
            self.assertEqual(reopened.refresh_form(refresh_form()), refresh_form())
        with self.assertRaises(registration.RegistrationUnavailable):
            reopened.refresh_form(refresh_form())

    def test_pending_is_durable_before_single_start_and_status_ignores_environment(self):
        with patch.dict(os.environ, {"HOME": "/fake-home", "XDG_STATE_HOME": "/fake-state"}):
            self.assertIsNone(self.journal.status())
            self.assertFalse(self.root.exists())
            enrolled = self.journal.begin(BUILD)
            self.assertEqual(self.journal.status().phase, registration.Phase.PENDING)
        record = json.loads(self.receipt.read_text())
        self.assertEqual(record["phase"], "pending")
        self.assertEqual(record["enrollment"]["generation"], enrolled.generation)
        with self.journal.enrollment_profile(enrolled) as profile:
            self.assertEqual(json.loads(self.receipt.read_text())["phase"], "enrolling")
            self.assertEqual(list(profile.path.iterdir()), [])
            self.assertEqual(profile.path.parent, self.root / "profiles")
        profile = self.journal.enrollment_profile(enrolled)
        with self.assertRaises(registration.RegistrationUnavailable, msg="enrollment started twice"):
            self.enterContext(profile)
        with self.assertRaises(registration.RegistrationUnavailable):
            self.journal.begin(BUILD)
        for path in (self.root, self.slot, self.profile_path(enrolled)):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        for path in (self.lock, self.receipt):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_cold_retirement_observation_is_bound_to_exact_redacted_check(self):
        check, credential = self.checked()
        blank = registration.ColdObservation(check, False, 0, True)
        for invalid in (blank, replace(blank, authenticated_metadata=True, native_retired=False),
                        replace(blank, authenticated_metadata=True, prompt_count=1),
                        replace(blank, authenticated_metadata=True, prompt_count=False),
                        replace(blank, authenticated_metadata=True, check=replace(check, nonce="b" * 32))):
            with self.subTest(invalid=invalid), self.assertRaises(registration.RegistrationUnavailable):
                record_cold_observation(self.journal, check, invalid)
        self.assertEqual(self.journal.status().phase, registration.Phase.COLD_CHECKING)
        proof = replace(blank, authenticated_metadata=True)
        status = record_cold_observation(self.journal, check, proof)
        self.assertEqual(status.phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
        self.assertEqual(json.loads(self.receipt.read_text())["phase"], "cold-retirement-observed")
        self.assertEqual(registration.RegistrationJournal(LABEL).status(), status)
        self.assertEqual(credential.read_bytes(), FAKE_CREDENTIAL)
        self.assertNotIn(FAKE_CREDENTIAL, self.receipt.read_bytes())
        self.assertNotIn(check.nonce.encode(), self.receipt.read_bytes())
        with self.assertRaises(registration.RegistrationUnavailable):
            record_cold_observation(self.journal, check, proof)

    def historical_catalog(self, *, build=BUILD, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + 1
        return self.journal.read_historical_catalog(expected_build_digest=build, deadline=deadline)

    def legacy_terminal_record(self):
        check, _ = self.checked()
        observation = registration.ColdObservation(check, True, 0, True)
        status = record_cold_observation(self.journal, check, observation)
        return status, json.loads(self.receipt.read_bytes())

    def seed_historical_receipt(self):
        _, legacy = self.legacy_terminal_record()
        values = legacy | {"version": 2, "enrollment_metadata_spent": 3, "cold_metadata_spent": 4,
                           _CATALOG_FIELD: [_FLASH]}
        self.receipt.write_text(json.dumps(values), encoding="ascii")
        return values

    def test_historical_catalog_refuses_missing_and_legacy_receipts_without_creating_evidence(self):
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.historical_catalog()
        self.assertFalse(self.root.exists())
        status, legacy = self.legacy_terminal_record()
        self.assertEqual(legacy["version"], 1)
        self.assertNotIn(_CATALOG_FIELD, legacy)
        self.assertEqual(self.journal.status(), status)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.historical_catalog()
        self.assertEqual(json.loads(self.receipt.read_bytes()), legacy)

    def test_historical_catalog_codec_is_terminal_and_closed(self):
        valid = self.seed_historical_receipt()
        without_models = {key: value for key, value in valid.items() if key != _CATALOG_FIELD}
        for label, values in {
            "missing": without_models,
            "v1 with evidence": valid | {"version": 1},
            "unknown": valid | {"version": 3},
            "bool": valid | {"version": True},
            "floating": valid | {"version": 2.0},
            "extra": valid | {"extra": "fixture"},
            "other-phase": valid | {"phase": "cold-checking", "check_nonce": "b" * 32},
            "partial enrollment": valid | {"enrollment_metadata_spent": 2},
            "partial cold": valid | {"cold_metadata_spent": 3},
            "pending": valid | {"metadata_pending": True},
            "wrong model": valid | {_CATALOG_FIELD: ["gemini-fixture"]},
            "many": valid | {_CATALOG_FIELD: [_FLASH] * 2},
            "null": valid | {_CATALOG_FIELD: None},
            "scalar": valid | {_CATALOG_FIELD: _FLASH},
            "nonstandard constant": valid | {_CATALOG_FIELD: float("nan")},
        }.items():
            with self.subTest(label=label):
                self.receipt.write_text(json.dumps(values), encoding="ascii")
                with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                    self.historical_catalog()

    def test_historical_catalog_refuses_non_ascii_and_duplicate_record_bytes(self):
        valid = json.dumps(self.seed_historical_receipt())
        self.assertEqual(self.historical_catalog().models, (_FLASH,))
        duplicate = (valid[:-1] + ', "historical_catalog_models": []}').encode("ascii")
        other_encodings = (valid.encode(encoding) for encoding in (
            "utf-16", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"
        ))
        for raw in (duplicate, *other_encodings, b'["version"]'):
            with self.subTest(raw=raw[:30]):
                self.receipt.write_bytes(raw)
                with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                    self.historical_catalog()

    def test_historical_catalog_checks_label_build_and_lock_identity(self):
        valid = self.seed_historical_receipt()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.historical_catalog(build="b" * 64)
        different = valid | {"enrollment": valid["enrollment"] | {"label": "another"}}
        self.receipt.write_text(json.dumps(different), encoding="ascii")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.historical_catalog()
        self.receipt.write_text(json.dumps(valid), encoding="ascii")
        self.replace_private_file(self.lock)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.historical_catalog()

    def test_historical_catalog_preflight_refuses_invalid_deadlines_before_storage(self):
        now = time.monotonic()
        with patch.object(self.journal, "_registration_root", side_effect=AssertionError("storage was touched")):
            for deadline in (False, now - 1, float("nan"), float("inf"), "future", object()):
                with self.subTest(deadline=deadline):
                    with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                        self.historical_catalog(deadline=deadline)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                self.historical_catalog(build="invalid")

    def test_historical_catalog_uses_a_shared_lock_and_refuses_writer_within_deadline(self):
        self.seed_historical_receipt()
        with self.lock.open("rb") as peer:
            fcntl.flock(peer, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.assertEqual(self.historical_catalog().models, (_FLASH,))
            fcntl.flock(peer, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with (patch.object(registration, "_LOCK_TIME", 10),
                  patch.object(registration.time, "monotonic", side_effect=(10, 10, 10, 10.05, 10.1)),
                  patch.object(registration.time, "sleep") as wait):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                    self.historical_catalog(deadline=10.1)
                wait.assert_called_once_with(.025)

    def test_historical_catalog_rechecks_deadline_after_closing_all_pins(self):
        self.seed_historical_receipt()
        with patch.object(registration.time, "monotonic", side_effect=(10, 10, 10, 11)):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                self.historical_catalog(deadline=11)

    def test_historical_catalog_refuses_held_lock_and_changed_ready_marker(self):
        self.seed_historical_receipt()
        for marker in (b"", b"!", b"RR"):
            with self.subTest(marker=marker):
                self.lock.write_bytes(marker)
                with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                    self.historical_catalog()
        self.lock.write_bytes(b"R")
        real_pread = os.pread

        def change_marker(fd, length, offset):
            if length == registration._LIMIT + 1:
                self.lock.write_bytes(b"!")
            return real_pread(fd, length, offset)

        with patch.object(registration.os, "pread", side_effect=change_marker):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                self.historical_catalog()

    def test_historical_catalog_refuses_same_byte_replacement_with_original_descriptor_open(self):
        self.seed_historical_receipt()
        original = self.receipt.stat()
        real_decode = registration._decode

        def replace_after_read(raw):
            self.replace_private_file(self.receipt)
            return real_decode(raw)

        with patch.object(registration, "_decode", side_effect=replace_after_read):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                self.historical_catalog()
        self.assertNotEqual(self.receipt.stat().st_ino, original.st_ino)
        self.assertEqual(self.historical_catalog().models, (_FLASH,))

    def test_historical_catalog_refuses_in_place_metadata_change(self):
        self.seed_historical_receipt()
        real_decode = registration._decode

        def change_after_read(raw):
            info = self.receipt.stat()
            os.utime(self.receipt, ns=(info.st_atime_ns, info.st_mtime_ns - 1_000_000_000))
            return real_decode(raw)

        with patch.object(registration, "_decode", side_effect=change_after_read):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                self.historical_catalog()

    def test_historical_catalog_refuses_short_oversized_and_linked_record_reads(self):
        self.seed_historical_receipt()
        original = self.receipt.read_bytes()
        real_pread = os.pread

        def short(fd, length, offset):
            raw = real_pread(fd, length, offset)
            return raw[:-1] if length == registration._LIMIT + 1 else raw

        with patch.object(registration.os, "pread", side_effect=short):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                self.historical_catalog()
        self.receipt.write_bytes(original.ljust(registration._LIMIT + 1))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.historical_catalog()
        other = self.slot / "fixture-record"
        self.receipt.rename(other)
        other.write_bytes(original)
        self.receipt.symlink_to(other.name)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.historical_catalog()

    def test_historical_catalog_uses_only_read_only_pins_and_exposes_only_models(self):
        self.seed_historical_receipt()
        real_open = os.open
        opened = []
        pins = []

        def read_only(path, flags, *args, **kwargs):
            self.assertEqual(flags & (os.O_ACCMODE | os.O_CREAT | os.O_TRUNC), os.O_RDONLY)
            if not flags & os.O_DIRECTORY:
                opened.append(path)
            fd = real_open(path, flags, *args, **kwargs)
            pins.append(fd)
            return fd

        with ExitStack() as stack:
            stack.enter_context(patch.object(registration.os, "open", side_effect=read_only))
            for operation in ("mkdir", "fsync", "fchmod", "write", "pwrite", "unlink", "rename", "replace"):
                stack.enter_context(patch.object(registration.os, operation,
                                                 side_effect=AssertionError("historical read attempted a write")))
            receipt = self.historical_catalog()
        self.assertEqual(receipt.models, (_FLASH,))
        self.assertEqual(receipt.version, 2)
        self.assertEqual(
            set(asdict(receipt)),
            {"models", "model_specs", "version", "truncated", "acp_intersected", "observed_at_unix", "refresh_count"},
        )
        self.assertEqual(opened, ["registration.lock", "registration.json"])
        for fd in pins:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_historical_catalog_propagates_control_flow_and_closes_all_pins(self):
        self.seed_historical_receipt()
        original = self.receipt.stat()
        real_close = os.close

        def close_with_error(fd):
            sampled = os.path.samestat(original, os.fstat(fd))
            real_close(fd)
            if sampled:
                raise OSError(errno.EIO, "synthetic close failure")

        for interruption in (KeyboardInterrupt(), SystemExit(1)):
            with self.subTest(interruption=type(interruption)):
                with (patch.object(registration, "_decode", side_effect=interruption),
                      patch.object(registration.os, "close", side_effect=close_with_error)):
                    with self.assertRaises(type(interruption)) as raised:
                        self.historical_catalog()
                self.assertIs(raised.exception, interruption)
                self.assertEqual(self.historical_catalog().models, (_FLASH,))
        with patch.object(registration.os, "close", side_effect=close_with_error):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
                self.historical_catalog()
        self.assertEqual(self.historical_catalog().models, (_FLASH,))

    def test_historical_catalog_cleanup_preserves_first_interrupt(self):
        self.seed_historical_receipt()
        for later_control in (None, SystemExit(1)):
            with self.subTest(later_control=later_control):
                self.assert_historical_catalog_cleanup_priority(KeyboardInterrupt(), later_control)

    def test_historical_catalog_cleanup_preserves_first_exit(self):
        self.seed_historical_receipt()
        for later_control in (None, KeyboardInterrupt()):
            with self.subTest(later_control=later_control):
                self.assert_historical_catalog_cleanup_priority(SystemExit(1), later_control)

    def test_historical_catalog_cleanup_preserves_control_from_the_read_body(self):
        self.seed_historical_receipt()
        for body_control, first, later in (
            (KeyboardInterrupt(), SystemExit(2), KeyboardInterrupt()),
            (SystemExit(1), KeyboardInterrupt(), SystemExit(2)),
        ):
            with self.subTest(body_control=type(body_control)):
                self.assert_historical_catalog_cleanup_priority(
                    first, later, body_error=body_control, body_context=OSError(errno.EIO, "synthetic read error"),
                )

    def test_historical_catalog_cleanup_keeps_read_error_as_control_cause(self):
        self.seed_historical_receipt()
        for first, later in ((KeyboardInterrupt(), SystemExit(1)), (SystemExit(1), KeyboardInterrupt())):
            with self.subTest(first=type(first)):
                self.assert_historical_catalog_cleanup_priority(
                    first, later, body_error=OSError(errno.EIO, "synthetic read error"),
                )

    def assert_historical_catalog_cleanup_priority(self, first_control, later_control, *,
                                                   body_error=None, body_context=None):
        real_open, real_close = os.open, os.close
        opened, closed = [], []
        failures = {1: first_control, 2: OSError(errno.EIO, "ordinary close failure")}
        if later_control is not None:
            failures[3] = later_control

        def remember_open(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            opened.append(fd)
            return fd

        def interrupt_close(fd):
            closed.append(fd)
            real_close(fd)
            if failure := failures.get(len(closed)):
                raise failure

        def fail_read(_raw):
            if body_context is None:
                raise body_error
            try:
                raise body_context
            except OSError:
                raise body_error

        with (ExitStack() as faults,
              patch.object(registration.os, "open", side_effect=remember_open),
              patch.object(registration.os, "close", side_effect=interrupt_close)):
            if body_error is not None:
                faults.enter_context(patch.object(registration, "_decode", side_effect=fail_read))
            with self.assertRaises((KeyboardInterrupt, SystemExit)) as raised:
                self.historical_catalog()
        expected = body_error if isinstance(body_error, (KeyboardInterrupt, SystemExit)) else first_control
        self.assertIs(raised.exception, expected)
        self.assertEqual(closed, list(reversed(opened)))
        if isinstance(body_error, OSError):
            self.assertIs(raised.exception.__cause__, body_error)
        if body_context is not None:
            self.assertIs(raised.exception.__context__, body_context)

    def test_wrong_generation_and_unstarted_cold_check_cannot_record_observation(self):
        enrollment, _ = self.enroll()
        with self.assertRaises(registration.RegistrationUnavailable):
            self.journal.begin_cold_check(replace(enrollment, generation="b" * 32))
        check = self.journal.begin_cold_check(enrollment)
        proof = registration.ColdObservation(check, True, 0, True)
        with self.assertRaises(registration.RegistrationUnavailable):
            record_cold_observation(self.journal, check, proof)
        profile = self.journal.cold_profile(replace(check, nonce="c" * 32))
        with self.assertRaises(registration.RegistrationUnavailable, msg="stale cold check started"):
            self.enterContext(profile)
        with self.journal.cold_profile(check):
            pass
        profile = self.journal.cold_profile(check)
        with self.assertRaises(registration.RegistrationUnavailable, msg="cold check started twice"):
            self.enterContext(profile)

    def test_token_symlink_permissions_and_hardlink_refused(self):
        enrollment = self.journal.begin(BUILD)
        with self.journal.enrollment_profile(enrollment) as profile:
            profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
            other = self.fake_credential(profile.path, name="other.json")
            token = other.with_name("acp_token.json")
            token.symlink_to(other.name)
        with self.assertRaises(registration.RegistrationUnavailable):
            record_enrollment_retired(self.journal, enrollment)
        token.unlink()
        os.link(other, token)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "credential file"):
            record_enrollment_retired(self.journal, enrollment)
        token.unlink()
        other.rename(token)
        token.chmod(0o640)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "credential file"):
            record_enrollment_retired(self.journal, enrollment)
        self.assertEqual(self.journal.status().phase, registration.Phase.ENROLLING)
        token.chmod(0o600)
        record_enrollment_retired(self.journal, enrollment)
        self.assertEqual(self.journal.begin_cold_check(enrollment).credential_identity,
                         registration.FileIdentity.of(token.stat()))

    @staticmethod
    def replace_private_file(path):
        replacement = path.with_name("replacement")
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(0o600)
        replacement.replace(path)

    def test_token_inode_swapped_after_retirement_cannot_start_cold_check(self):
        enrollment, credential = self.enroll()
        self.replace_private_file(credential)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "exact Google credential"):
            self.journal.begin_cold_check(enrollment)
        self.assertEqual(json.loads(self.receipt.read_text())["phase"], "enrollment-retired")

    def test_token_swapped_during_cold_launch_publication_withholds_profile(self):
        enrollment, credential = self.enroll()
        check = self.journal.begin_cold_check(enrollment)
        real_sync = os.fsync

        def swap_during_sync(fd):
            if (os.path.samestat(self.slot.stat(), os.fstat(fd))
                    and json.loads(self.receipt.read_text())["phase"] == "cold-checking"):
                self.replace_private_file(credential)
            return real_sync(fd)

        with patch.object(registration.os, "fsync", side_effect=swap_during_sync):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "exact Google credential"):
                with self.journal.cold_profile(check):
                    pass
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            self.journal.status()

    def test_key_swapped_during_final_observation_record_sync_reblocks_slot(self):
        check, _ = self.checked()
        key = self.slot / f"subject-{check.enrollment.generation}.key"
        real_sync = os.fsync

        def swap_during_sync(fd):
            if (os.path.samestat(self.slot.stat(), os.fstat(fd))
                    and json.loads(self.receipt.read_text())["phase"] == "cold-retirement-observed"):
                self.replace_private_file(key)
            return real_sync(fd)

        with patch.object(registration.os, "fsync", side_effect=swap_during_sync):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "exact Google subject key"):
                record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            self.journal.status()

    def test_credential_inode_replacement_blocks_cold_observation(self):
        check, credential = self.checked()
        replacement = credential.with_name("replacement")
        replacement.write_bytes(FAKE_CREDENTIAL)
        replacement.chmod(0o600)
        replacement.replace(credential)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "exact Google credential"):
            record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))
        self.assertEqual(json.loads(self.receipt.read_text())["phase"], "cold-checking")

    def test_profile_and_lock_replacement_fail_closed(self):
        enrolled = self.journal.begin(BUILD)
        profile = self.profile_path(enrolled)
        retired = profile.with_name("old")
        profile.rename(retired)
        profile.mkdir(mode=0o700)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "exact Google profile"):
            self.journal.status()
        profile.rmdir()
        retired.rename(profile)
        self.lock.rename(self.lock.with_name("previous.lock"))
        self.lock.touch(mode=0o600)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            self.journal.status()

    def test_slot_with_missing_or_duplicate_receipt_cannot_bootstrap(self):
        self.journal.begin(BUILD)
        raw = self.receipt.read_bytes().replace(b'"version":1', b'"version":1,"version":1')
        self.receipt.write_bytes(raw)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invalid Google registration receipt"):
            self.journal.status()
        self.receipt.unlink()
        with self.assertRaises(registration.RegistrationUnavailable):
            self.journal.status()
        with self.assertRaises(registration.RegistrationUnavailable):
            self.journal.begin(BUILD)

    def test_nonblocking_contended_lock_leaves_record_pending(self):
        self.journal.begin(BUILD)
        with self.lock.open("rb") as competitor:
            fcntl.flock(competitor.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            started = time.monotonic()
            with patch.object(registration, "_LOCK_TIME", .04):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "busy"):
                    self.journal.status()
            self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(self.journal.status().phase, registration.Phase.PENDING)

    def test_uncertain_parent_sync_keeps_blocking_receipt_across_new_instance(self):
        check, _ = self.checked()
        real_sync = os.fsync

        def torn(fd):
            if os.path.samestat(self.slot.stat(), os.fstat(fd)):
                raise OSError(errno.EIO, "synthetic parent sync failure")
            return real_sync(fd)

        with patch.object(registration.os, "fsync", side_effect=torn):
            with self.assertRaises(registration.RegistrationUnavailable):
                record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))
        self.assertEqual(self.lock.read_bytes(), b"!")
        fresh_journal = registration.RegistrationJournal(LABEL)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "inspection after an interrupted write"):
            fresh_journal.status()

    def test_refused_ready_write_keeps_fresh_open_blocked(self):
        check, _ = self.checked()
        real_write = os.pwrite

        def fail_ready(fd, data, offset):
            if os.path.samestat(self.lock.stat(), os.fstat(fd)) and data == b"R":
                raise OSError(errno.EIO, "synthetic ready write failure")
            return real_write(fd, data, offset)

        with patch.object(registration.os, "pwrite", side_effect=fail_ready):
            with self.assertRaises(registration.RegistrationUnavailable):
                record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))
        fresh_journal = registration.RegistrationJournal(LABEL)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "inspection after an interrupted write"):
            fresh_journal.status()

    def test_failed_latch_restore_parks_exact_lock_instead_of_reopening_slot(self):
        check, _ = self.checked()
        real_write = os.pwrite
        lock_info = self.lock.stat()
        failed_clear = False

        def fail_ready_or_restore(fd, data, offset):
            nonlocal failed_clear
            if os.path.samestat(lock_info, os.fstat(fd)):
                if data == b"R":
                    failed_clear = True
                    raise OSError(errno.EIO, "synthetic ready write failure")
                if failed_clear and data == b"!":
                    raise OSError(errno.EIO, "synthetic latch restore failure")
            return real_write(fd, data, offset)

        with patch.object(registration.os, "pwrite", side_effect=fail_ready_or_restore):
            with self.assertRaises(registration.RegistrationUnavailable):
                record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))
        self.assertFalse(self.lock.exists())
        parked, = self.slot.glob(".registration-held-*")
        self.assertTrue(os.path.samestat(lock_info, parked.stat()))
        fresh_journal = registration.RegistrationJournal(LABEL)
        with self.assertRaises(registration.RegistrationUnavailable):
            fresh_journal.status()

    def test_generation_key_and_digest_are_private_and_independent(self):
        first = self.journal.begin(BUILD)
        other = registration.RegistrationJournal("second")
        second = other.begin(BUILD)
        keys = [self.slot / f"subject-{first.generation}.key",
                self.slot.with_name("second") / f"subject-{second.generation}.key"]
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 and path.stat().st_nlink == 1 for path in keys))
        self.assertNotEqual(keys[0].read_bytes(), keys[1].read_bytes())
        self.assertEqual([len(path.read_bytes()) for path in keys], [32, 32])
        self.assertEqual(registration.FileIdentity.of(keys[0].stat()), first.subject_key_identity)
        with self.journal.enrollment_profile(first) as profile:
            self.assertFalse(keys[0].is_relative_to(profile.path))
            proof = profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
            proof.require_metadata_bearer(account_binding.MetadataOperation.LOAD_CODE_ASSIST, FAKE_BEARER)
        with other.enrollment_profile(second) as profile:
            other_proof = profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
        self.assertNotEqual(proof.digest, other_proof.digest)
        raw = self.receipt.read_bytes()
        self.assertEqual(json.loads(raw)["subject_digest"], proof.digest.hex())
        self.assertNotIn(keys[0].read_bytes(), raw)
        self.assertNotIn(b"408903144981226013344", raw)
        self.assertNotIn(FAKE_BEARER, raw)

    def test_subject_bind_is_one_shot_after_refusal_or_profile_exit(self):
        enrollment = self.journal.begin(BUILD)
        with self.journal.enrollment_profile(enrollment) as profile:
            with self.assertRaises(account_binding.AccountBindingError):
                profile.bind_subject(FAKE_BEARER, b"not a subject", authorized=lambda: True)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "already spent"):
                profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
            self.fake_credential(profile.path)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "already spent"):
            profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
        self.assertIsNone(json.loads(self.receipt.read_text())["subject_digest"])
        record_enrollment_retired(self.journal, enrollment)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "no subject binding"):
            self.journal.begin_cold_check(enrollment)

    def test_enrollment_profile_replacement_during_bind_cannot_persist_digest(self):
        enrollment = self.journal.begin(BUILD)
        real_bind = account_binding.bind_subject

        def swapped(*args):
            profile.path.rename(profile.path.with_name("displaced"))
            profile.path.mkdir(mode=0o700)
            return real_bind(*args)

        with self.journal.enrollment_profile(enrollment) as profile, patch.object(registration, "bind_subject", swapped):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "directory changed"):
                profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
        self.assertIsNone(json.loads(self.receipt.read_text())["subject_digest"])

    def test_same_cold_subject_gets_new_phase_proof_only_once(self):
        enrollment, _ = self.enroll()
        original = json.loads(self.receipt.read_text())["subject_digest"]
        check = registration.RegistrationJournal(LABEL).begin_cold_check(enrollment)
        with self.journal.cold_profile(check) as profile:
            proof = profile.bind_subject(FAKE_REFRESHED, FAKE_SUBJECT, authorized=lambda: True)
            proof.require_metadata_bearer(account_binding.MetadataOperation.FETCH_AVAILABLE_MODELS, FAKE_REFRESHED)
            with self.assertRaises(account_binding.AccountBindingError):
                proof.require_metadata_bearer(account_binding.MetadataOperation.FETCH_AVAILABLE_MODELS, FAKE_BEARER)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "already spent"):
                profile.bind_subject(FAKE_REFRESHED, FAKE_SUBJECT, authorized=lambda: True)
        observed = record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))
        self.assertEqual(observed.phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
        self.assertEqual(json.loads(self.receipt.read_text())["subject_digest"], original)

    def test_wrong_cold_subject_cannot_be_retried_or_reported_as_observed(self):
        enrollment, _ = self.enroll()
        check = self.journal.begin_cold_check(enrollment)
        with self.journal.cold_profile(check) as profile:
            with self.assertRaises(account_binding.AccountBindingError):
                profile.bind_subject(FAKE_REFRESHED, b'{"id":"123456"}', authorized=lambda: True)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "already spent"):
                profile.bind_subject(FAKE_REFRESHED, FAKE_SUBJECT, authorized=lambda: True)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "no subject observation"):
            record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))

    def test_subject_key_replacement_and_hardlink_fail_closed(self):
        enrollment, _ = self.enroll()
        key = self.slot / f"subject-{enrollment.generation}.key"
        original = key.with_name("saved.subject")
        os.link(key, original)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "subject key changed"):
            self.journal.begin_cold_check(enrollment)
        original.unlink()
        key.rename(original)
        key.write_bytes(original.read_bytes())
        key.chmod(0o600)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "subject key changed"):
            self.journal.begin_cold_check(enrollment)

    def test_metadata_spends_persist_exact_phase_prefix_before_each_send(self):
        enrollment = self.journal.begin(BUILD)
        routes = (MetadataRoute.TOKEN, MetadataRoute.USERINFO, MetadataRoute.LOAD_CODE_ASSIST)
        writes = []

        def exercise(profile, phase_routes, counter, bearer):
            for index, route in enumerate(phase_routes, 1):
                def send():
                    pending = json.loads(self.receipt.read_text())
                    self.assertTrue(pending["metadata_pending"])
                    self.assertEqual(pending[counter], index)
                    writes.append(route)
                profile.spend_metadata(route, send, authorized=lambda: True)
                held = json.loads(self.receipt.read_text())
                self.assertFalse(held["metadata_pending"])
                self.assertEqual(held[counter], index)
                if route is MetadataRoute.USERINFO:
                    profile.bind_subject(bearer, FAKE_SUBJECT, authorized=lambda: True)

        def refuse(profile, route):
            with self.assertRaises(registration.RegistrationUnavailable):
                profile.spend_metadata(route, lambda: writes.append("unexpected"), authorized=lambda: True)

        with self.journal.enrollment_profile(enrollment) as profile:
            refuse(profile, MetadataRoute.USERINFO)
            refuse(profile, "generation")
            self.assertEqual(json.loads(self.receipt.read_text())["enrollment_metadata_spent"], 0)
            exercise(profile, routes, "enrollment_metadata_spent", FAKE_BEARER)
            refuse(profile, MetadataRoute.TOKEN)
            refuse(profile, MetadataRoute.FETCH_AVAILABLE_MODELS)
            self.fake_credential(profile.path)
        refuse(profile, MetadataRoute.TOKEN)
        record_enrollment_retired(self.journal, enrollment)
        check = self.journal.begin_cold_check(enrollment)
        cold_routes = (*routes, MetadataRoute.FETCH_AVAILABLE_MODELS)
        with self.journal.cold_profile(check) as cold:
            refuse(cold, MetadataRoute.LOAD_CODE_ASSIST)
            exercise(cold, cold_routes, "cold_metadata_spent", FAKE_REFRESHED)
            refuse(cold, MetadataRoute.FETCH_AVAILABLE_MODELS)
        refuse(cold, MetadataRoute.TOKEN)
        self.assertEqual(writes, [*routes, *cold_routes])
        observed = record_cold_observation(self.journal, check, registration.ColdObservation(check, True, 0, True))
        self.assertEqual(observed.phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
        saved = json.loads(self.receipt.read_text())
        self.assertEqual((saved["enrollment_metadata_spent"], saved["cold_metadata_spent"]), (3, 4))
        self.assertFalse(saved["metadata_pending"])

    def test_authority_loss_after_reservation_persists_hold_and_sends_zero(self):
        enrollment = self.journal.begin(BUILD)
        writes = []
        with self.journal.enrollment_profile(enrollment) as profile:
            self.fake_credential(profile.path)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "authority"):
                profile.spend_metadata(MetadataRoute.TOKEN, lambda: writes.append("pre-cancel"),
                                       authorized=lambda: False)
            self.assertEqual(json.loads(self.receipt.read_text())["enrollment_metadata_spent"], 0)
            live = True
            save = registration._HeldProfile._save

            def revoke_after_saved_pending(held, value, **kwargs):
                nonlocal live
                save(held, value, **kwargs)
                if value.metadata_pending:
                    live = False

            with patch.object(registration._HeldProfile, "_save", new=revoke_after_saved_pending):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "authority"):
                    profile.spend_metadata(MetadataRoute.TOKEN, lambda: writes.append("unexpected"),
                                           authorized=lambda: live)
            saved = json.loads(self.receipt.read_text())
            self.assertEqual(saved["enrollment_metadata_spent"], 1)
            self.assertTrue(saved["metadata_pending"])
            with self.assertRaises(registration.RegistrationUnavailable):
                profile.spend_metadata(MetadataRoute.USERINFO, lambda: writes.append("retry"), authorized=lambda: True)
        self.assertEqual(writes, [])
        with self.assertRaises(registration.RegistrationUnavailable):
            record_enrollment_retired(registration.RegistrationJournal(LABEL), enrollment)

    def test_owner_loss_during_pending_receipt_sync_prevents_committing_the_spend(self):
        enrollment = self.journal.begin(BUILD)
        authorized = True
        sync = os.fsync

        def expire_while_syncing(fd):
            nonlocal authorized
            if Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(".registration-"):
                authorized = False
            sync(fd)

        with self.journal.enrollment_profile(enrollment) as profile, \
                patch.object(registration.os, "fsync", side_effect=expire_while_syncing):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "authority"):
                profile.spend_metadata(MetadataRoute.TOKEN, lambda: self.fail("owner loss sent a provider write"),
                                       authorized=lambda: authorized)
        self.assertEqual(self.lock.read_bytes(), b"!")
        receipt = json.loads(self.receipt.read_text())
        self.assertFalse(receipt["metadata_pending"])
        self.assertEqual(receipt["enrollment_metadata_spent"], 0)

    def test_loss_during_native_identity_verification_blocks_dispatch(self):
        enrollment = self.journal.begin(BUILD)
        live = True

        def verify():
            nonlocal live
            if json.loads(self.receipt.read_text())["metadata_pending"]:
                live = False

        with self.journal.enrollment_profile(enrollment) as profile, \
                patch.object(registration._HeldProfile, "_native_current", side_effect=verify):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "authority"):
                profile.spend_metadata(MetadataRoute.TOKEN, lambda: self.fail("lost owner sent"),
                                       authorized=lambda: live)
        saved = json.loads(self.receipt.read_text())
        self.assertEqual(saved["enrollment_metadata_spent"], 1)
        self.assertTrue(saved["metadata_pending"])

    def test_loss_inside_subject_sync_holds_the_registration(self):
        enrollment = self.journal.begin(BUILD)
        live = True
        sync = os.fsync

        def lose_owner(fd):
            nonlocal live
            if Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(".registration-"):
                live = False
            sync(fd)

        with self.journal.enrollment_profile(enrollment) as profile, \
                patch.object(registration.os, "fsync", side_effect=lose_owner):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "authority"):
                profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: live)
        self.assertIsNone(json.loads(self.receipt.read_text())["subject_digest"])
        self.assertEqual(self.lock.read_bytes(), b"!")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            self.journal.status()

    def test_authority_loss_during_each_settlement_sync_persists_hold(self):
        for window in ("temporary", "directory", "latch"):
            with self.subTest(window=window):
                journal = registration.RegistrationJournal(window)
                enrollment = journal.begin(BUILD)
                directory = self.slot.with_name(window)
                lock = directory / "registration.lock"
                lock_identity = lock.stat()
                real_sync = os.fsync
                writes = []
                authorized = True

                def lose_during_sync(fd):
                    nonlocal authorized
                    if writes:
                        info = os.fstat(fd)
                        is_target = (
                            (window == "temporary"
                             and Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(".registration-"))
                            or (window == "directory" and os.path.samestat(directory.stat(), info))
                            or (window == "latch" and os.path.samestat(lock_identity, info)
                                and os.pread(fd, 2, 0) == b"!")
                        )
                        if is_target:
                            authorized = False
                    return real_sync(fd)

                with journal.enrollment_profile(enrollment) as profile:
                    with (patch.object(registration.os, "fsync", side_effect=lose_during_sync),
                          self.assertRaisesRegex(registration.RegistrationUnavailable, "authority")):
                        profile.spend_metadata(MetadataRoute.TOKEN, lambda: writes.append("one"),
                                               authorized=lambda: authorized)
                    with self.assertRaises(registration.RegistrationUnavailable):
                        profile.spend_metadata(MetadataRoute.USERINFO, lambda: self.fail("wrote after lost authority"),
                                               authorized=lambda: True)

                self.assertEqual(writes, ["one"])
                self.assertEqual(lock.read_bytes(), b"!")
                fresh_journal = registration.RegistrationJournal(window)
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
                    fresh_journal.status()

    def test_uncertain_send_return_consumes_and_blocks_additional_routes(self):
        for label, outcome in (("raised", OSError("synthetic short write")), ("short", 1)):
            with self.subTest(label=label):
                journal = registration.RegistrationJournal(label)
                enrollment = journal.begin(BUILD)
                calls = []

                def send():
                    calls.append(label)
                    if isinstance(outcome, Exception):
                        raise outcome
                    return outcome

                with journal.enrollment_profile(enrollment) as profile:
                    with self.assertRaisesRegex(registration.RegistrationUnavailable, "write is unsettled"):
                        profile.spend_metadata(MetadataRoute.TOKEN, send, authorized=lambda: True)
                    with self.assertRaises(registration.RegistrationUnavailable):
                        profile.spend_metadata(MetadataRoute.TOKEN, send, authorized=lambda: True)
                    with self.assertRaises(registration.RegistrationUnavailable):
                        profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)
                self.assertEqual(calls, [label])
                saved = json.loads((self.slot.with_name(label) / "registration.json").read_text())
                self.assertEqual(saved["enrollment_metadata_spent"], 1)
                self.assertTrue(saved["metadata_pending"])

    def test_reentrant_callback_cannot_spend_or_bind_again(self):
        enrollment = self.journal.begin(BUILD)
        with self.journal.enrollment_profile(enrollment) as profile:
            def send():
                with self.assertRaises(registration.RegistrationUnavailable):
                    profile.spend_metadata(MetadataRoute.TOKEN, lambda: self.fail("reentrant write"),
                                           authorized=lambda: True)
                with self.assertRaises(registration.RegistrationUnavailable):
                    profile.bind_subject(FAKE_BEARER, FAKE_SUBJECT, authorized=lambda: True)

            profile.spend_metadata(MetadataRoute.TOKEN, send, authorized=lambda: True)
        saved = json.loads(self.receipt.read_text())
        self.assertEqual(saved["enrollment_metadata_spent"], 1)
        self.assertFalse(saved["metadata_pending"])

    def test_token_swap_during_cold_spend_keeps_hold_and_sends_zero(self):
        enrollment, credential = self.enroll()
        check = self.journal.begin_cold_check(enrollment)
        real_sync = os.fsync

        def swap_pending(fd):
            if (os.path.samestat(self.slot.stat(), os.fstat(fd))
                    and json.loads(self.receipt.read_text())["metadata_pending"]):
                self.replace_private_file(credential)
            return real_sync(fd)

        with self.journal.cold_profile(check) as profile:
            with (patch.object(registration.os, "fsync", side_effect=swap_pending),
                  self.assertRaisesRegex(registration.RegistrationUnavailable, "exact Google credential")):
                profile.spend_metadata(MetadataRoute.TOKEN, lambda: self.fail("wrote after identity changed"),
                                       authorized=lambda: True)
        saved = json.loads(self.receipt.read_text())
        self.assertEqual(saved["cold_metadata_spent"], 1)
        self.assertTrue(saved["metadata_pending"])
        fresh_journal = registration.RegistrationJournal(LABEL)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "interrupted write"):
            fresh_journal.status()

    def test_canonical_state_never_follows_a_profile_or_state_symlink(self):
        someplace = self.home / "other-state"
        someplace.mkdir()
        (self.home / ".local").symlink_to(someplace, target_is_directory=True)
        with self.assertRaises(registration.RegistrationUnavailable):
            self.journal.begin(BUILD)
        self.assertEqual(list(someplace.iterdir()), [])


def _record_values(**changes):
    enrollment = registration.Enrollment(LABEL, "1" * 32, "2" * 32, "3" * 32, BUILD,
                                         registration.FileIdentity(1, 2), registration.FileIdentity(1, 3))
    record = registration._Record(1, enrollment, registration.FileIdentity(1, 4), registration.Phase.PENDING)
    values = registration._encode(record)
    values.update(changes)
    return values


class RegistrationCodecTest(unittest.TestCase):
    def decode(self, **changes):
        return registration._decode(json.dumps(_record_values(**changes)).encode())

    def test_a_valid_pending_record_round_trips(self):
        self.assertIs(self.decode().phase, registration.Phase.PENDING)

    def test_identities_nonces_credentials_and_labels_must_match_the_phase(self):
        enrollment = _record_values()["enrollment"]
        for name, changes in (
            ("negative device", {"lock_identity": {"device": -1, "inode": 4}}),
            ("nonce while pending", {"check_nonce": "a" * 32}),
            ("credential while pending", {"credential_identity": {"device": 1, "inode": 5}}),
            ("invalid label", {"enrollment": {**enrollment, "label": "Bad Label"}}),
        ):
            with self.subTest(name), self.assertRaisesRegex(registration.RegistrationUnavailable, "receipt"):
                self.decode(**changes)

    def test_storage_errors_become_one_redacted_refusal(self):
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "settlement storage"):
            with registration._metadata_storage_errors():
                raise OSError("private path detail")


class ColdReplicaTest(unittest.TestCase):
    def setUp(self):
        self.runtime = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-google-replica-")))
        self.runtime.chmod(0o700)
        self.root = self.runtime / "oc-g-replica"
        (self.root / "profile").mkdir(parents=True, mode=0o700)
        self.fds = [os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                    for path in (self.runtime, self.root, self.root / "profile")]
        for fd in self.fds:
            self.addCleanup(os.close, fd)

    def replica(self):
        replica = registration.ColdReplica(self.root, *self.fds, "unit", lambda *_: None, lambda *_: None)
        self.addCleanup(replica.close)
        return replica

    def test_descriptor_duplication_failure_leaves_nothing_open(self):
        duplicate = os.dup
        calls = []

        def fail_second(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError("descriptor limit")
            return duplicate(fd)

        before = os.listdir("/proc/self/fd")
        with patch.object(registration.os, "dup", side_effect=fail_second), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "descriptors are unavailable"):
            registration.ColdReplica(self.root, *self.fds, "unit", None, None)
        self.assertEqual(os.listdir("/proc/self/fd"), before)

    def test_a_closed_or_moved_replica_cannot_be_mounted(self):
        replica = self.replica()
        self.assertEqual(replica.mount_path(), self.root / "profile")
        (self.root / "profile").rename(self.root / "moved")
        (self.root / "profile").mkdir(mode=0o700)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "mount changed"):
            replica.mount_path()
        shutil.rmtree(self.root / "profile")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "mount changed"):
            replica.mount_path()
        replica.close()
        replica.close()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "retired"):
            replica.mount_path()

    def test_binding_is_one_service_and_invocation(self):
        replica = self.replica()
        service = object()
        replica._bind(service, "invocation")
        replica._bind(service, "invocation")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "already bound"):
            replica._bind(object(), "invocation")

    def test_removal_refuses_an_existing_quarantine_a_swapped_tree_or_an_incomplete_delete(self):
        replica = self.replica()
        (self.runtime / replica._quarantine).mkdir()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "cleanup is unavailable"):
            replica._remove_files()
        (self.runtime / replica._quarantine).rmdir()
        decoy = self.runtime / "decoy"
        decoy.mkdir(mode=0o700)
        rename = os.rename

        def swap(source, target, **kwargs):
            if target == "replica":
                return rename("decoy", target, **kwargs)
            return rename(source, target, **kwargs)

        with patch.object(registration.os, "rename", side_effect=swap), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "could not identify"):
            replica._remove_files()

    def test_removal_must_be_confirmed_absent(self):
        replica = self.replica()
        with patch.object(replica, "_deletion_absent", return_value=False), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "incomplete"):
            replica._remove_files()
        with patch.object(registration.os, "fstat", side_effect=OSError("gone")), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "cannot be verified"):
            replica._deletion_absent()


class RegistrationStorageRefusalTest(unittest.TestCase):
    """The journal's storage pins, lock and receipt checks."""

    setUp = RegistrationTests.setUp

    def begun(self):
        self.journal.begin(BUILD)

    def test_labels_bindings_and_typed_inputs_are_checked_first(self):
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invalid Google registration label"):
            registration.RegistrationJournal("Bad Label")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "artifact binding"):
            self.journal.begin("short")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invalid Google enrollment"):
            self.enterContext(self.journal.enrollment_profile(object()))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invalid Google cold check"):
            self.enterContext(self.journal.cold_profile(object()))
        enrollment = registration.Enrollment(LABEL, "1" * 32, "2" * 32, "3" * 32, BUILD,
                                             registration.FileIdentity(1, 2), registration.FileIdentity(1, 3))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "registration is unavailable"):
            self.enterContext(self.journal.enrollment_profile(enrollment))

    def test_state_needs_the_workstation_account_and_no_sandbox_overlap(self):
        with patch.object(registration.os, "geteuid", return_value=0), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "workstation account"):
            self.journal.status()
        (self.home / ".local").mkdir()
        (self.home / "opencode-sandbox").symlink_to(self.home / ".local")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "overlaps the sandbox"):
            self.journal.begin(BUILD)

    def test_missing_storage_while_creating_is_unavailable(self):
        with patch.object(self.journal, "_registration_root", side_effect=FileNotFoundError("gone")), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "storage is unavailable"):
            self.journal.begin(BUILD)

    def test_a_new_profile_must_be_empty(self):
        enrollment = self.journal.begin(BUILD)
        (self.root / "profiles" / enrollment.generation / "planted").write_bytes(b"")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "not empty"):
            self.enterContext(self.journal.enrollment_profile(enrollment))

    def test_registration_directories_must_stay_private(self):
        self.begun()
        with self.journal._locked() as slot:
            self.slot.chmod(0o750)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "not private"):
                slot.directory.verify()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "not private"):
            self.journal.status()
        self.slot.chmod(0o700)
        with ExitStack() as pins, self.journal._locked() as slot, self.assertRaises(FileExistsError):
            registration._child(pins, slot.root, "registrations", create=True, exclusive=True)

    def test_the_lock_and_receipt_must_be_the_private_files_that_were_opened(self):
        self.begun()
        with self.journal._locked() as slot:
            replacement = self.slot / "replacement"
            replacement.write_bytes(self.lock.read_bytes())
            replacement.chmod(0o600)
            os.replace(replacement, self.lock)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "lock changed"):
                slot.verify()

    def test_a_linked_or_oversized_receipt_is_refused(self):
        self.begun()
        alias = self.slot / "alias"
        os.link(self.receipt, alias)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "unsafe"):
            self.journal.status()
        alias.unlink()
        self.receipt.write_bytes(b" " * (registration._LIMIT + 1))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "oversized"):
            self.journal.status()

    def test_lock_markers_must_be_written_whole(self):
        write = os.pwrite

        def short(marker):
            return lambda fd, data, offset: 0 if data == marker else write(fd, data, offset)

        with patch.object(registration.os, "pwrite", side_effect=short(registration._LOCK_HOLD)), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "writes are unavailable"):
            self.journal.begin(BUILD)

    def test_a_ready_marker_that_cannot_be_written_relatches_the_lock(self):
        write = os.pwrite

        def short_ready(fd, data, offset):
            return 0 if data == registration._LOCK_READY else write(fd, data, offset)

        with patch.object(registration.os, "pwrite", side_effect=short_ready), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "ready marker"):
            self.journal.begin(BUILD)
        self.assertEqual(self.lock.read_bytes(), registration._LOCK_HOLD)

    def test_an_interrupted_lock_parking_reports_its_uncertainty(self):
        self.begun()
        with self.journal._locked() as slot, \
                patch.object(registration._Slot, "verify", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt) as raised:
            slot._park_lock(None)
        self.assertTrue(raised.exception.__notes__)

    def test_temporary_cleanup_tolerates_absence_and_keeps_an_interrupt(self):
        self.begun()
        for error in (FileNotFoundError("gone"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__), self.journal._locked() as slot, \
                    patch.object(registration.os, "replace", side_effect=OSError("replace failed")), \
                    patch.object(registration.os, "unlink", side_effect=error), \
                    self.assertRaises((OSError, KeyboardInterrupt)) as raised:
                slot.store(slot.fetch())
            if isinstance(error, KeyboardInterrupt):
                self.assertIs(raised.exception, error)
            for leftover in self.slot.glob(".registration-*"):
                leftover.unlink()
            self.lock.write_bytes(registration._LOCK_READY)

    def test_acquisition_checks_the_owner_errors_and_the_deadline(self):
        fd = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "owner is unavailable"):
            registration._acquire(fd, authorized=lambda: False)
        with patch.object(registration.fcntl, "flock", side_effect=OSError(errno.EBADF, "bad")), \
                self.assertRaises(OSError):
            registration._acquire(fd)
        clock = iter((0.0, 0.0, 100.0))
        with patch.object(registration.fcntl, "flock", side_effect=OSError(errno.EAGAIN, "busy")), \
                patch.object(registration.time, "monotonic", side_effect=lambda: next(clock, 100.0)), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "busy"):
            registration._acquire(fd)


class EnrollmentHeldProfileTest(unittest.TestCase):
    """Native binding and completion checks of a held enrollment profile."""

    setUp = RegistrationTests.setUp

    def test_binding_completion_and_saving_need_the_enrollment_phase(self):
        from oc_google.native_service import NativeInvocation, NativeService

        enrollment = self.journal.begin(BUILD)
        with self.journal.enrollment_profile(enrollment) as profile:
            held = profile.bind_subject.__self__
            identity = NativeInvocation("unit", "c" * 32, b"/fixture", 123)
            service = NativeService("unit", None, "fixture", enrollment_scope=object())
            object.__setattr__(service, "attested", identity)
            profile.reserve_enrollment_spawn(lambda: True)
            with patch.object(NativeService, "invocation", return_value=identity), \
                    self.assertRaisesRegex(registration.RegistrationUnavailable, "launch phase is unavailable"):
                profile.bind_native_invocation(service, authorized=lambda: True)
            held._native = SimpleNamespace(invocation=lambda: identity)
            held._invocation = identity
            _NATIVE_CURRENT(held)
            with patch.object(held, "_phase_retirement"), \
                    self.assertRaisesRegex(registration.RegistrationUnavailable, "enrollment is not active"):
                profile.complete_enrollment(service, None, completion=None, authorized=lambda: True)
            held._save(held._record)


class DisconnectAndInventoryEdgeTests(unittest.TestCase):
    """Cover disconnect, status inventory, and safety refusal edge paths in registration.py."""

    setUp = RegistrationTests.setUp

    def test_inventory_missing_unsafe_and_resumable_edges(self):
        from contextlib import ExitStack
        from oc_providers.config import ProviderConfigError

        self.assertEqual(registration.RegistrationJournal.list_labels(), registration.LabelInventory((), (), ()))
        self.assertEqual(
            registration.RegistrationJournal.scan_orphan_profiles(set()),
            registration.OrphanProfileReport((), ()),
        )
        with patch.object(registration, "_state_root", side_effect=ProviderConfigError("bad")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.RegistrationJournal.list_labels()

        regs = self.home / ".local" / "state" / "oc-sandbox" / "google" / "registrations"
        profs = self.home / ".local" / "state" / "oc-sandbox" / "google" / "profiles"
        regs.mkdir(parents=True, mode=0o700)
        profs.mkdir(parents=True, mode=0o700)
        for p in (self.home / ".local", self.home / ".local" / "state", self.home / ".local" / "state" / "oc-sandbox",
                  self.home / ".local" / "state" / "oc-sandbox" / "google"):
            p.chmod(0o700)

        (regs / ".disconnect-personal").mkdir(mode=0o700)
        (regs / ".disconnect-BAD!").mkdir(mode=0o700)
        inv = registration.RegistrationJournal.list_labels()
        self.assertEqual(inv.resumable_disconnects, ("personal",))
        self.assertEqual(inv.unsafe_positions, (1,))

        rfd = os.open(regs, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, rfd)
        self.assertIsNone(registration._is_private_dir_entry(rfd, "no-such-entry", os.geteuid()))

        (profs / "not-hex").mkdir(mode=0o700)
        report = registration.RegistrationJournal.scan_orphan_profiles(set())
        self.assertEqual(report.unsafe_positions, (1,))

        with ExitStack() as pins:
            with patch.object(registration, "_state_root", side_effect=FileNotFoundError):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "does not exist"):
                    registration._open_disconnect_roots(pins, "personal")
            with patch.object(registration, "_state_root", side_effect=OSError("io")):
                with self.assertRaises(registration.RegistrationUnavailable):
                    registration._open_disconnect_roots(pins, "personal")

            root = registration._state_root(pins, False)
            regs_dir, _ = registration._child(pins, root, "registrations", create=False, private=True)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "does not exist"):
                registration._open_disconnect_label_dir(pins, regs_dir, "missing")
            bad_label = regs / "badmode"
            bad_label.write_bytes(b"not-a-dir")
            bad_label.chmod(0o600)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "unsafe or unavailable"):
                registration._open_disconnect_label_dir(pins, regs_dir, "badmode")

            profs_orig = profs.rename(profs.with_name("profiles-orig"))
            profs.write_bytes(b"not-a-dir")
            profs.chmod(0o600)
            try:
                with self.assertRaises(registration.RegistrationUnavailable):
                    registration._open_optional_private_dir(pins, root, "profiles")
            finally:
                profs.unlink()
                profs_orig.rename(profs)

    def test_lock_record_subject_key_and_profile_inspection_edges(self):
        from contextlib import ExitStack
        from tempfile import TemporaryDirectory

        scratch = Path(self.enterContext(TemporaryDirectory()))
        scratch.chmod(0o700)
        dfd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, dfd)
        directory = registration._Directory(scratch, dfd, registration.FileIdentity.of(os.fstat(dfd)))

        self.assertEqual(registration._classify_lock_marker(registration._LOCK_HOLD), "latched")
        self.assertEqual(registration._classify_lock_marker(b"??"), "interrupted")

        bad_lock = scratch / "bad.lock"
        bad_lock.write_bytes(b"R")
        bad_lock.chmod(0o644)
        with ExitStack() as pins:
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "err"):
                registration._open_and_lock_file(pins, dfd, "bad.lock", "err")
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "err"):
                registration._open_and_lock_file(pins, dfd, "missing.lock", "err")

            with self.assertRaisesRegex(registration.RegistrationUnavailable, "Unexpected Google parked"):
                registration._acquire_parked_locks(pins, dfd, [".registration-held-bad"])
            p1 = ".registration-held-" + "a" * 32
            p2 = ".registration-held-" + "b" * 32
            for name in (p1, p2):
                f = scratch / name
                f.write_bytes(b"H")
                f.chmod(0o600)
            first_fd = registration._acquire_parked_locks(pins, dfd, [p1, p2])
            self.assertIsNotNone(first_fd)

            live_lock = scratch / registration._LOCK
            live_lock.write_bytes(registration._LOCK_READY)
            live_lock.chmod(0o600)
            with patch.object(registration.os, "pread", side_effect=OSError("io")):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "unavailable"):
                    registration._acquire_disconnect_locks(pins, directory, [registration._LOCK], False)

        rec_path = scratch / registration._RECORD
        rec_path.write_bytes(b"{}")
        rec_path.chmod(0o644)
        self.assertEqual(registration._read_disconnect_record(directory, None, "ready", "personal"), (None, "corrupt"))
        rec_path.chmod(0o600)
        rec_path.write_bytes(b"x" * (registration._LIMIT + 5))
        self.assertEqual(registration._read_disconnect_record(directory, None, "ready", "personal"), (None, "corrupt"))

        enrollment = self.journal.begin(BUILD)
        raw_rec = (self.slot / registration._RECORD).read_bytes()
        rec_path.write_bytes(raw_rec)
        rec_path.chmod(0o600)
        self.assertEqual(registration._read_disconnect_record(directory, None, "ready", "other"), (None, "corrupt"))
        other_lock_fd = os.open(scratch / registration._LOCK, os.O_RDONLY)
        self.addCleanup(os.close, other_lock_fd)
        self.assertEqual(
            registration._read_disconnect_record(directory, other_lock_fd, "ready", self.journal.label),
            (None, "corrupt"),
        )

        self.assertTrue(registration._is_empty_begin_stub(["other.json"], None, True))
        self.assertFalse(registration._is_empty_begin_stub(["subject-" + "a" * 32 + ".key"], None, True))
        self.assertFalse(registration._is_empty_begin_stub(["other.json"], None, False))

        skey = scratch / ("subject-" + "c" * 32 + ".key")
        skey.write_bytes(b"k" * 32)
        skey.chmod(0o644)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "Unsafe Google subject key"):
            registration._verify_subject_key_file(dfd, skey.name)
        skey.unlink()
        skey.symlink_to(scratch / "missing")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "Unreadable Google subject key"):
            registration._verify_subject_key_file(dfd, skey.name)

        bad_dir = scratch / "bad-dir"
        bad_dir.mkdir(mode=0o755)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "Unsafe Google private directory"):
            registration._verify_private_dir_fd(dfd, "bad-dir")
        with (
            patch.object(
                registration.os,
                "fstat",
                side_effect=lambda _fd: SimpleNamespace(st_uid=os.geteuid() + 1, st_mode=0o040700, st_dev=1, st_ino=1),
            ),
            self.assertRaisesRegex(registration.RegistrationUnavailable, "Unsafe Google private directory"),
        ):
            registration._verify_private_dir_fd(dfd, "bad-dir")

        good_prof = scratch / "good-prof"
        good_prof.mkdir(mode=0o700)
        pfd = os.open(good_prof, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, pfd)
        self.assertFalse(registration._profile_has_token(pfd))

        wrong_id = registration.FileIdentity(0, 0)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "identity mismatch"):
            registration._check_profile_dir_token(dfd, "good-prof", wrong_id)

        not_dir_prof = scratch / enrollment.generation
        not_dir_prof.write_bytes(b"file")
        not_dir_prof.chmod(0o600)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "unsafe or unavailable"):
            registration._inspect_disconnect_profile(directory, directory, enrollment.generation, None)

    def test_receipt_parsing_and_removal_safety_edges(self):
        from tempfile import TemporaryDirectory

        scratch = Path(self.enterContext(TemporaryDirectory()))
        scratch.chmod(0o700)
        dfd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, dfd)
        directory = registration._Directory(scratch, dfd, registration.FileIdentity.of(os.fstat(dfd)))

        self.assertIsNone(registration._parse_receipt_unit({}))
        self.assertIsNone(registration._parse_receipt_runtime({}, scratch, os.geteuid()))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invalid runtime descriptor"):
            registration._parse_receipt_runtime({"root": 123}, scratch, os.geteuid())
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invalid runtime root path"):
            registration._parse_receipt_runtime(
                {"root": str(scratch / "bad-leaf"), "device": 1, "inode": 2, "uid": os.geteuid()},
                scratch,
                os.geteuid(),
            )

        unit = "oc-google-acp-" + "a" * 24 + ".service"
        leaf = "oc-g-" + "b" * 24
        payload = json.dumps({
            "unit": unit,
            "root": str(scratch / leaf),
            "device": 1,
            "inode": 2,
            "uid": os.geteuid(),
        }).encode("ascii")
        for rname in (registration._CUSTODY, registration._INVOCATION):
            rp = scratch / rname
            rp.write_bytes(payload)
            rp.chmod(0o600)
        units, targets = registration._collect_custody_receipts(
            directory, [registration._CUSTODY, registration._INVOCATION], scratch
        )
        self.assertEqual(units, (unit,))
        self.assertEqual(len(targets), 1)

        sub = scratch / "sub-dir"
        sub.mkdir(mode=0o700)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "Unexpected directory"):
            registration._unlink_if_present(dfd, "sub-dir")

        empty_prof = scratch / "empty-prof"
        empty_prof.mkdir(mode=0o700)
        epfd = os.open(empty_prof, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, epfd)
        registration._unlink_profile_token(epfd)

        with (
            patch.object(
                registration.os,
                "fstat",
                side_effect=lambda _fd: SimpleNamespace(st_uid=os.geteuid() + 1, st_mode=0o040700),
            ),
            self.assertRaisesRegex(registration.RegistrationUnavailable, "non-owned directory"),
        ):
            registration._rmtree_dir_fd(dfd, "sub-dir")

        rt_parent = scratch / "rt-parent"
        rt_parent.mkdir(mode=0o700)
        rt_leaf = "oc-g-" + "c" * 24
        live_rt = rt_parent / rt_leaf
        live_rt.mkdir(mode=0o700)
        rt_pfd = os.open(rt_parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, rt_pfd)

        bad_target = registration.RuntimeTarget(rt_parent, rt_leaf, 999999, 999999, os.geteuid())
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "identity mismatch"):
            registration._remove_live_runtime(rt_pfd, bad_target, ".disconnect-runtime-" + "c" * 24, None)

        qname = f".{rt_leaf}-retire"
        qdir = rt_parent / qname
        qdir.mkdir(mode=0o700)
        qchild = qdir / "runtime"
        qchild.mkdir(mode=0o700)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "quarantined runtime identity mismatch"):
            registration._remove_quarantined_runtime(rt_pfd, bad_target, qname, None)

        qstat = qchild.lstat()
        good_q_target = registration.RuntimeTarget(rt_parent, rt_leaf, qstat.st_dev, qstat.st_ino, os.geteuid())
        hooks = []
        registration._remove_quarantined_runtime(rt_pfd, good_q_target, qname, hooks.append)
        self.assertEqual(hooks, ["after_runtime_token_unlink"])

        registration._remove_runtime_target(
            registration.RuntimeTarget(scratch / "no-parent", rt_leaf, 1, 2, os.geteuid()), None
        )
        rt_parent.chmod(0o755)
        try:
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "not private"):
                registration._remove_runtime_target(good_q_target, None)
        finally:
            rt_parent.chmod(0o700)

        live_rt.rmdir()
        with (
            patch.object(registration, "_drain_moved_runtime"),
            patch.object(registration, "_remove_live_runtime"),
            patch.object(registration, "_remove_quarantined_runtime"),
            patch.object(registration, "_absent", return_value=False),
            self.assertRaisesRegex(registration.RegistrationUnavailable, "Could not confirm removal of Google runtime"),
        ):
            registration._remove_runtime_target(good_q_target, None)

        gen = "d" * 32
        pdir = scratch / "pdir"
        pdir.mkdir(mode=0o700)
        (pdir / gen).mkdir(mode=0o700)
        ppfd = os.open(pdir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, ppfd)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "profile identity changed"):
            registration._remove_profile_stage(ppfd, gen, registration.FileIdentity(0, 0), None, [])
        with (
            patch.object(registration, "_drain_moved_profile"),
            patch.object(registration, "_absent", side_effect=[True, False]),
            self.assertRaisesRegex(registration.RegistrationUnavailable, "Could not confirm removal of Google login profile"),
        ):
            registration._remove_profile_stage(ppfd, gen, None, None, [])

        rdir = scratch / "rdir"
        rdir.mkdir(mode=0o700)
        rpfd = os.open(rdir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, rpfd)
        with (
            patch.object(registration, "_absent", side_effect=[True, True, False]),
            self.assertRaisesRegex(registration.RegistrationUnavailable, "Could not confirm removal of Google registration record"),
        ):
            registration._remove_label_stage(rpfd, "personal", None)

    def test_cold_rebind_refuses_mismatched_account_hold_key(self):
        from dataclasses import replace
        from oc_google.account_binding import AccountBindingError

        enrollment = self.journal.begin(BUILD)
        with self.journal.enrollment_profile(enrollment) as profile:
            held = profile.bind_subject.__self__
            held._record = replace(
                held._record,
                phase=registration.Phase.COLD_CHECKING,
                subject_digest="1" * 64,
                account_hold_key="a" * 64,
            )
            fake_proof = SimpleNamespace(digest=bytes.fromhex("1" * 64))
            with (
                patch.object(held, "_check_current"),
                patch.object(registration, "rebind_subject", return_value=fake_proof),
                patch.object(held, "_derive_account_hold_key", return_value="b" * 64),
                self.assertRaisesRegex(AccountBindingError, "shared account hold key does not match"),
            ):
                profile.bind_subject("bearer", b"{}", authorized=lambda: True)


class MultiModelRegistrationTests(RegistrationTests):
    """Tests for v3 multi-model receipts, crash custody, refresh, and account session locks."""

    def test_v3_codec_acp_intersection_and_lingering_custody_fail_closed(self):
        from oc_google.cold_catalog import CatalogModelSpec
        from oc_google.enrollment_session import ColdMetadataObservation
        from oc_google.registration import _build_v3_catalog_meta, _catalog_from_record, _decode, _encode

        # Seed a v2 terminal receipt and confirm v2 compatibility.
        self.seed_historical_receipt()
        cat_v2 = self.historical_catalog()
        self.assertEqual(cat_v2.version, 2)
        self.assertEqual(cat_v2.models, (_FLASH,))
        self.assertEqual(cat_v2.resolved_specs(), (CatalogModelSpec(id=_FLASH),))

        # Legacy v2 registration WITH cold-custody.json and cold-invocation.json (as left by real v2 connect)
        # MUST remain readable by status(), read_historical_catalog(), and begin_catalog_refresh() (P1-1)!
        legacy_raw = json.loads(self.receipt.read_bytes())
        legacy_raw["account_hold_key"] = "a" * 64
        self.receipt.write_bytes(json.dumps(legacy_raw, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
        self.receipt.chmod(0o600)
        for legacy_file in ("cold-custody.json", "cold-invocation.json"):
            lp = self.receipt.parent / legacy_file
            lp.write_text('{"legacy":true}\n', encoding="ascii")
            lp.chmod(0o600)
        self.assertEqual(self.journal.status().phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
        self.assertEqual(self.historical_catalog().models, (_FLASH,))
        self.assertTrue(self.journal.begin_catalog_refresh(BUILD).is_refresh)

        # Lingering refresh-custody.json or refresh-invocation.json fails closed on v2 (and v3) with a clear hint!
        for stray in ("refresh-custody.json", "refresh-invocation.json"):
            stray_path = self.receipt.parent / stray
            stray_path.write_text('{"stale":true}\n', encoding="ascii")
            stray_path.chmod(0o600)
            try:
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "refresh did not finish cleanly.*google disconnect"):
                    self.journal.status()
                with self.assertRaises(registration.RegistrationUnavailable):
                    self.historical_catalog()
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "refresh did not finish cleanly.*google disconnect"):
                    self.journal.begin_catalog_refresh(BUILD)
            finally:
                stray_path.unlink()
        for legacy_file in ("cold-custody.json", "cold-invocation.json"):
            (self.receipt.parent / legacy_file).unlink()

        # _build_v3_catalog_meta intersects ACP configOptions when present and validates specs strictly.
        specs = (
            CatalogModelSpec(id="gemini-2.5-pro", tools=True, context_limit=1_048_576, output_limit=65_535),
            CatalogModelSpec(id="gemini-2.5-flash", tools=False, context_limit=1_000_000, output_limit=8_192),
        )
        obs = ColdMetadataObservation(
            None,
            ("gemini-2.5-pro", "gemini-2.5-flash"),
            object(),
            model_specs=specs,
            truncated=False,
        )
        acp = SimpleNamespace(acp_selectable_models=("gemini-2.5-flash",))
        models, meta = _build_v3_catalog_meta(obs, acp, refresh_count=2)
        self.assertEqual(models, ("gemini-2.5-flash",))
        self.assertTrue(meta["acp_intersected"])
        self.assertEqual(meta["refresh_count"], 2)
        self.assertEqual(meta["models"][0]["tools"], False)
        self.assertEqual(meta["models"][0]["output_limit"], 8_192)

        # Fallback when model_specs is empty builds default CatalogModelSpec.
        obs_no_specs = ColdMetadataObservation(None, ("gemini-2.5-pro",), object())
        m_def, meta_def = _build_v3_catalog_meta(obs_no_specs, None, refresh_count=0)
        self.assertEqual(m_def, ("gemini-2.5-pro",))
        self.assertFalse(meta_def["acp_intersected"])

        # Mismatched model_specs raises RegistrationUnavailable.
        bad_obs = ColdMetadataObservation(
            None, ("gemini-2.5-pro",), object(), model_specs=(CatalogModelSpec(id="gemini-other"),),
        )
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "model specs"):
            _build_v3_catalog_meta(bad_obs, None, refresh_count=0)

        # Round-trip v3 decode & encode, plus corrupt v3 rejection.
        from dataclasses import replace as dc_replace
        rec = _decode(self.receipt.read_bytes())
        v3_rec = dc_replace(
            rec,
            version=3,
            historical_catalog_models=models,
            historical_catalog_meta=meta,
            account_hold_key="a" * 64,
        )
        encoded = json.dumps(_encode(v3_rec), sort_keys=True, separators=(",", ":")).encode("ascii")
        decoded = _decode(encoded)
        self.assertEqual(decoded.version, 3)
        cat_v3 = _catalog_from_record(decoded)
        self.assertEqual(cat_v3.version, 3)
        self.assertTrue(cat_v3.acp_intersected)
        self.assertEqual(cat_v3.refresh_count, 2)
        self.assertEqual(cat_v3.resolved_specs()[0].tools, False)

        # On v3 receipts, lingering cold-custody.json or cold-invocation.json MUST fail closed!
        saved_v2_bytes = self.receipt.read_bytes()
        try:
            self.receipt.write_bytes(encoded + b"\n")
            self.receipt.chmod(0o600)
            for stray in ("cold-custody.json", "cold-invocation.json"):
                stray_path = self.receipt.parent / stray
                stray_path.write_text('{"stale":true}\n', encoding="ascii")
                stray_path.chmod(0o600)
                try:
                    with self.assertRaisesRegex(registration.RegistrationUnavailable, "cold custody receipts"):
                        self.journal.status()
                    with self.assertRaises(registration.RegistrationUnavailable):
                        self.historical_catalog()
                    with self.assertRaisesRegex(registration.RegistrationUnavailable, "cold custody receipts"):
                        self.journal.begin_catalog_refresh(BUILD)
                finally:
                    stray_path.unlink()
        finally:
            self.receipt.write_bytes(saved_v2_bytes)
            self.receipt.chmod(0o600)

        # Corrupt v3 metadata variants rejected.
        base_v3_dict = json.loads(encoded)
        for mutator in (
            lambda d: d["historical_catalog_meta"].update({"extra": 1}),
            lambda d: d["historical_catalog_meta"]["models"][0].update({"tools": "yes"}),
            lambda d: d["historical_catalog_meta"]["models"][0].update({"output_limit": 0}),
            lambda d: d["historical_catalog_meta"]["models"][0].update({"id": "gemini-wrong"}),
            lambda d: d.update({"account_hold_key": None}),
        ):
            bad_dict = json.loads(json.dumps(base_v3_dict))
            mutator(bad_dict)
            with self.assertRaises(registration.RegistrationUnavailable):
                _decode(json.dumps(bad_dict).encode("ascii"))

    def test_catalog_refresh_happy_path_clean_abort_and_unretired_crash_retention(self):
        from oc_google.cold_catalog import CatalogModelSpec
        from oc_google.enrollment_session import ColdMetadataObservation

        # Seed a realistic legacy v2 registration WITH cold-custody.json and cold-invocation.json on disk,
        # matching real registrations produced by pre-v3 `oc-sandbox google connect`.
        self.seed_historical_receipt()
        raw_v2 = json.loads(self.receipt.read_bytes())
        raw_v2["account_hold_key"] = "a" * 64
        self.receipt.write_bytes(json.dumps(raw_v2, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
        self.receipt.chmod(0o600)
        legacy_unit = "oc-google-acp-" + ("0" * 24) + ".service"
        legacy_cust = self.receipt.parent / "cold-custody.json"
        legacy_inv = self.receipt.parent / "cold-invocation.json"
        legacy_cust.write_text(json.dumps({"unit": legacy_unit}) + "\n", encoding="ascii")
        legacy_cust.chmod(0o600)
        legacy_inv.write_text(json.dumps({"unit": legacy_unit, "invocation": "0" * 32}) + "\n", encoding="ascii")
        legacy_inv.chmod(0o600)

        # 1. Clean aborted refresh (failed before native spawn): leaves legacy v2 registration AND its
        # original cold-custody.json intact, cleans up refresh-custody.json so status() remains healthy.
        rt_parent = self.home / "runtime"
        rt_uid_dir = rt_parent / str(os.geteuid())
        rt_uid_dir.mkdir(parents=True, mode=0o700)
        rt_parent.chmod(0o700)
        with patch.object(registration, "_RUNTIME_PARENT", rt_parent):
            unit1 = "oc-google-acp-" + ("1" * 24) + ".service"
            rt1 = rt_uid_dir / ("oc-g-" + ("1" * 24))
            rt1.mkdir(mode=0o700)
            check1 = self.journal.begin_catalog_refresh(BUILD)
            with self.assertRaisesRegex(RuntimeError, "clean abort"):
                with self.journal.refresh_profile(check1) as prof1:
                    replica1 = prof1.stage_cold_source(rt1, unit1, authorized=lambda: True)
                    self.assertTrue((self.receipt.parent / "refresh-custody.json").exists())
                    prof1.record_native_custody("no-spawn", {"unit": unit1})
                    replica1.abandon_unlaunched()
                    raise RuntimeError("clean abort")
            self.assertFalse((self.receipt.parent / "refresh-custody.json").exists())
            self.assertFalse((self.receipt.parent / "refresh-invocation.json").exists())
            self.assertTrue(legacy_cust.exists())
            self.assertEqual(self.journal.status().phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
            self.assertEqual(self.historical_catalog().models, (_FLASH,))

            # 2. Unretired crash (NativeRetirementUnconfirmed): retains refresh-custody.json so status() fails closed
            # with a clear actionable sentence, while peek_disconnect_hold_key() still returns account_hold_key!
            from oc_google.native_service import NativeRetirementUnconfirmed
            unit2 = "oc-google-acp-" + ("2" * 24) + ".service"
            rt2 = rt_uid_dir / ("oc-g-" + ("2" * 24))
            rt2.mkdir(mode=0o700)
            check2 = self.journal.begin_catalog_refresh(BUILD)
            with self.assertRaises(NativeRetirementUnconfirmed):
                with self.journal.refresh_profile(check2) as prof2:
                    prof2.stage_cold_source(rt2, unit2, authorized=lambda: True)
                    prof2.record_native_custody("launch", {"unit": unit2})
                    raise NativeRetirementUnconfirmed("sigkill simulated")
            self.assertTrue((self.receipt.parent / "refresh-custody.json").exists())
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "refresh did not finish cleanly.*google disconnect"):
                self.journal.status()
            self.assertEqual(self.journal.peek_disconnect_hold_key(), "a" * 64)
            # Remove simulated lingering refresh custody to test happy-path v2 -> v3 refresh on legacy v2 folder.
            (self.receipt.parent / "refresh-custody.json").unlink()

            # 3. Happy-path refresh upgrades realistic legacy v2 -> v3 without FileExistsError on cold-custody.json,
            # increments refresh_count, preserves generation & hold key, and unlinks BOTH refresh-* and legacy cold-*.
            from oc_google.enrollment_session import MetadataCompletion
            from oc_google.native_enrollment_acp import NativeEnrollmentAcp
            from oc_google.native_service import NativeInvocation, NativeService

            unit_name = "oc-google-acp-" + ("a" * 24) + ".service"
            before_st = self.journal.status()
            # Identity-binding mismatches in begin_catalog_refresh fail closed under the slot lock (P1-3).
            for bad_kw in (
                {"expected_account_hold_key": "b" * 64},
                {"expected_generation": "0" * 32},
                {"expected_registration_id": "0" * 32},
            ):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "changed during refresh"):
                    self.journal.begin_catalog_refresh(BUILD, **bad_kw)
            check3 = self.journal.begin_catalog_refresh(
                BUILD,
                expected_account_hold_key=before_st.account_hold_key,
                expected_generation=before_st.generation,
                expected_registration_id=before_st.registration_id,
            )
            with self.journal.refresh_profile(check3) as prof3:
                rt_dir = rt_uid_dir / ("oc-g-" + ("a" * 24))
                rt_dir.mkdir(mode=0o700)
                replica = prof3.stage_cold_source(rt_dir, unit_name, authorized=lambda: True)
                held = prof3.complete_cold_custody.__self__
                held._spawn_consumed = True
                prof3.record_native_custody("retired", {"unit": unit_name, "invocation": "4" * 32})
                ident = NativeInvocation(unit_name, "4" * 32, b"/g", 12345)
                svc = object.__new__(NativeService)
                object.__setattr__(svc, "attested", ident)
                object.__setattr__(svc, "retired", ident)
                object.__setattr__(svc, "process", SimpleNamespace(poll=lambda: 0))
                with patch.object(NativeService, "invocation", return_value=ident):
                    prof3.bind_native_invocation(svc, authorized=lambda: True)
                held._refresh_subject_observed = True
                held._refresh_cold_spent = len(registration._COLD_ROUTES)
                completion = object.__new__(MetadataCompletion)
                object.__setattr__(completion, "scope", held._phase_scope)
                object.__setattr__(completion, "cold", True)
                replica.remove()
                acp = object.__new__(NativeEnrollmentAcp)
                acp._process = svc.process
                acp._drained_sign_in = False
                acp._drained_cold_session = True
                acp._acp_selectable_models = ("gemini-2.5-pro", "gemini-2.5-flash")
                specs = (
                    CatalogModelSpec(id="gemini-2.5-pro", tools=True, context_limit=1_048_576, output_limit=65_535),
                    CatalogModelSpec(id="gemini-2.5-flash", tools=False, context_limit=1_000_000, output_limit=8_192),
                )
                obs = ColdMetadataObservation(
                    None, ("gemini-2.5-pro", "gemini-2.5-flash"), completion, model_specs=specs, truncated=False,
                )
                st3 = prof3.complete_cold_custody(
                    registration.ColdObservation(check3, True, 0, True),
                    observed=obs,
                    completion=completion,
                    service=svc,
                    acp=acp,
                    authorized=lambda: True,
                )
        self.assertEqual(st3.generation, before_st.generation)
        self.assertEqual(st3.registration_id, before_st.registration_id)
        self.assertEqual(st3.account_hold_key, before_st.account_hold_key)
        for custody_file in ("refresh-custody.json", "refresh-invocation.json", "cold-custody.json", "cold-invocation.json"):
            self.assertFalse((self.receipt.parent / custody_file).exists())
        cat_after = self.historical_catalog()
        self.assertEqual(cat_after.version, 3)
        self.assertEqual(cat_after.refresh_count, 1)
        self.assertTrue(cat_after.acp_intersected)
        self.assertEqual(cat_after.models, ("gemini-2.5-pro", "gemini-2.5-flash"))

        # 4. peek_disconnect_hold_key & prepare_disconnect expected_account_hold_key drift check (P1-3/P2-2).
        self.assertEqual(self.journal.peek_disconnect_hold_key(), "a" * 64)
        self.assertIsNone(registration.RegistrationJournal("no-such-label").peek_disconnect_hold_key())
        with tempfile.TemporaryDirectory() as empty_home:
            Path(empty_home).chmod(0o700)
            with patch.object(registration, "_account_home", return_value=Path(empty_home)):
                self.assertIsNone(registration.RegistrationJournal("never").peek_disconnect_hold_key())
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "changed before disconnect"):
            with self.journal.prepare_disconnect(
                check_unit_inactive=lambda _u: None,
                expected_account_hold_key="b" * 64,
            ):
                pass
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "changed before disconnect"):
            with self.journal.prepare_disconnect(
                check_unit_inactive=lambda _u: None,
                expected_account_hold_key=None,
            ):
                pass

    def test_google_account_session_lock_shared_exclusive_and_trust_walk(self):
        key = "c" * 64
        # Concurrent LOCK_SH succeeds; LOCK_EX raises AccountSessionBusy while LOCK_SH is held.
        with registration.google_account_session_lock(key, shared=True):
            with registration.google_account_session_lock(key, shared=True):
                with self.assertRaises(registration.AccountSessionBusy):
                    with registration.google_account_session_lock(key, shared=False):
                        pass
        # LOCK_SH raises AccountSessionBusy while LOCK_EX is held.
        with registration.google_account_session_lock(key, shared=False):
            with self.assertRaises(registration.AccountSessionBusy):
                with registration.google_account_session_lock(key, shared=True):
                    pass

        # Invalid key, relative state_dir, sandbox overlap, and non-0700 state_dir fail closed.
        with self.assertRaises(registration.RegistrationUnavailable):
            with registration.google_account_session_lock("not-hex", shared=True):
                pass
        with self.assertRaises(registration.RegistrationUnavailable):
            with registration.google_account_session_lock(key, shared=True, state_dir=Path("relative/dir")):
                pass
        sb_overlap = self.home / "opencode-sandbox" / "sneaky"
        sb_overlap.mkdir(parents=True, mode=0o700)
        with self.assertRaises(registration.RegistrationUnavailable):
            with registration.google_account_session_lock(key, shared=True, state_dir=sb_overlap):
                pass
        bad_mode = self.home / "wide-state"
        bad_mode.mkdir(mode=0o755)
        with self.assertRaises(registration.RegistrationUnavailable):
            with registration.google_account_session_lock(key, shared=True, state_dir=bad_mode):
                pass

    def test_v3_refresh_and_session_lock_remaining_edges(self):
        from dataclasses import replace as dc_replace
        import fcntl as _fcntl
        from oc_google.metadata_destination import MetadataRoute

        # 1. _encode v2, _decode non-ASCII v3, _historical_catalog_models invalid, _absent True/False
        self.seed_historical_receipt()
        rec_v2 = registration._decode(self.receipt.read_bytes())
        enc_v2 = registration._encode(rec_v2)
        self.assertNotIn("historical_catalog_meta", enc_v2)
        v3_bad_ascii = json.dumps({
            **enc_v2,
            "version": 3,
            "account_hold_key": "a" * 64,
            "historical_catalog_models": ["gemini-\u00e9"],
            "historical_catalog_meta": {
                "models": [{"id": "gemini-\u00e9", "tools": True, "context_limit": 65536, "output_limit": 8192}],
                "truncated": False,
                "acp_intersected": False,
                "observed_at_unix": 1700000000,
                "refresh_count": 0,
            },
        }, ensure_ascii=False).encode("utf-8")
        with self.assertRaises(registration.RegistrationUnavailable):
            registration._decode(v3_bad_ascii)
        with self.assertRaises(registration.RegistrationUnavailable):
            registration._require_cold_observation(rec_v2, object())
        with self.assertRaises(registration.RegistrationUnavailable):
            registration._historical_catalog_models(["not-a-tuple"])

        # 2. begin_catalog_refresh error edges (bad digest, absent label, non-terminal, wrong digest, missing hold key)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "build digest"):
            self.journal.begin_catalog_refresh("bad")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "not connected"):
            registration.RegistrationJournal("never-connected").begin_catalog_refresh(BUILD)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "build digest does not match"):
            self.journal.begin_catalog_refresh("0" * 64)
        # Missing account_hold_key on legacy receipt requires reconnect.
        raw_no_hk = json.loads(self.receipt.read_bytes())
        raw_no_hk.pop("account_hold_key", None)
        self.receipt.write_bytes(json.dumps(raw_no_hk, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
        self.receipt.chmod(0o600)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "requires reconnect"):
            self.journal.begin_catalog_refresh(BUILD)

        # Non-terminal registration refused by begin_catalog_refresh.
        j_pend = registration.RegistrationJournal("pend-ref")
        j_pend.begin(BUILD)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "not ready for refresh"):
            j_pend.begin_catalog_refresh(BUILD)

        # 3. refresh_profile invalid check & credential mismatch, plus refresh bind_subject & spend_metadata edges.
        raw_v2 = json.loads(self.receipt.read_bytes())
        raw_v2["account_hold_key"] = "a" * 64
        self.receipt.write_bytes(json.dumps(raw_v2, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
        self.receipt.chmod(0o600)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invalid Google refresh check"):
            with self.journal.refresh_profile(object()):
                pass
        chk = self.journal.begin_catalog_refresh(BUILD)
        bad_chk = dc_replace(chk, credential_identity=registration.FileIdentity(0, 0))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "exact Google credential changed"):
            with self.journal.refresh_profile(bad_chk):
                pass

        with self.journal.refresh_profile(chk) as prof:
            held = prof.bind_subject.__self__
            fake_proof = SimpleNamespace(digest=bytes.fromhex(held._record.subject_digest))
            with (
                patch.object(held, "_check_current"),
                patch.object(registration, "rebind_subject", return_value=fake_proof),
                patch.object(held, "_derive_account_hold_key", return_value="a" * 64),
            ):
                self.assertIs(prof.bind_subject("bearer", b"{}", authorized=lambda: True), fake_proof)
            self.assertTrue(held._refresh_subject_observed)
            # Refresh spend_metadata happy path + wrong route + send exception + non-None send return.
            with patch.object(held, "_native_current"):
                prof.spend_metadata(MetadataRoute.TOKEN, lambda: None, authorized=lambda: True)
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "route is unavailable"):
                    prof.spend_metadata(MetadataRoute.TOKEN, lambda: None, authorized=lambda: True)
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "unsettled"):
                    prof.spend_metadata(MetadataRoute.USERINFO, lambda: (_ for _ in ()).throw(RuntimeError("io")), authorized=lambda: True)
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "unsettled"):
                    prof.spend_metadata(MetadataRoute.LOAD_CODE_ASSIST, lambda: "bad", authorized=lambda: True)
            # Also cover _last_custody_event == "retired" in _cleanup_aborted_refresh_custody.
            held._last_custody_event = "retired"

        # 4. _verify_session_lock_inode mismatch and non-EAGAIN flock OSError -> RegistrationUnavailable.
        key = "d" * 64
        lock_dir = self.home / "lock_verify_dir"
        lock_dir.mkdir(mode=0o700)
        lf = lock_dir / f"{key}.lock"
        lf.write_bytes(b"")
        lf.chmod(0o600)
        dir_fd = os.open(lock_dir, os.O_RDONLY | os.O_DIRECTORY)
        l_fd = os.open(lf.name, os.O_RDWR, dir_fd=dir_fd)
        try:
            with patch.object(registration.os.path, "samestat", return_value=False):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "failed custody check"):
                    registration._verify_session_lock_inode(dir_fd, lf.name, l_fd)
        finally:
            os.close(l_fd)
            os.close(dir_fd)
        with patch.object(_fcntl, "flock", side_effect=OSError(errno.EINVAL, "einval")):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "unavailable"):
                with registration.google_account_session_lock(key, shared=True):
                    pass


class RevocationStateAndCleanupTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir(mode=0o700)
        self.rt_parent = Path(self.temp.name) / "rt"
        self.rt_parent.mkdir(mode=0o700)
        self.enterContext(patch.object(registration, "_account_home", return_value=self.home))

    def _cred_bytes(self, refresh="1//fake-refresh-token"):
        from oc_google.auth_offer import CLIENT_ID, SCOPES
        return json.dumps({
            "client_id": CLIENT_ID,
            "client_secret": "fake-secret-value",
            "refresh_token": refresh,
            "token_uri": "https://oauth2.googleapis.com/token",
            "scopes": sorted(SCOPES),
            "project_id": "",
        }).encode("ascii")

    def _write_token(self, base_dir: Path, payload: bytes | None = None):
        acp = base_dir / "antigravity-acp"
        acp.mkdir(mode=0o700, exist_ok=True)
        tok = acp / "acp_token.json"
        tok.write_bytes(self._cred_bytes() if payload is None else payload)
        tok.chmod(0o600)
        return tok

    def test_account_revocation_state_lifecycle_and_fail_closed_tampering(self):
        key1 = "a" * 64
        key2 = "b" * 64
        gen_old = "1" * 32
        gen_new = "2" * 32

        self.assertIsNone(registration.read_account_revocation(key1))
        self.assertIsNone(registration.is_registration_revoked(None, gen_old, 1))
        self.assertIsNone(registration.is_registration_revoked(key1, gen_old, 1))

        # Pre-request attempted -> finalized revoked
        att = registration.record_account_revocation(
            key1, state="attempted", trigger_label="personal", extra_generations=(gen_old,),
        )
        self.assertEqual(att.state, "attempted")
        self.assertIn(gen_old, att.revoked_generations)
        self.assertEqual(registration.is_registration_revoked(key1, gen_old, None).state, "attempted")

        rev = registration.record_account_revocation(
            key1, state="revoked", trigger_label="personal", extra_generations=(gen_old,),
        )
        self.assertEqual(rev.state, "revoked")
        # Clock-skew immune: older generation stays revoked even with huge future mtime
        self.assertEqual(registration.is_registration_revoked(key1, gen_old, rev.revoked_at_ns + 10**12).state, "revoked")
        # Un-snapshotted older mtime also caught
        self.assertEqual(registration.is_registration_revoked(key1, "3" * 32, rev.revoked_at_ns - 1).state, "revoked")
        # Newer generation after revocation marked fresh is NOT falsely marked revoked
        registration.mark_generation_fresh(key1, gen_new)
        registration.mark_generation_fresh(key1, gen_new)  # idempotent
        registration.mark_generation_fresh("bad", gen_new)
        registration.mark_generation_fresh(key2, gen_new)  # no-op when absent
        self.assertIsNone(registration.is_registration_revoked(key1, gen_new, rev.revoked_at_ns - 1))
        self.assertIsNone(registration.is_registration_revoked(key1, "4" * 32, rev.revoked_at_ns + 1000))
        # Different account key unaffected
        self.assertIsNone(registration.is_registration_revoked(key2, gen_old, 1))

        # Invalid args and state_root
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.read_account_revocation("short")
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.record_account_revocation(key1, state="bogus", trigger_label="personal")
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.record_account_revocation(key1, state="revoked", trigger_label="BAD!")
        with self.assertRaises(registration.RegistrationUnavailable):
            registration._open_anchor_dir(ExitStack(), Path("relative/path"), create=False, owned_ancestor=None)

        # Custom state_root works cleanly
        custom_root = Path(self.temp.name) / "custom-state"
        custom_root.mkdir(mode=0o700)
        self.assertIsNone(registration.read_account_revocation(key1, state_root=custom_root))
        registration.record_account_revocation(
            key1, state="revoked", trigger_label="work", extra_generations=(gen_old,), state_root=custom_root,
        )
        self.assertEqual(registration.read_account_revocation(key1, state_root=custom_root).trigger_label, "work")

        # Tampered revocation file (bad mode, corrupt JSON, bad fields, symlink, hardlink) fails closed
        rev_file = self.home / ".local/state/oc-sandbox/google/revoked-accounts" / f"{key1}.json"
        rev_file.chmod(0o644)
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.read_account_revocation(key1)
        rev_file.chmod(0o600)

        for bad_raw in (
            b"{bad", b"x" * 9000, b"\x00", b"[]",
            b'{"version":2,"state":"revoked","trigger_label":"a","revoked_at_ns":1,"revoked_generations":[],"cleared_generations":[]}',
            b'{"version":1,"state":"revoked","trigger_label":"a","revoked_at_ns":1,"revoked_generations":["bad"],"cleared_generations":[]}',
            b'{"version":1,"state":"revoked","trigger_label":"a","revoked_at_ns":1,"revoked_generations":"bad","cleared_generations":[]}',
        ):
            rev_file.write_bytes(bad_raw)
            rev_file.chmod(0o600)
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.read_account_revocation(key1)

        rev_file.unlink()
        target = self.home / "outside.json"
        target.write_bytes(b"{}")
        target.chmod(0o600)
        rev_file.symlink_to(target)
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.read_account_revocation(key1)

    def test_pinned_token_discovery_live_moved_runtime_and_refusals(self):
        journal = registration.RegistrationJournal("personal")
        enrolled = journal.begin(BUILD)
        state = self.home / ".local/state/oc-sandbox/google"
        prof = state / "profiles" / enrolled.generation

        # 1. Absent token -> None
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            self.assertIsNone(plan.read_pinned_refresh_token())
        self.assertFalse(registration.label_has_token_on_disk("personal"))
        self.assertFalse(registration.label_has_token_on_disk("BAD!"))
        self.assertFalse(registration.label_has_token_on_disk("missing"))

        # 2. Live profile token
        tok = self._write_token(prof, self._cred_bytes("1//live-tok"))
        self.assertTrue(registration.label_has_token_on_disk("personal"))
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            buf = plan.read_pinned_refresh_token()
            self.assertEqual(buf.form_body(), b"token=1%2F%2Flive-tok")
            buf.clear()

        # Bad mode / symlink / corrupt / oversized fail closed
        tok.chmod(0o644)
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            with self.assertRaises(registration.RegistrationUnavailable):
                plan.read_pinned_refresh_token()
        tok.chmod(0o600)
        tok.write_bytes(b"{" + b" " * 70000 + b"}")
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            with self.assertRaises(registration.RegistrationUnavailable):
                plan.read_pinned_refresh_token()
        tok.write_bytes(b"{corrupt")
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            with self.assertRaises(registration.RegistrationUnavailable):
                plan.read_pinned_refresh_token()
        tok.unlink()
        other = self.home / "sym.json"
        other.write_bytes(self._cred_bytes())
        other.chmod(0o600)
        tok.symlink_to(other)
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            with self.assertRaises(registration.RegistrationUnavailable):
                plan.read_pinned_refresh_token()
        tok.unlink()

        # 3. Crash-resumed .disconnect-profile-<gen> token when live profile absent
        moved = state / "profiles" / f".disconnect-profile-{enrolled.generation}"
        prof.rename(moved)
        self._write_token(moved, self._cred_bytes("1//moved-tok"))
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            buf = plan.read_pinned_refresh_token()
            self.assertEqual(buf.form_body(), b"token=1%2F%2Fmoved-tok")
            buf.clear()

        # 4. Runtime target token (live, quarantined, moved) when profile token absent
        (moved / "antigravity-acp" / "acp_token.json").unlink()
        rt_leaf = "oc-g-" + "a" * 24
        rt_dir = self.rt_parent / rt_leaf
        rt_dir.mkdir(mode=0o700)
        (rt_dir / "profile").mkdir(mode=0o700)
        self._write_token(rt_dir / "profile", self._cred_bytes("1//rt-live-tok"))
        rt_info = rt_dir.lstat()
        receipt = state / "registrations" / "personal" / "enrollment-native-launch.json"
        receipt.write_text(json.dumps({
            "root": str(rt_dir), "device": rt_info.st_dev, "inode": rt_info.st_ino, "uid": os.geteuid(),
        }), encoding="ascii")
        receipt.chmod(0o600)
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            buf = plan.read_pinned_refresh_token()
            self.assertEqual(buf.form_body(), b"token=1%2F%2Frt-live-tok")
            buf.clear()

        # Quarantined runtime variant
        qdir = self.rt_parent / f".{rt_leaf}-retire"
        qdir.mkdir(mode=0o700)
        rt_dir.rename(qdir / "runtime")
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            buf = plan.read_pinned_refresh_token()
            self.assertEqual(buf.form_body(), b"token=1%2F%2Frt-live-tok")
            buf.clear()

        # Moved disconnect runtime variant
        moved_rt = self.rt_parent / f".disconnect-runtime-{'a' * 24}"
        (qdir / "runtime").rename(moved_rt)
        qdir.rmdir()
        with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent) as plan:
            buf = plan.read_pinned_refresh_token()
            self.assertEqual(buf.form_body(), b"token=1%2F%2Frt-live-tok")
            buf.clear()

    def test_scan_and_execute_cleanup_targets_and_toctou_guards(self):
        # Empty state root -> scans only runtimes
        rt_alone = self.rt_parent / ("oc-g-" + "1" * 24)
        rt_alone.mkdir(mode=0o700)
        scan0 = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        self.assertEqual([t.name for t in scan0.targets], ["oc-g-" + "1" * 24])
        rt_alone.rmdir()

        # Create valid registration (referenced) + orphan profile (with token) + leftover runtime + ambiguous reg + unsafe entries
        journal = registration.RegistrationJournal("active")
        enrolled = journal.begin(BUILD)
        state = self.home / ".local/state/oc-sandbox/google"

        orphan_gen = "e" * 32
        orphan_dir = state / "profiles" / orphan_gen
        orphan_dir.mkdir(mode=0o700)
        self._write_token(orphan_dir, self._cred_bytes("1//orphan-tok"))

        unsafe_prof = state / "profiles" / "stray-file"
        unsafe_prof.write_text("x", encoding="ascii")
        unsafe_prof.chmod(0o600)

        # Leftover quarantined runtime with token
        q_rt = self.rt_parent / f".oc-g-{'2' * 24}-retire"
        q_rt.mkdir(mode=0o700)
        (q_rt / "runtime").mkdir(mode=0o700)
        (q_rt / "runtime" / "profile").mkdir(mode=0o700)
        self._write_token(q_rt / "runtime" / "profile", self._cred_bytes("1//q-rt-tok"))

        # Ambiguous registration (corrupt record + 2 subject keys)
        amb_dir = state / "registrations" / "broken"
        amb_dir.mkdir(mode=0o700)
        (amb_dir / "registration.lock").write_bytes(b"R")
        (amb_dir / "registration.lock").chmod(0o600)
        (amb_dir / "registration.json").write_text("{corrupt", encoding="ascii")
        (amb_dir / "registration.json").chmod(0o600)
        for ch in ("a", "b"):
            sk = amb_dir / f"subject-{ch * 32}.key"
            sk.write_bytes(b"k" * 32)
            sk.chmod(0o600)

        scan = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        self.assertEqual(scan.busy_labels, ())
        self.assertIn(enrolled.generation, scan.referenced_generations)
        kinds = {t.kind: t for t in scan.targets}
        self.assertEqual(set(kinds), {"orphan_profile", "runtime_leftover", "ambiguous_registration"})
        self.assertTrue(kinds["orphan_profile"].has_token)
        self.assertTrue(kinds["runtime_leftover"].has_token)
        self.assertEqual(len(scan.refusals), 1)

        # Execute orphan_profile with revoke callback
        revoked_bodies: list[bytes] = []
        out = registration.execute_cleanup_target(
            kinds["orphan_profile"], local_only=False,
            revoke_fn=lambda tok: (revoked_bodies.append(tok.form_body()), "accepted")[1],
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        )
        self.assertEqual(out, "accepted")
        self.assertEqual(revoked_bodies, [b"token=1%2F%2Forphan-tok"])
        self.assertFalse(orphan_dir.exists())

        # Execute runtime_leftover with local_only=True
        out2 = registration.execute_cleanup_target(
            kinds["runtime_leftover"], local_only=True,
            revoke_fn=lambda _tok: self.fail("should not revoke"),
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        )
        self.assertEqual(out2, "local_only")
        self.assertFalse(q_rt.exists())

        # Execute ambiguous_registration (holds lock and removes cleanly)
        out3 = registration.execute_cleanup_target(
            kinds["ambiguous_registration"], local_only=False,
            revoke_fn=lambda _tok: self.fail("should not revoke"),
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        )
        self.assertEqual(out3, "no_token")
        self.assertFalse(amb_dir.exists())

        # TOCTOU: inode swap between scan and execute is refused
        toctou_gen = "f" * 32
        toctou_dir = state / "profiles" / toctou_gen
        toctou_dir.mkdir(mode=0o700)
        scan2 = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        target_t = [t for t in scan2.targets if t.name == toctou_gen][0]
        old_ino = toctou_dir.stat().st_ino
        swap_dir = state / "profiles" / f".swap-{toctou_gen}"
        swap_dir.mkdir(mode=0o700)
        toctou_dir.rmdir()
        swap_dir.rename(toctou_dir)
        self.assertNotEqual(toctou_dir.stat().st_ino, old_ino)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "changed during confirmation"):
            registration.execute_cleanup_target(
                target_t, local_only=True, revoke_fn=lambda _t: "no_token",
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            )

    def test_revocation_and_cleanup_edge_branches(self):
        state = self.home / ".local/state/oc-sandbox/google"
        journal = registration.RegistrationJournal("edge")
        enrolled = journal.begin(BUILD)
        prof = state / "profiles" / enrolled.generation

        # _read_pinned_token_from_profile_fd / _read_profile_dir_token error edges
        pfd = os.open(state / "profiles", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, pfd)
        self.assertIsNone(registration._read_profile_dir_token(pfd, "f" * 32, None))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "identity mismatch"):
            registration._read_profile_dir_token(pfd, enrolled.generation, registration.FileIdentity(0, 0))
        with patch.object(registration, "_verify_private_dir_fd", side_effect=OSError("boom")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._read_profile_dir_token(pfd, enrolled.generation, None)
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._read_pinned_token_from_profile_fd(pfd)
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._read_runtime_dir_token(pfd)

        # _read_pinned_token_from_acp_fd read OSError
        acp_dir = prof / "antigravity-acp"
        acp_dir.mkdir(mode=0o700, exist_ok=True)
        tok = self._write_token(prof, self._cred_bytes("1//edge-tok"))
        acp_fd = os.open(acp_dir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, acp_fd)
        with patch.object(os, "fstat", side_effect=OSError("io")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._read_pinned_token_from_acp_fd(acp_fd)

        # _read_runtime_target_token / _probe_runtime_target_variants edge cases
        missing_rt = registration.RuntimeTarget(self.home / "no-such-rt", "oc-g-" + "0" * 24, 1, 2, os.geteuid())
        self.assertIsNone(registration._read_runtime_target_token(missing_rt))
        with patch.object(os, "open", side_effect=OSError("perm")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._read_runtime_target_token(missing_rt)
        self.rt_parent.chmod(0o755)
        try:
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "not private"):
                registration._read_runtime_target_token(
                    registration.RuntimeTarget(self.rt_parent, "oc-g-" + "0" * 24, 1, 2, os.geteuid())
                )
        finally:
            self.rt_parent.chmod(0o700)

        rt_leaf = "oc-g-" + "9" * 24
        rt_dir = self.rt_parent / rt_leaf
        rt_dir.mkdir(mode=0o700)
        rt_st = rt_dir.lstat()
        bad_rt_target = registration.RuntimeTarget(self.rt_parent, rt_leaf, 0, 0, os.geteuid())
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "identity mismatch"):
            registration._read_runtime_target_token(bad_rt_target)
        # Live runtime has no token -> falls through to empty quarantined runtime -> None
        q_empty = self.rt_parent / f".{rt_leaf}-retire"
        q_empty.mkdir(mode=0o700)
        good_rt_target = registration.RuntimeTarget(self.rt_parent, rt_leaf, rt_st.st_dev, rt_st.st_ino, os.geteuid())
        self.assertIsNone(registration._read_runtime_target_token(good_rt_target))
        # Quarantined runtime identity mismatch
        (q_empty / "runtime").mkdir(mode=0o700)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "quarantined runtime identity mismatch"):
            registration._read_runtime_target_token(good_rt_target)
        (q_empty / "runtime").rmdir()
        q_empty.rmdir()
        rt_dir.rmdir()

        # label_has_token_on_disk subject-key fallback (1 key -> True, 0 keys -> False, missing profiles -> False)
        rec_file = state / "registrations" / "edge" / "registration.json"
        rec_file.unlink()
        self.assertTrue(registration.label_has_token_on_disk("edge"))
        (state / "registrations" / "edge" / f"subject-{enrolled.generation}.key").unlink()
        self.assertFalse(registration.label_has_token_on_disk("edge"))

        # Revocation storage OSError edges (read, replace fail + unlink fail, snapshot error)
        key = "c" * 64
        with patch.object(registration, "_open_revoked_root", side_effect=OSError("io")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.read_account_revocation(key)
        registration.record_account_revocation(key, state="attempted", trigger_label="edge")
        self.assertIsNone(registration.read_account_revocation("d" * 64))
        with patch.object(os, "fstat", side_effect=OSError("io")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.read_account_revocation(key)
        with patch.object(os, "replace", side_effect=OSError("disk full")), \
                patch.object(os, "unlink", side_effect=OSError("unlink fail")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.record_account_revocation(key, state="revoked", trigger_label="edge")
        with patch.object(registration.RegistrationJournal, "list_labels", side_effect=OSError("io")):
            self.assertEqual(registration._snapshot_account_generations(key), ())
        with (
            patch.object(registration.RegistrationJournal, "list_labels", return_value=registration.LabelInventory(("edge",), (), ())),
            patch.object(registration.RegistrationJournal, "status", side_effect=registration.RegistrationBusy("busy")),
        ):
            self.assertEqual(registration._snapshot_account_generations(key), ())

        # Cleanup scan + execution edge branches
        # 1. Busy registration + unsafe registration + resumable corrupt disconnect + ambiguous with unsafe subdir + active unit
        busy_j = registration.RegistrationJournal("busylbl")
        busy_enr = busy_j.begin(BUILD)
        bad_reg = state / "registrations" / "BAD_NAME"
        bad_reg.mkdir(mode=0o700)
        res_dir = state / "registrations" / ".disconnect-resbad"
        res_dir.mkdir(mode=0o700)
        (res_dir / "registration.json").write_text("{corrupt", encoding="ascii")
        (res_dir / "registration.json").chmod(0o600)
        amb_sub = state / "registrations" / "ambsub"
        amb_sub.mkdir(mode=0o700)
        (amb_sub / "registration.lock").write_bytes(b"R")
        (amb_sub / "registration.lock").chmod(0o600)
        (amb_sub / "registration.json").write_text("{corrupt", encoding="ascii")
        (amb_sub / "registration.json").chmod(0o600)
        (amb_sub / "subdir").mkdir(mode=0o700)
        amb_unit = state / "registrations" / "ambunit"
        amb_unit.mkdir(mode=0o700)
        (amb_unit / "registration.lock").write_bytes(b"R")
        (amb_unit / "registration.lock").chmod(0o600)
        (amb_unit / "registration.json").write_text("{corrupt", encoding="ascii")
        (amb_unit / "registration.json").chmod(0o600)
        (amb_unit / "enrollment-native-launch.json").write_text(
            json.dumps({"unit": f"oc-google-acp-{'1' * 24}.service"}), encoding="ascii"
        )
        (amb_unit / "enrollment-native-launch.json").chmod(0o600)
        amb_nolock = state / "registrations" / "ambnolock"
        amb_nolock.mkdir(mode=0o700)
        (amb_nolock / "stray.txt").write_text("x", encoding="ascii")
        (amb_nolock / "stray.txt").chmod(0o600)

        # Runtime leftovers: non-matching ignored, unsafe runtime file, .disconnect-runtime-*, live oc-g-* with token, empty retire
        (self.rt_parent / "unrelated").mkdir(mode=0o700)
        unsafe_rt = self.rt_parent / ("oc-g-" + "5" * 24)
        unsafe_rt.write_text("not-a-dir", encoding="ascii")
        unsafe_rt.chmod(0o600)
        moved_rt = self.rt_parent / (".disconnect-runtime-" + "6" * 24)
        moved_rt.mkdir(mode=0o700)
        live_rt = self.rt_parent / ("oc-g-" + "7" * 24)
        live_rt.mkdir(mode=0o700)
        (live_rt / "profile").mkdir(mode=0o700)
        self._write_token(live_rt / "profile", self._cred_bytes("1//live-clean-tok"))
        q_tok_rt = self.rt_parent / f".oc-g-{'8' * 24}-retire"
        q_tok_rt.mkdir(mode=0o700)
        (q_tok_rt / "runtime").mkdir(mode=0o700)
        (q_tok_rt / "runtime" / "profile").mkdir(mode=0o700)
        self._write_token(q_tok_rt / "runtime" / "profile", self._cred_bytes("1//q-clean-tok"))
        q_bare_rt = self.rt_parent / f".oc-g-{'4' * 24}-retire"
        q_bare_rt.mkdir(mode=0o700)

        # Hold lock on busylbl so scan sees it busy
        with busy_j.enrollment_profile(busy_enr):
            scan_busy = registration.scan_cleanup_targets(
                check_unit_inactive=lambda _u: (_ for _ in ()).throw(registration.RegistrationUnavailable("active")),
                runtime_parent=self.rt_parent,
            )
            self.assertIn("busylbl", scan_busy.busy_labels)
            self.assertTrue(scan_busy.refusals)
            # _verify_cleanup_not_raced raises RegistrationBusy when any label is busy
            target_live = registration.CleanupTarget(
                "runtime_leftover", live_rt.name, live_rt, 1.0,
                registration.FileIdentity.of(live_rt.lstat()), True, None, self.rt_parent,
            )
            with self.assertRaises(registration.RegistrationBusy):
                registration.execute_cleanup_target(
                    target_live, local_only=True, revoke_fn=lambda _t: "local_only",
                    check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                )

        # Now busylbl is idle -> P2-2: BAD_NAME / ambnolock / resbad have unknown refs so NO profiles or runtimes are offered!
        scan_blocked = registration.scan_cleanup_targets(
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        )
        self.assertTrue(scan_blocked.unknown_ref_sources)
        self.assertFalse(any(t.kind in ("orphan_profile", "runtime_leftover") for t in scan_blocked.targets))
        # Also verify _verify_cleanup_not_raced blocks when unknown_ref_sources is non-empty
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "registration references are unknown"):
            registration._verify_cleanup_not_raced(
                registration.CleanupTarget(
                    "runtime_leftover", live_rt.name, live_rt, 1.0,
                    registration.FileIdentity.of(live_rt.lstat()), True, None, self.rt_parent,
                ),
                check_unit_inactive=lambda _u: None,
                runtime_parent=self.rt_parent,
            )

        # Clean up the synthetic broken registrations so runtimes can be cleanly scanned and executed
        import shutil
        for d in (bad_reg, res_dir, amb_sub, amb_unit, amb_nolock, state / "registrations" / "edge"):
            shutil.rmtree(d)

        scan_idle = registration.scan_cleanup_targets(
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        )
        self.assertEqual(scan_idle.unknown_ref_sources, ())
        by_name = {t.name: t for t in scan_idle.targets}
        rev_list: list[bytes] = []
        self.assertEqual(
            registration.execute_cleanup_target(
                by_name[live_rt.name], local_only=False,
                revoke_fn=lambda t: (rev_list.append(t.form_body()), "accepted")[1],
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            ),
            "accepted",
        )
        self.assertEqual(
            registration.execute_cleanup_target(
                by_name[q_tok_rt.name], local_only=False,
                revoke_fn=lambda t: (rev_list.append(t.form_body()), "invalid_token")[1],
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            ),
            "invalid_token",
        )
        self.assertEqual(
            registration.execute_cleanup_target(
                by_name[q_bare_rt.name], local_only=False,
                revoke_fn=lambda _t: self.fail("no token"),
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            ),
            "no_token",
        )
        self.assertEqual(
            registration.execute_cleanup_target(
                by_name[moved_rt.name], local_only=False,
                revoke_fn=lambda _t: self.fail("no token"),
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            ),
            "no_token",
        )
        self.assertEqual(rev_list, [b"token=1%2F%2Flive-clean-tok", b"token=1%2F%2Fq-clean-tok"])

        # Non-private rt_parent refusal during scan and execute
        self.rt_parent.chmod(0o755)
        try:
            s_bad_rt = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
            self.assertTrue(any("not private" in r.reason for r in s_bad_rt.refusals))
        finally:
            self.rt_parent.chmod(0o700)

        # Missing rt_parent returns cleanly
        s_no_rt = registration.scan_cleanup_targets(
            check_unit_inactive=lambda _u: None, runtime_parent=self.home / "absent-rt",
        )
        self.assertIsNotNone(s_no_rt)

    def test_revocation_and_cleanup_remaining_branches(self):
        state = self.home / ".local/state/oc-sandbox/google"
        state.mkdir(mode=0o700, parents=True)
        state.chmod(0o700)

        # scan_cleanup_targets when registrations/ and profiles/ are absent, plus _state_root OSError
        s_empty = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        self.assertEqual(s_empty.targets, ())
        with patch.object(registration, "_state_root", side_effect=OSError("io")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)

        # _DisconnectPlan.read_pinned_refresh_token when generation is None and runtime_targets has no-token entry
        rt_empty = self.rt_parent / ("oc-g-" + "a" * 24)
        rt_empty.mkdir(mode=0o700)
        rt_st = rt_empty.lstat()
        rt_target = registration.RuntimeTarget(self.rt_parent, rt_empty.name, rt_st.st_dev, rt_st.st_ino, os.geteuid())
        stub_dir = state / "registrations" / "empty-stub"
        stub_dir.mkdir(mode=0o700, parents=True)
        (state / "registrations").chmod(0o700)
        stub_dir.chmod(0o700)
        plan = registration._DisconnectPlan(
            label="empty-stub",
            summary=None,
            registrations=registration._Directory(state / "registrations", 0),
            profiles=None,
            generation=None,
            expected_profile_id=None,
            runtime_targets=(rt_target,),
        )
        self.assertIsNone(plan.read_pinned_refresh_token())

        # label_has_token_on_disk when profiles/ missing
        j = registration.RegistrationJournal("noprofdir")
        enr = j.begin(BUILD)
        (state / "profiles" / enr.generation).rmdir()
        self.assertFalse(registration.label_has_token_on_disk("noprofdir"))

        # _snapshot_account_generations matching & non-matching account_hold_key (with exclude_label)
        key = "e" * 64
        with (
            patch.object(registration.RegistrationJournal, "list_labels", return_value=registration.LabelInventory(("skip", "a", "b", "c"), (), ())),
            patch.object(
                registration.RegistrationJournal, "status",
                side_effect=[
                    registration.RegistrationStatus("a", "r1", "1" * 32, registration.Phase.COLD_RETIREMENT_OBSERVED, BUILD, key),
                    registration.RegistrationStatus("b", "r2", "2" * 32, registration.Phase.COLD_RETIREMENT_OBSERVED, BUILD, "f" * 64),
                    None,
                ],
            ),
        ):
            self.assertEqual(registration._snapshot_account_generations(key, exclude_label="skip"), ("1" * 32,))

        # read_account_revocation stream read OSError
        registration.record_account_revocation(key, state="revoked", trigger_label="a")
        with patch.object(os, "fdopen", side_effect=OSError("read err")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.read_account_revocation(key)

        # _inspect_token_summary corrupt token -> (True, reason, False)
        self.assertEqual(
            registration._inspect_token_summary(lambda: (_ for _ in ()).throw(registration.RegistrationUnavailable("bad"))),
            (True, "corrupt or unsafe acp_token.json", False),
        )

        # _record_refs_from_entries: valid custody receipt (ref_rts.add) AND invalid receipt (except RegistrationUnavailable)
        reg_dir = state / "registrations" / "noprofdir"
        (reg_dir / "enrollment-native-launch.json").write_text(
            json.dumps({"root": str(rt_empty), "device": rt_st.st_dev, "inode": rt_st.st_ino, "uid": os.geteuid()}),
            encoding="ascii",
        )
        (reg_dir / "enrollment-native-launch.json").chmod(0o600)
        s_ref = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        self.assertIn(rt_empty.name, s_ref.referenced_runtimes)
        (reg_dir / "enrollment-native-launch.json").write_text("{bad", encoding="ascii")
        s_bad_rcpt = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        self.assertNotIn(rt_empty.name, s_bad_rcpt.referenced_runtimes)

        # _check_ambiguous_dir_entries os.stat OSError
        rfd = os.open(reg_dir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, rfd)
        with patch.object(os, "stat", side_effect=OSError("stat err")):
            self.assertIn("unreadable entry", registration._check_ambiguous_dir_entries(registration._Directory(reg_dir, rfd), ["x"]))

        # _scan_cleanup_runtimes OSError opening rt_parent
        refusals: list[registration.CleanupRefusal] = []
        with patch.object(os, "open", side_effect=OSError("perm")):
            registration._scan_cleanup_runtimes(self.rt_parent, set(), time.time(), [], refusals)
        self.assertEqual(len(refusals), 1)

        # _verify_cleanup_not_raced: profile becomes referenced, runtime becomes referenced
        prof_t = registration.CleanupTarget(
            "orphan_profile", enr.generation, state / "profiles" / enr.generation, 1.0,
            registration.FileIdentity(1, 1), False, None, state / "profiles",
        )
        with patch.object(
            registration, "scan_cleanup_targets",
            return_value=registration.CleanupScan((), (), (), frozenset({enr.generation}), frozenset({rt_empty.name})),
        ):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "profile became referenced"):
                registration._verify_cleanup_not_raced(prof_t, check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
            rt_t = registration.CleanupTarget(
                "runtime_leftover", rt_empty.name, rt_empty, 1.0,
                registration.FileIdentity(rt_st.st_dev, rt_st.st_ino), False, None, self.rt_parent,
            )
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "runtime directory became referenced"):
                registration._verify_cleanup_not_raced(rt_t, check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)

        # _cleanup_remove_ambiguous_reg post-confirm race edges (identity changed, unsafe entry, active unit)
        amb = state / "registrations" / "amb-race"
        amb.mkdir(mode=0o700)
        (amb / "registration.lock").write_bytes(b"R")
        (amb / "registration.lock").chmod(0o600)
        (amb / "registration.json").write_text("{bad", encoding="ascii")
        (amb / "registration.json").chmod(0o600)
        (amb / "enrollment-native-launch.json").write_text(
            json.dumps({"unit": f"oc-google-acp-{'2' * 24}.service"}), encoding="ascii"
        )
        (amb / "enrollment-native-launch.json").chmod(0o600)
        amb_id = registration.FileIdentity.of(amb.lstat())
        amb_t_wrong_id = registration.CleanupTarget(
            "ambiguous_registration", "amb-race", amb, 1.0, registration.FileIdentity(0, 0), False, None, state / "registrations",
        )
        amb_t = registration.CleanupTarget(
            "ambiguous_registration", "amb-race", amb, 1.0, amb_id, False, None, state / "registrations",
        )
        with patch.object(registration, "_verify_cleanup_not_raced"):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "changed during confirmation"):
                registration.execute_cleanup_target(
                    amb_t_wrong_id, local_only=True, revoke_fn=lambda _t: "no_token",
                    check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                )
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "active unit"):
                registration.execute_cleanup_target(
                    amb_t, local_only=True, revoke_fn=lambda _t: "no_token",
                    check_unit_inactive=lambda _u: (_ for _ in ()).throw(registration.RegistrationUnavailable("active unit")),
                    runtime_parent=self.rt_parent,
                )
            (amb / "sneaky-dir").mkdir(mode=0o700)
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "unsafe or unexpected entry"):
                registration.execute_cleanup_target(
                    amb_t, local_only=True, revoke_fn=lambda _t: "no_token",
                    check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                )
            (amb / "sneaky-dir").rmdir()

            # execute_cleanup_target missing profiles / registrations / non-private rt_parent
            self.rt_parent.chmod(0o755)
            try:
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "not private"):
                    registration.execute_cleanup_target(
                        rt_t, local_only=True, revoke_fn=lambda _t: "no_token",
                        check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                    )
            finally:
                self.rt_parent.chmod(0o700)
            with patch.object(registration, "_open_optional_private_dir", return_value=None):
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "profiles directory is unavailable"):
                    registration.execute_cleanup_target(
                        prof_t, local_only=True, revoke_fn=lambda _t: "no_token",
                        check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                    )
                with self.assertRaisesRegex(registration.RegistrationUnavailable, "registrations directory is unavailable"):
                    registration.execute_cleanup_target(
                        amb_t, local_only=True, revoke_fn=lambda _t: "no_token",
                        check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                    )

    def test_pr1d_r2_session_lock_dedup_unknown_ref_gate_and_marker_restore(self):
        state = self.home / ".local/state/oc-sandbox/google"
        j = registration.RegistrationJournal("work")
        enr = j.begin(BUILD)
        prof = state / "profiles" / enr.generation
        self._write_token(prof, self._cred_bytes("1//active-work-token"))

        # P2-1A: Running session holds session.lock -> cleanup refuses with "in use by a running oc-sandbox"
        live_sess = self.rt_parent / ("oc-g-" + "a" * 24)
        live_sess.mkdir(mode=0o700)
        lock_fd = registration.acquire_session_runtime_lock(
            live_sess, label="work", generation=enr.generation, account_hold_key="a" * 64,
        )
        try:
            sess_tok = live_sess / "acp_token.json"
            sess_tok.write_bytes(self._cred_bytes("1//active-work-token"))
            sess_tok.chmod(0o400)
            self.assertTrue(registration.is_runtime_dir_in_use(self.rt_parent, live_sess.name))
            self.assertFalse(registration.is_runtime_dir_in_use(self.rt_parent, "not-a-runtime"))
            self.assertFalse(registration.is_runtime_dir_in_use(self.home / "no-dir", live_sess.name))
            self.assertTrue(registration.active_session_for_disconnect(
                self.rt_parent, generation=enr.generation, account_hold_key=None,
            ))
            self.assertTrue(registration.active_session_for_disconnect(
                self.rt_parent, generation=None, account_hold_key="a" * 64,
            ))
            self.assertFalse(registration.active_session_for_disconnect(
                self.rt_parent, generation="0" * 32, account_hold_key="b" * 64,
            ))
            scan_live = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
            self.assertEqual([t for t in scan_live.targets if t.name == live_sess.name], [])
            self.assertTrue(any(r.path == live_sess and "in use by a running oc-sandbox" in r.reason for r in scan_live.refusals))

            # Direct execute_cleanup_target against a locked session raises RegistrationBusy
            stale_t = registration.CleanupTarget(
                "runtime_leftover", live_sess.name, live_sess, 1.0,
                registration.FileIdentity.of(live_sess.lstat()), True, None, self.rt_parent,
            )
            with self.assertRaisesRegex(registration.RegistrationBusy, "in use by a running oc-sandbox"):
                registration.execute_cleanup_target(
                    stale_t, local_only=False, revoke_fn=lambda _t: self.fail("should not revoke"),
                    check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                )
        finally:
            os.close(lock_fd)

        # P2-1B: Crashed session (unlocked session.lock) whose 0400 acp_token.json matches active registered profile
        # -> detected as has_token=True, matches_registered_profile=True, removed WITHOUT revoking at Google!
        self.assertFalse(registration.is_runtime_dir_in_use(self.rt_parent, live_sess.name))
        scan_crashed = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        crashed_t = [t for t in scan_crashed.targets if t.name == live_sess.name][0]
        self.assertTrue(crashed_t.has_token)
        self.assertTrue(crashed_t.matches_registered_profile)
        out_copy = registration.execute_cleanup_target(
            crashed_t, local_only=False, revoke_fn=lambda _t: self.fail("must not revoke active profile token"),
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        )
        self.assertEqual(out_copy, "skipped_registered_copy")
        self.assertFalse(live_sess.exists())
        self.assertTrue((prof / "antigravity-acp" / "acp_token.json").exists())

        # P2-1C: Crashed session with an UNKNOWN 0400 token (does NOT match any registered profile) -> DOES revoke first!
        old_sess = self.rt_parent / ("oc-g-" + "b" * 24)
        old_sess.mkdir(mode=0o700)
        (old_sess / "acp_token.json").write_bytes(self._cred_bytes("1//stale-unregistered-token"))
        (old_sess / "acp_token.json").chmod(0o400)
        scan_old = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        old_t = [t for t in scan_old.targets if t.name == old_sess.name][0]
        self.assertTrue(old_t.has_token)
        self.assertFalse(old_t.matches_registered_profile)
        rev_bodies: list[bytes] = []
        out_rev = registration.execute_cleanup_target(
            old_t, local_only=False,
            revoke_fn=lambda tok: (rev_bodies.append(tok.form_body()), "accepted")[1],
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        )
        self.assertEqual(out_rev, "accepted")
        self.assertEqual(rev_bodies, [b"token=1%2F%2Fstale-unregistered-token"])
        self.assertFalse(old_sess.exists())

        # P2-2: Mode 0755 on registrations/work -> work's profile MUST NOT be offered as orphan_profile!
        work_reg = state / "registrations" / "work"
        work_reg.chmod(0o755)
        try:
            scan_0755 = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
            self.assertEqual([t for t in scan_0755.targets if t.kind in ("orphan_profile", "runtime_leftover")], [])
            self.assertTrue(any("work" in src for src in scan_0755.unknown_ref_sources))
        finally:
            work_reg.chmod(0o700)

        # P2-2: Corrupt custody receipt -> NO profiles or runtimes offered!
        rcpt = work_reg / "enrollment-native-launch.json"
        rcpt.write_text("{corrupt", encoding="ascii")
        rcpt.chmod(0o600)
        orphan_p = state / "profiles" / ("9" * 32)
        orphan_p.mkdir(mode=0o700)
        try:
            scan_rcpt = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
            self.assertEqual([t for t in scan_rcpt.targets if t.kind in ("orphan_profile", "runtime_leftover")], [])
            self.assertTrue(scan_rcpt.unknown_ref_sources)
        finally:
            rcpt.unlink()
            orphan_p.rmdir()

        # P2-3: restore_account_revocation restores None (unlinks) or exact prior state when attempt matches
        key = "f" * 64
        dummy_att = registration.AccountRevocationState("attempted", "work", 1, ())
        self.assertFalse(registration.restore_account_revocation(key, None, expected_attempt=dummy_att))  # absent no-op
        prior_att = registration.record_account_revocation(key, state="attempted", trigger_label="work", extra_generations=(enr.generation,))
        att2 = registration.record_account_revocation(key, state="attempted", trigger_label="work", extra_generations=(enr.generation,))
        self.assertTrue(registration.restore_account_revocation(key, prior_att, expected_attempt=att2))
        self.assertEqual(registration.read_account_revocation(key), prior_att)
        self.assertTrue(registration.restore_account_revocation(key, None, expected_attempt=prior_att))
        self.assertIsNone(registration.read_account_revocation(key))
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.restore_account_revocation("short", None, expected_attempt=dummy_att)
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.restore_account_revocation(
                key, None, expected_attempt=registration.AccountRevocationState("revoked", "work", 1, ()),
            )

        # Edge branches for restore_account_revocation, session lock probes, and token dedup
        from oc_google.oauth_exchange import RefreshTokenBuffer
        import fcntl

        self.assertFalse(
            registration.restore_account_revocation(key, None, expected_attempt=dummy_att, state_root=self.home / "no-such-root")
        )
        with patch.object(registration, "_open_revoked_root", side_effect=OSError("io")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.restore_account_revocation(key, None, expected_attempt=dummy_att)
        att3 = registration.record_account_revocation(key, state="attempted", trigger_label="work")
        self.assertFalse(registration.restore_account_revocation("e" * 64, None, expected_attempt=att3))
        with patch.object(os, "unlink", side_effect=OSError("perm")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.restore_account_revocation(key, None, expected_attempt=att3)
        with patch.object(os, "unlink", side_effect=FileNotFoundError("gone")):
            self.assertFalse(registration.restore_account_revocation(key, None, expected_attempt=att3))
        self.assertTrue(registration.restore_account_revocation(key, None, expected_attempt=att3))

        # acquire_session_runtime_lock cleanup on pwrite failure
        err_sess = self.rt_parent / ("oc-g-" + "c" * 24)
        err_sess.mkdir(mode=0o700)
        with patch.object(os, "pwrite", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                registration.acquire_session_runtime_lock(err_sess, label="work", generation=enr.generation, account_hold_key=None)
        (err_sess / "session.lock").chmod(0o644)
        efd = os.open(err_sess, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, efd)
        self.assertEqual(registration._open_session_lock_nb(efd), (None, "unsafe", None))
        (err_sess / "session.lock").chmod(0o600)
        (err_sess / "session.lock").write_bytes(b"")
        lfd, lstate, meta = registration._open_session_lock_nb(efd)
        self.assertIsNotNone(lfd)
        self.assertEqual(lstate, "acquired")
        self.assertIsNone(meta)
        os.close(lfd)
        (err_sess / "session.lock").write_bytes(b"{bad")
        lfd2, lstate2, meta2 = registration._open_session_lock_nb(efd)
        self.assertEqual(lstate2, "acquired")
        self.assertIsNone(meta2)
        os.close(lfd2)
        with patch.object(os, "fstat", side_effect=OSError("stat")):
            self.assertEqual(registration._open_session_lock_nb(efd), (None, "unsafe", None))

        # Locked session with empty/unreadable metadata -> conservative active_session_for_disconnect
        (err_sess / "session.lock").write_bytes(b"{bad")
        raw_lock = os.open(err_sess / "session.lock", os.O_RDWR)
        try:
            fcntl.flock(raw_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(
                registration.active_session_for_disconnect(self.rt_parent, generation="0" * 32, account_hold_key=None),
                registration._SESSION_IN_USE_MSG,
            )
        finally:
            os.close(raw_lock)
        # Unlocked session -> None; missing rt_parent -> None; non-private rt_parent -> fail-closed unverifiable; missing leaf -> None/False
        self.assertIsNone(registration.active_session_for_disconnect(self.rt_parent, generation="0" * 32, account_hold_key=None))
        self.assertIsNone(registration.active_session_for_disconnect(self.home / "no-rt", generation=None, account_hold_key=None))
        self.rt_parent.chmod(0o755)
        try:
            self.assertEqual(
                registration.active_session_for_disconnect(self.rt_parent, generation=None, account_hold_key=None),
                registration._SESSION_UNVERIFIABLE_MSG,
            )
            self.assertTrue(registration.is_runtime_dir_in_use(self.rt_parent, err_sess.name))
        finally:
            self.rt_parent.chmod(0o700)
        self.assertFalse(registration.is_runtime_dir_in_use(self.rt_parent, "oc-g-" + "0" * 24))
        rt_pfd = os.open(self.rt_parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, rt_pfd)
        self.assertIsNone(registration._session_lock_issue_for_disconnect(rt_pfd, "oc-g-" + "0" * 24, None, None))
        self.assertEqual(
            registration._runtime_entry_lock_refusal(rt_pfd, "oc-g-" + "0" * 24),
            registration._SESSION_UNVERIFIABLE_MSG,
        )

        # _token_matches_any_registered_profile & _label_profile_matches_token fail-closed "unknown" branches
        cand = RefreshTokenBuffer(b"1//cand-tok")
        try:
            with patch.object(registration, "_state_root", side_effect=OSError("io")):
                self.assertEqual(registration._token_matches_any_registered_profile(cand)[0], "unknown")
            with patch.object(registration, "_state_root", side_effect=FileNotFoundError("none")):
                self.assertEqual(registration._token_matches_any_registered_profile(cand), ("no_match", ()))
            with patch.object(registration, "_open_optional_private_dir", return_value=None):
                self.assertEqual(registration._token_matches_any_registered_profile(cand), ("no_match", ()))
            with patch.object(registration, "_open_optional_private_dir", side_effect=registration.RegistrationUnavailable("bad")):
                self.assertEqual(registration._token_matches_any_registered_profile(cand)[0], "unknown")
            # Corrupt profile token under work -> returns "unknown" naming work
            (prof / "antigravity-acp" / "acp_token.json").write_bytes(b"{corrupt")
            self.assertEqual(registration._token_matches_any_registered_profile(cand), ("unknown", ("work",)))
            with patch.object(registration, "_child", side_effect=OSError("io")):
                self.assertEqual(
                    registration._label_profile_matches_token(
                        registration._Directory(state / "registrations", 0),
                        registration._Directory(state / "profiles", 0),
                        "work",
                        cand,
                    ),
                    "unknown",
                )
        finally:
            cand.clear()

    def test_pr1d_r3_fail_closed_dedup_locks_toctou_and_anchor_parent(self):
        """PR 1d r3 fail-before-fix regressions for all r2/Security P2+P3 findings."""
        import fcntl
        import threading
        from oc_google.oauth_exchange import RefreshTokenBuffer

        # 1. P2-1(a): Unreadable active registered profile (antigravity-acp mode 0755) -> unknown -> NO revoke, NO delete; --local-only works
        enr = registration.RegistrationJournal("work").begin(BUILD)
        state = self.home / ".local/state/oc-sandbox/google"
        prof = state / "profiles" / enr.generation
        prof.mkdir(mode=0o700, exist_ok=True)
        tok_path = self._write_token(prof, self._cred_bytes("1//shared-r3-tok"))
        crashed = self.rt_parent / ("oc-g-" + "1" * 24)
        crashed.mkdir(mode=0o700)
        c_tok = crashed / "acp_token.json"
        c_tok.write_bytes(self._cred_bytes("1//shared-r3-tok"))
        c_tok.chmod(0o400)
        (prof / "antigravity-acp").chmod(0o755)
        try:
            scan_u = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
            target_u = [t for t in scan_u.targets if t.name == crashed.name][0]
            self.assertFalse(target_u.matches_registered_profile)
            self.assertIsNotNone(target_u.token_error)
            self.assertIn("work", target_u.token_error)
            revoked: list[bytes] = []
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "work"):
                registration.execute_cleanup_target(
                    target_u, local_only=False,
                    revoke_fn=lambda tok: (revoked.append(tok.form_body()), "accepted")[1],
                    check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                )
            self.assertEqual(revoked, [])
            self.assertTrue(crashed.exists())
            # Also direct call with token_error cleared still hits _check_runtime_match_promise unknown refusal
            forced = registration.CleanupTarget(
                target_u.kind, target_u.name, target_u.path, target_u.age_seconds, target_u.identity,
                True, None, target_u.parent_path, matches_registered_profile=False,
            )
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "work"):
                registration.execute_cleanup_target(
                    forced, local_only=False,
                    revoke_fn=lambda tok: (revoked.append(tok.form_body()), "accepted")[1],
                    check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                )
            self.assertEqual(revoked, [])
            self.assertTrue(crashed.exists())
            # --local-only stays possible
            self.assertEqual(
                registration.execute_cleanup_target(
                    target_u, local_only=True,
                    revoke_fn=lambda _tok: self.fail("must not revoke"),
                    check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
                ),
                "local_only",
            )
            self.assertFalse(crashed.exists())
        finally:
            (prof / "antigravity-acp").chmod(0o700)

        # 2. P2-1(b): Prompt-promise preservation in BOTH directions + token-appeared-after-scan
        crashed2 = self.rt_parent / ("oc-g-" + "2" * 24)
        crashed2.mkdir(mode=0o700)
        (crashed2 / "acp_token.json").write_bytes(self._cred_bytes("1//shared-r3-tok"))
        (crashed2 / "acp_token.json").chmod(0o400)
        s_match = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        t_match = [t for t in s_match.targets if t.name == crashed2.name][0]
        self.assertTrue(t_match.matches_registered_profile)
        tok_path.unlink()
        revoked2: list[bytes] = []
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "promised not to be revoked"):
            registration.execute_cleanup_target(
                t_match, local_only=False,
                revoke_fn=lambda tok: (revoked2.append(tok.form_body()), "accepted")[1],
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            )
        self.assertEqual(revoked2, [])
        self.assertTrue(crashed2.exists())

        # Reverse direction: scanned as "will revoke" (matches_registered_profile=False), then active profile matches before execute
        s_nomatch = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        t_nomatch = [t for t in s_nomatch.targets if t.name == crashed2.name][0]
        self.assertFalse(t_nomatch.matches_registered_profile)
        tok_path = self._write_token(prof, self._cred_bytes("1//shared-r3-tok"))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "now matches an active registered profile"):
            registration.execute_cleanup_target(
                t_nomatch, local_only=False,
                revoke_fn=lambda tok: (revoked2.append(tok.form_body()), "accepted")[1],
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            )
        self.assertEqual(revoked2, [])
        self.assertTrue(crashed2.exists())
        (crashed2 / "acp_token.json").unlink()
        crashed2.rmdir()

        # Token appearing after scan (has_token=False -> token present at execute) refused
        gained = self.rt_parent / ("oc-g-" + "3" * 24)
        gained.mkdir(mode=0o700)
        s_gain = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        t_gain = [t for t in s_gain.targets if t.name == gained.name][0]
        self.assertFalse(t_gain.has_token)
        (gained / "acp_token.json").write_bytes(self._cred_bytes("1//brand-new"))
        (gained / "acp_token.json").chmod(0o400)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "gained a token"):
            registration.execute_cleanup_target(
                t_gain, local_only=False,
                revoke_fn=lambda _tok: self.fail("must not revoke"),
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            )
        (gained / "acp_token.json").unlink()
        gained.rmdir()

        # 3. Security P2-3(a): ambiguous_registration repaired to valid live registration on same inode during confirm -> refused
        repaired_enr = registration.RegistrationJournal("repaired").begin(BUILD)
        amb_dir = state / "registrations" / "repaired"
        orig_rec = (amb_dir / "registration.json").read_bytes()
        (amb_dir / "registration.json").write_bytes(b"{corrupt")
        extra_sk = amb_dir / f"subject-{'b' * 32}.key"
        extra_sk.write_bytes(b"k" * 32)
        extra_sk.chmod(0o600)
        s_amb = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        t_amb = [t for t in s_amb.targets if t.kind == "ambiguous_registration" and t.name == "repaired"][0]
        # Repair on SAME directory inode!
        extra_sk.unlink()
        (amb_dir / "registration.json").write_bytes(orig_rec)
        (amb_dir / "registration.json").chmod(0o600)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "became valid during confirmation"):
            registration.execute_cleanup_target(
                t_amb, local_only=False,
                revoke_fn=lambda _tok: self.fail("no token"),
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            )
        self.assertTrue(amb_dir.exists())
        with registration.RegistrationJournal("repaired").prepare_disconnect(
            check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
        ) as rep_plan:
            rep_plan.execute()
        del repaired_enr

        # 4. Security P2-3(b): orphan_profile swapped during revoke_fn -> refuses removal on fresh inode!
        swap_gen = "d" * 32
        swap_prof = state / "profiles" / swap_gen
        swap_prof.mkdir(mode=0o700)
        self._write_token(swap_prof, self._cred_bytes("1//swap-tok"))
        s_swap = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        t_swap = [t for t in s_swap.targets if t.name == swap_gen][0]
        moved_aside = state / "profiles" / "moved-aside"

        def _swap_during_revoke(_tok):
            swap_prof.rename(moved_aside)
            swap_prof.mkdir(mode=0o700)
            (swap_prof / "fresh-marker").write_text("keep-me")
            return "accepted"

        with self.assertRaisesRegex(registration.RegistrationUnavailable, "changed during confirmation"):
            registration.execute_cleanup_target(
                t_swap, local_only=False, revoke_fn=_swap_during_revoke,
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            )
        self.assertTrue((swap_prof / "fresh-marker").exists())
        (swap_prof / "fresh-marker").unlink()
        swap_prof.rmdir()
        pfd = os.open(state / "profiles", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, pfd)
        registration._rmtree_dir_fd(pfd, "moved-aside")

        # Also cover missing name during _verify_target_name_identity
        with self.assertRaises(registration.RegistrationUnavailable):
            registration._verify_target_name_identity(pfd, "does-not-exist", t_swap.identity)

        # 5. Security P2-5 + P3-2: cleared_generations reset on new revocation, per-account flock serializes concurrent RMW, conditional restore preserves newer "revoked"
        key_r3 = "9" * 64
        gen_sib = "8" * 32
        rev1 = registration.record_account_revocation(key_r3, state="revoked", trigger_label="work", extra_generations=("7" * 32,))
        registration.mark_generation_fresh(key_r3, gen_sib)
        self.assertIsNone(registration.is_registration_revoked(key_r3, gen_sib, rev1.revoked_at_ns - 1))
        # Revocation #2 resets cleared_generations so gen_sib (predating rev2) is NOW revoked even if skipped from snapshot!
        rev2 = registration.record_account_revocation(key_r3, state="revoked", trigger_label="work")
        self.assertEqual(rev2.cleared_generations, ())
        self.assertIsNotNone(registration.is_registration_revoked(key_r3, gen_sib, rev2.revoked_at_ns - 1))
        self.assertGreater(rev2.revoked_at_ns, rev1.revoked_at_ns)

        # Conditional restore refuses to clobber a newer concurrent "revoked" write!
        att_a = registration.record_account_revocation(key_r3, state="attempted", trigger_label="work")
        rev_b = registration.record_account_revocation(key_r3, state="revoked", trigger_label="work")
        self.assertFalse(registration.restore_account_revocation(key_r3, None, expected_attempt=att_a))
        self.assertEqual(registration.read_account_revocation(key_r3), rev_b)

        # Real flock serialization on <key>.lock: thread holding lock blocks mark_generation_fresh until release
        lock_file = state / "revoked-accounts" / f"{key_r3}.lock"
        self.assertTrue(lock_file.exists())
        holder = os.open(lock_file, os.O_RDWR)
        fcntl.flock(holder, fcntl.LOCK_EX)
        done_evt = threading.Event()
        new_gen = "6" * 32

        def _bg_mark():
            registration.mark_generation_fresh(key_r3, new_gen)
            done_evt.set()

        th = threading.Thread(target=_bg_mark)
        th.start()
        self.assertFalse(done_evt.wait(0.08))
        os.close(holder)
        th.join(timeout=2.0)
        self.assertTrue(done_evt.is_set())
        after_mark = registration.read_account_revocation(key_r3)
        self.assertEqual(after_mark.state, "revoked")
        self.assertIn(new_gen, after_mark.cleared_generations)

        # Tampered 0644 <key>.lock fails closed
        lock_file.chmod(0o644)
        try:
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.record_account_revocation(key_r3, state="revoked", trigger_label="work")
        finally:
            lock_file.chmod(0o600)
        with patch.object(fcntl, "flock", side_effect=OSError("lockfail")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.record_account_revocation(key_r3, state="revoked", trigger_label="work")
        with patch.object(os, "open", side_effect=OSError("openfail")):
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._open_revocation_lock_fd(pfd, "x.lock")

        # 6. P3-1: Unsafe/symlinked/non-0600 session.lock fails closed in scan, execute, is_runtime_dir_in_use, disconnect
        bad_rt = self.rt_parent / ("oc-g-" + "4" * 24)
        bad_rt.mkdir(mode=0o700)
        bad_lock = bad_rt / "session.lock"
        bad_lock.write_text("{}")
        bad_lock.chmod(0o644)
        s_badlock = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent)
        self.assertEqual([t for t in s_badlock.targets if t.name == bad_rt.name], [])
        self.assertTrue(any(r.path == bad_rt and "cannot confirm" in r.reason for r in s_badlock.refusals))
        self.assertTrue(registration.is_runtime_dir_in_use(self.rt_parent, bad_rt.name))
        self.assertEqual(
            registration.active_session_for_disconnect(self.rt_parent, generation="0" * 32, account_hold_key=None),
            registration._SESSION_UNVERIFIABLE_MSG,
        )
        # Direct execute_cleanup_target against unsafe session.lock refuses
        fake_bad_t = registration.CleanupTarget(
            "runtime_leftover", bad_rt.name, bad_rt, 1.0,
            registration.FileIdentity.of(bad_rt.lstat()), False, None, self.rt_parent,
        )
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "cannot confirm"):
            registration.execute_cleanup_target(
                fake_bad_t, local_only=False, revoke_fn=lambda _t: "accepted",
                check_unit_inactive=lambda _u: None, runtime_parent=self.rt_parent,
            )
        # Symlink session.lock -> OSError (ELOOP) -> unsafe
        bad_lock.unlink()
        bad_lock.symlink_to("/etc/passwd")
        bfd = os.open(bad_rt, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, bfd)
        self.assertEqual(registration._open_session_lock_nb(bfd), (None, "unsafe", None))
        bad_lock.unlink()
        bad_rt.rmdir()

        # 7. Security P2-7: runtime_parent inside ~/opencode-sandbox OR via symlink ancestor is rejected EVERYWHERE!
        sb_rt = self.home / "opencode-sandbox" / "rt"
        sb_rt.mkdir(mode=0o700, parents=True)
        sb_rt.chmod(0o700)
        sb_leaf = sb_rt / ("oc-g-" + "5" * 24)
        sb_leaf.mkdir(mode=0o700)
        sym_anc = Path(self.temp.name) / "sym-anc"
        sym_anc.symlink_to(self.rt_parent)
        sym_rt = sym_anc / "sub"
        (self.rt_parent / "sub").mkdir(mode=0o700)
        for bad_parent in (sb_rt, sym_rt, self.rt_parent / ".." / self.rt_parent.name):
            s_bp = registration.scan_cleanup_targets(check_unit_inactive=lambda _u: None, runtime_parent=bad_parent)
            self.assertEqual([t for t in s_bp.targets if t.kind == "runtime_leftover"], [])
            self.assertTrue(any(r.path == bad_parent for r in s_bp.refusals))
            self.assertTrue(registration.is_runtime_dir_in_use(bad_parent, sb_leaf.name))
            self.assertEqual(
                registration.active_session_for_disconnect(bad_parent, generation=None, account_hold_key=None),
                registration._SESSION_UNVERIFIABLE_MSG,
            )
            rt_t = registration.RuntimeTarget(bad_parent, sb_leaf.name, 1, 1, os.geteuid())
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._read_runtime_target_token(rt_t)
            with self.assertRaises(registration.RegistrationUnavailable):
                registration._remove_runtime_target(rt_t, None)
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.acquire_session_runtime_lock(bad_parent, label="work", generation=enr.generation, account_hold_key=None)
            fake_bp_t = registration.CleanupTarget(
                "runtime_leftover", sb_leaf.name, bad_parent / sb_leaf.name, 1.0,
                registration.FileIdentity(1, 1), False, None, bad_parent,
            )
            with self.assertRaises(registration.RegistrationUnavailable):
                registration.execute_cleanup_target(
                    fake_bp_t, local_only=False, revoke_fn=lambda _t: "accepted",
                    check_unit_inactive=lambda _u: None, runtime_parent=bad_parent,
                )
        (self.rt_parent / "sub").rmdir()
        sym_anc.unlink()
        sb_leaf.rmdir()
        sb_rt.rmdir()

        # Also cover _label_profile_matches_token with missing profiles dir -> "unknown",
        # monotonic timestamp bump, missing-root mark_generation_fresh, invalid trigger_label on restore,
        # non-oc-g entry and 0755 oc-g leaf in rt_parent.
        cand_r3 = RefreshTokenBuffer(b"1//other-tok")
        try:
            self.assertEqual(
                registration._label_profile_matches_token(
                    registration._Directory(state / "registrations", 0), None, "work", cand_r3,
                ),
                "unknown",
            )
        finally:
            cand_r3.clear()
        registration.mark_generation_fresh(key_r3, "5" * 32, state_root=self.home / "no-such-root")
        with patch.object(registration.time, "time_ns", return_value=after_mark.revoked_at_ns):
            bumped = registration.record_account_revocation(key_r3, state="attempted", trigger_label="work")
        self.assertEqual(bumped.revoked_at_ns, after_mark.revoked_at_ns + 1)
        with self.assertRaises(registration.RegistrationUnavailable):
            registration.restore_account_revocation(
                key_r3, registration.AccountRevocationState("revoked", "BAD!", 1, ()), expected_attempt=bumped,
            )
        (self.rt_parent / "ignored-note").write_text("hi")
        bad_leaf = self.rt_parent / ("oc-g-" + "6" * 24)
        bad_leaf.mkdir(mode=0o755)
        try:
            self.assertTrue(registration.is_runtime_dir_in_use(self.rt_parent, bad_leaf.name))
            self.assertEqual(
                registration.active_session_for_disconnect(self.rt_parent, generation=None, account_hold_key=None),
                registration._SESSION_UNVERIFIABLE_MSG,
            )
        finally:
            bad_leaf.rmdir()
            (self.rt_parent / "ignored-note").unlink()

    def test_pr1d_r4_atomic_begin_attempt_and_lock_status(self):
        """PR 1d r4 fail-before-fix: atomic (prior, attempt) under lock + 3-state runtime_dir_lock_status."""
        key = "a" * 64
        prior0, att0 = registration.begin_account_revocation_attempt(key, trigger_label="work")
        self.assertIsNone(prior0)
        self.assertEqual(att0.state, "attempted")
        rev_b = registration.record_account_revocation(key, state="revoked", trigger_label="other")
        prior1, att1 = registration.begin_account_revocation_attempt(key, trigger_label="work")
        self.assertEqual(prior1, rev_b)
        self.assertEqual(att1.state, "attempted")
        self.assertTrue(registration.restore_account_revocation(key, prior1, expected_attempt=att1))
        self.assertEqual(registration.read_account_revocation(key), rev_b)

        rt = self.rt_parent / ("oc-g-" + "7" * 24)
        rt.mkdir(mode=0o700)
        self.assertEqual(registration.runtime_dir_lock_status(self.rt_parent, rt.name), "unused")
        fd = registration.acquire_session_runtime_lock(rt, label="work", generation="1" * 32, account_hold_key=None)
        try:
            self.assertEqual(registration.runtime_dir_lock_status(self.rt_parent, rt.name), "in_use")
        finally:
            os.close(fd)
        self.assertEqual(registration.runtime_dir_lock_status(self.rt_parent, rt.name), "unused")
        (rt / "session.lock").chmod(0o644)
        try:
            self.assertEqual(registration.runtime_dir_lock_status(self.rt_parent, rt.name), "unverifiable")
        finally:
            (rt / "session.lock").unlink()
            rt.rmdir()

    def test_account_revocation_state_behind_symlinked_home(self):
        """Symlinked home (/home -> /var/home) resolves once via real _account_home() without loosening O_NOFOLLOW."""
        from oc_google import connect
        from oc_providers import config as provider_config

        var_home_parent = Path(self.temp.name) / "var" / "home"
        real_home = var_home_parent / "user"
        real_home.mkdir(parents=True, mode=0o700)
        real_home.chmod(0o700)
        linked_home_parent = Path(self.temp.name) / "linked-home"
        os.symlink(var_home_parent, linked_home_parent)
        logical_home = linked_home_parent / "user"

        key = "c" * 64
        gen_old = "3" * 32
        gen_new = "4" * 32
        with (
            patch.object(provider_config.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=str(logical_home))),
            patch.object(registration, "_account_home", side_effect=provider_config._account_home),
            patch.object(connect, "_account_home", side_effect=provider_config._account_home),
        ):
            self.assertEqual(connect._google_state_dir(), real_home.resolve() / ".local" / "state" / "oc-sandbox" / "google")
            rev = registration.record_account_revocation(
                key, state="revoked", trigger_label="personal", extra_generations=(gen_old,),
            )
            self.assertEqual(rev.state, "revoked")
            loaded = registration.read_account_revocation(key)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.trigger_label, "personal")
            registration.mark_generation_fresh(key, gen_new)
            self.assertIsNone(registration.is_registration_revoked(key, gen_new, rev.revoked_at_ns - 1))
            marker = real_home.resolve() / ".local" / "state" / "oc-sandbox" / "google" / "revoked-accounts" / f"{key}.json"
            self.assertTrue(marker.is_file())


if __name__ == "__main__":
    unittest.main()
