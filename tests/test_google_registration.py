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


if __name__ == "__main__":
    unittest.main()
