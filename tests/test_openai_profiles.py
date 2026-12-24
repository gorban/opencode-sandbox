"""Isolated tests for the local saved OpenAI registration registry."""

import json
import os
from pathlib import Path
import pwd
from tempfile import TemporaryDirectory
import unittest
import unittest.mock
from uuid import UUID

from oc_openai import profiles as profiles_module
from oc_openai.profiles import ProfileError, Profiles, RegistryView


class ProfilesTests(unittest.TestCase):
    def setUp(self):
        home = str(Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True))
        scratch = self.enterContext(TemporaryDirectory(dir=home))
        self.root = Path(scratch) / "openai"
        self.profiles = Profiles(self.root)

    def save(self, label, client):
        candidate = self.profiles.begin(label)
        with self.profiles.publish(candidate, client):
            pass
        return self.profiles.selected()

    def test_status_is_read_only_and_one_installation_id_survives_opening_again(self):
        self.assertEqual(self.profiles.snapshot(), RegistryView((), None))
        self.assertFalse(self.root.exists())
        personal = self.save("personal", "issued-one")
        self.assertTrue(personal.host_id.startswith("urn:uuid:"))
        self.assertEqual(UUID(personal.host_id).version, 4)
        self.assertFalse(personal.directory.exists())
        self.assertEqual(personal.directory.parent, self.root / "registrations")
        self.assertNotIn("personal", str(personal.directory))

        self.profiles = Profiles(self.root)
        work = self.save("work-2", "issued-two")
        self.assertNotEqual(personal.directory, work.directory)
        self.assertEqual(personal.host_id, work.host_id)
        self.assertNotEqual(personal.epoch, work.epoch)
        self.assertEqual([profile.label for profile in self.profiles.list()], ["personal", "work-2"])
        self.assertEqual(self.profiles.selected(), work)
        with self.assertRaisesRegex(ProfileError, "profile_invalid_label"):
            self.profiles.begin("Work_2")
        for name in ("state.lock", "state.json", "foreground.lock"):
            self.assertEqual((self.root / "profiles" / name).stat().st_mode & 0o777, 0o600)

    @staticmethod
    def _enter(cm):
        with cm:
            pass

    def test_duplicate_client_and_changed_returning_client_preserve_selection(self):
        personal = self.save("personal", "issued-one")
        for label in ("other", "personal"):
            with self.subTest(label=label):
                candidate = self.profiles.begin(label)
                client = "issued-one" if label == "other" else "issued-two"
                pub = self.profiles.publish(candidate, client)
                with self.assertRaisesRegex(ProfileError, "^profile_client_conflict$"):
                    self._enter(pub)
                self.assertEqual(self.profiles.selected(), personal)
        candidate = self.profiles.begin("personal")
        self.assertEqual(candidate.profile.client_id, "issued-one")
        self.assertEqual(candidate.profile.directory, personal.directory)
        with self.profiles.publish(candidate, "issued-one"):
            pass

    def test_selection_epoch_rejects_candidate_even_after_target_return(self):
        self.save("personal", "issued-one")
        work = self.save("work", "issued-two")
        candidate = self.profiles.begin("other")
        self.profiles.select("personal", lambda *_: None)
        self.profiles.select("work", lambda *_: None)
        self.assertNotEqual(work.epoch, self.profiles.selected().epoch)
        pub = self.profiles.publish(candidate, "issued-three")
        with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
            self._enter(pub)
        self.assertEqual(self.profiles.selected().label, "work")

    def test_only_current_pending_generation_can_publish_or_be_abandoned(self):
        stale = self.profiles.begin("personal")
        current = self.profiles.begin("personal")
        self.assertEqual(stale.profile, current.profile)
        self.assertNotEqual(stale.pending_generation, current.pending_generation)
        self.profiles.abandon(stale)
        stale_pub = self.profiles.publish(stale, "issued-one")
        with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
            self._enter(stale_pub)
        with self.profiles.publish(current, "issued-one"):
            pass
        self.assertEqual(self.profiles.selected().label, "personal")
        pending = self.profiles.begin("personal")
        self.profiles.abandon(pending)
        pending_pub = self.profiles.publish(pending, "issued-one")
        with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
            self._enter(pending_pub)

    def test_abandoned_first_attempt_keeps_opaque_directory_for_local_recovery(self):
        candidate = self.profiles.begin("personal")
        self.profiles.abandon(candidate)
        self.assertEqual(self.profiles.snapshot(), RegistryView((), None, (candidate.profile,)))
        retry = self.profiles.begin("personal")
        self.assertEqual(retry.profile.directory, candidate.profile.directory)
        self.assertEqual(retry.profile.host_id, candidate.profile.host_id)
        self.assertNotEqual(retry.pending_generation, candidate.pending_generation)
        with self.profiles.publish(retry, "issued-one"):
            pass
        self.assertEqual(self.profiles.selected().client_id, "issued-one")

    def test_selection_and_publication_are_busy_but_disconnect_fences_immediately(self):
        personal = self.save("personal", "issued-one")
        other = Profiles(self.root)
        pending = other.begin("work")
        with self.profiles.foreground():
            with self.assertRaisesRegex(ProfileError, "^profile_busy$"):
                other.select("personal", lambda *_: self.fail("selection callback while busy"))
            busy_pub = other.publish(pending, "issued-two")
            with self.assertRaisesRegex(ProfileError, "^profile_busy$"):
                self._enter(busy_pub)
            retired = other.begin_disconnect(lambda profile: None)
            self.assertEqual(retired.label, personal.label)
            self.assertNotEqual(retired.epoch, personal.epoch)
            self.assertTrue(other.selected().retiring)
        self.assertTrue(other.begin_disconnect(lambda profile: None).retiring)
        stale_pub = other.publish(pending, "issued-two")
        with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
            self._enter(stale_pub)
        with self.assertRaisesRegex(ProfileError, "^profile_retiring$"):
            other.select("personal", lambda *_: self.fail("selected a retiring registration"))
        reconnected = self.save("personal", "issued-one")
        self.assertFalse(reconnected.retiring)
        self.assertEqual(reconnected.directory, personal.directory)

    def test_disconnect_invalidates_pending_first_connection(self):
        pending = self.profiles.begin("personal")
        retired = []
        self.assertIsNone(self.profiles.begin_disconnect(retired.append))
        self.assertEqual(retired, [pending.profile])
        auth_cm = self.profiles.authorize(pending)
        with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
            self._enter(auth_cm)
        pub_cm = self.profiles.publish(pending, "issued-one")
        with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
            self._enter(pub_cm)
        self.assertEqual(self.profiles.snapshot().saved, ())

    def test_reclaim_requires_exact_pending_candidate_and_local_proof(self):
        first = self.profiles.begin("empty")
        candidate = self.profiles.begin("empty")
        self.profiles.abandon(first, reclaim=lambda _: self.fail("stale attempt reached local check"))
        candidate.profile.directory.mkdir(parents=True)
        sentinel = candidate.profile.directory / "synthetic-sentinel"
        sentinel.write_text("fixture")
        self.profiles.abandon(candidate, reclaim=lambda _: True)
        self.assertEqual(self.profiles.snapshot(), RegistryView((), None))
        self.assertEqual(sentinel.read_text(), "fixture")
        self.assertNotEqual(self.profiles.begin("empty").profile.directory, candidate.profile.directory)
        uncertain = self.profiles.begin("ambiguous")
        self.profiles.abandon(uncertain, reclaim=lambda _: False)
        self.assertEqual(self.profiles.begin("ambiguous").profile.directory, uncertain.profile.directory)

    def test_at_capacity_reclamation_does_not_touch_newer_pending_attempt(self):
        previous = self.profiles.begin("attempt")
        self.profiles.abandon(previous)
        current = self.profiles.begin("attempt")
        for index in range(15):
            self.profiles.begin(f"reserved-{index}")
        with self.assertRaisesRegex(ProfileError, "^profile_limit$"):
            self.profiles.begin("next", reclaim=lambda _: self.fail("pending attempt passed to reclaim check"))
        with self.profiles.authorize(current):
            pass

    def test_failed_local_gates_preserve_previous_selection(self):
        personal = self.save("personal", "issued-one")
        work = self.save("work", "issued-two")
        self.profiles.select("personal", lambda *_: None)
        previous = self.profiles.selected()

        def refuse(old, proposed):
            self.assertEqual((old.directory, proposed.directory), (personal.directory, work.directory))
            raise RuntimeError("local precondition fixture")

        with self.assertRaisesRegex(RuntimeError, "local precondition fixture"):
            self.profiles.select("work", refuse)
        candidate = self.profiles.begin("work")
        refused_pub = self.profiles.publish(candidate, "issued-two", refuse)
        with self.assertRaisesRegex(RuntimeError, "local precondition fixture"):
            self._enter(refused_pub)

        def fail_write():
            with self.profiles.publish(candidate, "issued-two"):
                raise RuntimeError("local write fixture")

        with self.assertRaisesRegex(RuntimeError, "local write fixture"):
            fail_write()
        self.assertEqual(self.profiles.selected(), previous)

    def test_rejects_untrusted_storage_and_bounds_registration_inventory(self):
        for label in ("", "../escaped", "x" * 33, "newline\n", "ü"):
            with self.assertRaisesRegex(ProfileError, "^profile_invalid_label$"):
                self.profiles.begin(label)
        for index in range(16):
            self.profiles.begin(f"label-{index}")
        with self.assertRaisesRegex(ProfileError, "^profile_limit$"):
            self.profiles.begin("extra")
        lock = self.root / "profiles" / "foreground.lock"
        state = self.root / "profiles" / "state.json"
        lock.symlink_to(state)
        fg_cm = self.profiles.foreground()
        with self.assertRaisesRegex(ProfileError, "^profile_storage_unavailable$"):
            self._enter(fg_cm)
        state.chmod(0o644)
        with self.assertRaisesRegex(ProfileError, "^profile_storage_unavailable$"):
            self.profiles.snapshot()


    def test_registry_state_outside_its_exact_shape_is_refused(self):
        entry = {"key": "a" * 32, "client_id": "issued-one", "pending": None, "retiring": False}
        state = {
            "version": 1, "host_id": "urn:uuid:12345678-1234-4123-8123-123456789abc", "epoch": "e" * 43,
            "active": "personal", "registrations": {"personal": entry},
        }
        profiles_module._validate(state)
        second = {**entry, "key": "b" * 32, "client_id": "issued-two"}
        cases = (
            {**state, "extra": 1}, {**state, "version": True}, {**state, "version": 2},
            {**state, "host_id": "urn:uuid:12345678-1234-1123-8123-123456789abc"}, {**state, "epoch": "short"},
            {**state, "registrations": []},
            {**state, "registrations": {f"label-{index}": {**entry, "key": f"{index:032x}", "client_id": None}
                                        for index in range(17)}, "active": None},
            {**state, "registrations": {"Bad Label": entry}, "active": None},
            {**state, "registrations": {"personal": [entry]}},
            {**state, "registrations": {"personal": {**entry, "extra": 1}}},
            {**state, "registrations": {"personal": {**entry, "key": "A" * 32}}},
            {**state, "registrations": {"personal": entry, "work": {**second, "key": entry["key"]}}},
            {**state, "registrations": {"personal": {**entry, "pending": "short"}}},
            {**state, "registrations": {"personal": {**entry, "retiring": 0}}},
            {**state, "registrations": {"personal": {**entry, "client_id": "with space"}}},
            {**state, "registrations": {"personal": entry, "work": {**second, "client_id": entry["client_id"]}}},
            {**state, "registrations": {"personal": entry, "work": {**second, "client_id": None, "retiring": True}}},
            {**state, "active": "work"},
            {**state, "active": "Bad Label"},
            {**state, "registrations": {"personal": {**entry, "client_id": None}}},
        )
        for index, candidate in enumerate(cases):
            with self.subTest(case=index):
                with self.assertRaisesRegex(ProfileError, "^profile_storage_unavailable$"):
                    profiles_module._validate(candidate)

    def test_an_untrusted_foreground_lock_is_refused(self):
        self.save("personal", "issued-one")
        lock = self.root / "profiles" / "foreground.lock"
        lock.chmod(0o640)
        with self.assertRaisesRegex(ProfileError, "^profile_storage_unavailable$"):
            self._enter(self.profiles.foreground())
        lock.chmod(0o600)
        self._enter(self.profiles.foreground())

    def test_publish_select_and_disconnect_refuse_invalid_or_unknown_targets(self):
        personal = self.save("personal", "issued-one")
        candidate = self.profiles.begin("work")
        for client in ("", "with space", "x" * 513, None):
            with self.subTest(client=client):
                with self.assertRaisesRegex(ProfileError, "^profile_client_conflict$"):
                    self._enter(self.profiles.publish(candidate, client))
        callback = unittest.mock.Mock()
        for label, code in (("Bad Label", "profile_invalid_label"), ("missing", "profile_unknown"),
                            ("work", "profile_unknown")):
            with self.subTest(label=label):
                with self.assertRaisesRegex(ProfileError, f"^{code}$"):
                    self.profiles.select(label, callback)
                if label != "work":
                    with self.assertRaisesRegex(ProfileError, f"^{code}$"):
                        self.profiles.begin_disconnect(callback, label=label)
        callback.assert_not_called()
        self.assertEqual(self.profiles.selected(), personal)
        self.profiles.begin_disconnect(lambda profile: True, label="personal")
        with self.assertRaisesRegex(ProfileError, "^profile_retiring$"):
            self.profiles.select("personal", callback)
        callback.assert_not_called()

    def test_profile_and_selected_fences_refuse_every_stale_view(self):
        personal = self.save("personal", "issued-one")
        work_candidate = self.profiles.begin("work")
        cases = (
            (dict(label="personal", epoch="stale"), "profile_stale"),
            (dict(label="work", epoch=personal.epoch), "profile_retiring"),
            (dict(label="missing", epoch=personal.epoch), "profile_retiring"),
            (dict(label="personal", epoch=personal.epoch, directory=personal.directory.parent), "profile_stale"),
            (dict(label="personal", epoch=personal.epoch, client_id="issued-two"), "profile_stale"),
        )
        for options, code in cases:
            with self.subTest(options=options):
                with self.assertRaisesRegex(ProfileError, f"^{code}$"):
                    self._enter(self.profiles.profile_fence(**options))
        with self.profiles.profile_fence("personal", personal.epoch, directory=personal.directory,
                                         client_id="issued-one", require_settled=True) as fenced:
            self.assertEqual(fenced, personal)
        # A pending reconnection of a published registration is not settled.
        self.profiles.begin("personal")
        current = self.profiles.selected()
        for fence in (lambda: self.profiles.profile_fence("personal", current.epoch, require_settled=True),
                      lambda: self.profiles.selected_fence("personal", current.epoch, require_settled=True)):
            with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
                self._enter(fence())
        self._enter(self.profiles.selected_fence("personal", current.epoch))
        self.profiles.begin_disconnect(lambda profile: True, label="personal")
        with self.assertRaisesRegex(ProfileError, "^profile_stale$"):
            self._enter(self.profiles.selected_fence("personal", current.epoch))
        del work_candidate

    def test_a_retiring_selection_and_an_empty_registry_are_refused(self):
        callback = unittest.mock.Mock()
        self.assertIsNone(self.profiles.begin_disconnect(callback))
        with self.assertRaisesRegex(ProfileError, "^profile_unknown$"):
            self.profiles.begin_disconnect(callback, label="personal")
        callback.assert_not_called()
        self.assertFalse(self.root.exists())
        self.save("personal", "issued-one")
        # A bare disconnect keeps the selection but marks it retiring under a new epoch.
        self.profiles.begin_disconnect(lambda profile: True)
        epoch = json.loads((self.root / "profiles" / "state.json").read_text())["epoch"]
        with self.assertRaisesRegex(ProfileError, "^profile_retiring$"):
            self._enter(self.profiles.selected_fence("personal", epoch))


if __name__ == "__main__":
    unittest.main()
