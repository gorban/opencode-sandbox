"""Check the native launcher opens and hands over the exact private profile fd."""

import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from oc_google import native_namespace
from oc_google.native_artifacts import StagedNativeBuild
from oc_google.native_namespace import (
    NativeNamespaceError, _OPEN_REPLICA, _REPLICA_FD, prepare_cold_namespace,
    prepare_enrollment_namespace, prepare_signed_out_namespace, public_certificate,
)


class NativeNamespaceTest(unittest.TestCase):
    certificate = b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"

    def test_public_certificate_rejects_a_combined_key_bundle(self):
        with TemporaryDirectory() as temporary:
            pem = Path(temporary) / "combined.pem"
            pem.write_bytes(self.certificate + b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n")
            with self.assertRaisesRegex(NativeNamespaceError, "certificate-only PEM"):
                public_certificate(pem)

    def test_cold_mount_requires_the_pinned_profile_and_uses_bind_fd(self):
        with TemporaryDirectory() as temporary, socket.socket(socket.AF_UNIX) as listener:
            root = Path(temporary)
            native, profile = root / "native", root / "profile"
            native.mkdir(mode=0o700)
            profile.mkdir(mode=0o700)
            cert = root / "ca.pem"
            cert.touch(mode=0o600)
            cert.write_bytes(self.certificate)
            connector = root / "metadata.sock"
            listener.bind(str(connector))
            build = StagedNativeBuild(native / "agy_acp_server.par", "fixture")
            fd = os.open(profile, os.O_RDONLY | os.O_DIRECTORY)
            try:
                info = os.fstat(fd)
                source = Path(f"/proc/{os.getpid()}/fd/{fd}")
                with self.assertRaisesRegex(NativeNamespaceError, "pinned profile"):
                    prepare_cold_namespace(root, build, profile=profile, connector=connector, ca=cert,
                                           mount_source=(source, info.st_dev, info.st_ino + 1))
                (root / "etc").rename(root / "unused-etc")
                (root / "work").rename(root / "unused-work")
                launch = prepare_cold_namespace(root, build, profile=profile, connector=connector, ca=cert,
                                               mount_source=(source, info.st_dev, info.st_ino))
                position = launch.argv.index("--bind-fd")
                self.assertEqual(launch.argv[position + 1], _REPLICA_FD)
                self.assertNotIn(str(profile), launch.argv)
                self.assertNotIn(str(cert), launch.argv)
                self.assertNotIn("/usr/bin/xdg-open", launch.argv)
                self.assertNotIn("BROWSER", launch.argv)
                self.assertEqual((root / "native-public-ca.pem").read_bytes(), self.certificate)
            finally:
                os.close(fd)

    def test_browser_overlay_is_enrollment_only(self):
        with TemporaryDirectory() as temporary, socket.socket(socket.AF_UNIX) as metadata, \
                socket.socket(socket.AF_UNIX) as browser:
            root = Path(temporary)
            signed_out = root / "signed-out"
            signed_out.mkdir(mode=0o700)
            (signed_out / "native").mkdir(mode=0o700)
            launch = prepare_signed_out_namespace(
                signed_out, StagedNativeBuild(signed_out / "native/agy_acp_server.par", "fixture"),
            )
            self.assertNotIn("BROWSER", launch.argv)
            self.assertNotIn("/usr/bin/xdg-open", launch.argv)

            enrolled = root / "enrollment"
            enrolled.mkdir(mode=0o700)
            (enrolled / "native").mkdir(mode=0o700)
            profile = enrolled / "profile"
            profile.mkdir(mode=0o700)
            cert = enrolled / "ca.pem"
            cert.touch(mode=0o600)
            cert.write_bytes(self.certificate)
            connector, callback = enrolled / "metadata.sock", enrolled / "browser.sock"
            metadata.bind(str(connector))
            browser.bind(str(callback))
            launch = prepare_enrollment_namespace(
                enrolled, StagedNativeBuild(enrolled / "native/agy_acp_server.par", "fixture"),
                profile=profile, connector=connector, ca=cert, browser=callback, mount_source=None,
            )
            overlay = launch.argv.index("/usr/bin/xdg-open")
            self.assertEqual(launch.argv[overlay - 2:overlay],
                             ("--ro-bind", str(enrolled / "native/browser-offer")))
            browser_env = launch.argv.index("BROWSER")
            self.assertEqual(launch.argv[browser_env - 1:browser_env + 2],
                             ("--setenv", "BROWSER", "/run/oc-native/browser-offer"))

    def test_bootstrap_rejects_wrong_identity_or_mode_before_exec(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            info = root.stat()
            child = "import os,sys; print(os.fstat(int(sys.argv[1])).st_ino)"

            def run(inode):
                return subprocess.run([sys.executable, "-IBS", "-c", _OPEN_REPLICA, str(root), str(info.st_dev),
                                       str(inode), sys.executable, "-IBS", "-c", child, _REPLICA_FD],
                                      capture_output=True, text=True, timeout=2)

            self.assertEqual(run(info.st_ino).stdout.strip(), str(info.st_ino))
            self.assertEqual(run(info.st_ino + 1).returncode, 1)
            root.chmod(0o750)
            self.assertEqual(run(info.st_ino).returncode, 1)

    def test_all_three_namespace_variants_pin_exact_isolation_and_mounts(self):
        with TemporaryDirectory() as temporary, socket.socket(socket.AF_UNIX) as metadata, \
                socket.socket(socket.AF_UNIX) as browser:
            base = Path(temporary)
            unit = "oc-google-acp-" + "a" * 24 + ".service"

            def common_bwrap(root: Path) -> tuple[str, ...]:
                return (
                    "/usr/bin/bwrap",
                    "--unshare-all", "--unshare-user", "--disable-userns", "--cap-drop", "ALL",
                    "--new-session", "--die-with-parent", "--clearenv",
                    "--setenv", "PATH", "/usr/bin:/bin",
                    "--setenv", "LANG", "C.UTF-8",
                    "--setenv", "TMPDIR", "/tmp",
                    "--setenv", "HOME", "/run/oc-proof/home",
                    "--setenv", "GEMINI_HOME", "/run/oc-proof/gemini",
                    "--setenv", "XDG_CONFIG_HOME", "/run/oc-proof/home/config",
                    "--setenv", "XDG_CACHE_HOME", "/run/oc-proof/home/cache",
                    "--setenv", "XDG_DATA_HOME", "/run/oc-proof/home/data",
                    "--setenv", "XDG_STATE_HOME", "/run/oc-proof/home/state",
                    "--setenv", "XDG_RUNTIME_DIR", "/run/oc-proof/home/runtime",
                    "--ro-bind", "/usr", "/usr",
                    "--symlink", "usr/bin", "/bin",
                    "--symlink", "usr/lib64", "/lib64",
                    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                    "--ro-bind", str(root / "etc"), "/etc",
                    "--ro-bind", str(root / "native"), "/run/oc-native",
                    "--bind", str(root / "work"), "/run/oc-proof",
                    "--ro-bind", str(root / "etc" / "cpu-possible"), "/sys/devices/system/cpu/possible",
                )

            def systemd_prefix(launch, lifetime: str) -> tuple[str, ...]:
                return (
                    "/usr/bin/systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect",
                    f"--unit={launch.unit}", f"--description={launch.description}",
                    "--property=KillMode=control-group", f"--property=RuntimeMaxSec={lifetime}",
                    "--property=TimeoutStopSec=3s", "--property=NoNewPrivileges=yes",
                    "--property=LimitCORE=0", "--expand-environment=no", "--",
                )

            # 1. Signed-out variant
            so_root = base / "signed-out"
            so_root.mkdir(mode=0o700)
            (so_root / "native").mkdir(mode=0o700)
            so_launch = prepare_signed_out_namespace(
                so_root, StagedNativeBuild(so_root / "native" / "agy_acp_server.par", "fixture"),
            )
            self.assertEqual(
                so_launch.argv,
                systemd_prefix(so_launch, "25s")
                + common_bwrap(so_root)
                + (
                    "--chdir", "/run/oc-proof/empty", "--",
                    "/usr/bin/python3", "-IBS", "/run/oc-native/metadata-proxy.py", "signed-out",
                ),
            )

            # 2. Cold catalog variant
            cold_root = base / "cold"
            cold_root.mkdir(mode=0o700)
            (cold_root / "native").mkdir(mode=0o700)
            cold_profile = cold_root / "profile"
            cold_profile.mkdir(mode=0o700)
            cold_cert = cold_root / "ca.pem"
            cold_cert.touch(mode=0o600)
            cold_cert.write_bytes(self.certificate)
            connector = cold_root / "metadata.sock"
            metadata.bind(str(connector))
            cold_fd = os.open(cold_profile, os.O_RDONLY | os.O_DIRECTORY)
            try:
                cold_info = os.fstat(cold_fd)
                cold_source = Path(f"/proc/{os.getpid()}/fd/{cold_fd}")
                cold_launch = prepare_cold_namespace(
                    cold_root,
                    StagedNativeBuild(cold_root / "native" / "agy_acp_server.par", "fixture"),
                    profile=cold_profile,
                    mount_source=(cold_source, cold_info.st_dev, cold_info.st_ino),
                    connector=connector,
                    ca=cold_cert,
                    unit=unit,
                )
            finally:
                os.close(cold_fd)
            self.assertEqual(
                cold_launch.argv,
                systemd_prefix(cold_launch, "25s")
                + ("/usr/bin/python3", "-IBS", "-c", _OPEN_REPLICA,
                   str(cold_source), str(cold_info.st_dev), str(cold_info.st_ino))
                + common_bwrap(cold_root)
                + (
                    "--bind-fd", _REPLICA_FD, "/run/oc-proof/gemini",
                    "--ro-bind", str(connector), "/run/oc-transport/metadata.sock",
                    "--ro-bind", str(cold_root / "native-public-ca.pem"), "/run/oc-transport/metadata-ca.pem",
                    "--setenv", "SSL_CERT_FILE", "/run/oc-transport/metadata-ca.pem",
                    "--setenv", "REQUESTS_CA_BUNDLE", "/run/oc-transport/metadata-ca.pem",
                    "--setenv", "CURL_CA_BUNDLE", "/run/oc-transport/metadata-ca.pem",
                    "--chdir", "/run/oc-proof/empty", "--",
                    "/usr/bin/python3", "-IBS", "/run/oc-native/metadata-proxy.py", "cold",
                ),
            )

            # 3. Enrollment variant
            en_root = base / "enroll"
            en_root.mkdir(mode=0o700)
            (en_root / "native").mkdir(mode=0o700)
            en_profile = en_root / "profile"
            en_profile.mkdir(mode=0o700)
            en_cert = en_root / "ca.pem"
            en_cert.touch(mode=0o600)
            en_cert.write_bytes(self.certificate)
            callback = en_root / "browser.sock"
            browser.bind(str(callback))
            en_launch = prepare_enrollment_namespace(
                en_root,
                StagedNativeBuild(en_root / "native" / "agy_acp_server.par", "fixture"),
                profile=en_profile,
                mount_source=None,
                connector=connector,
                ca=en_cert,
                browser=callback,
                unit=unit,
            )
            self.assertEqual(
                en_launch.argv,
                systemd_prefix(en_launch, "196s")
                + common_bwrap(en_root)
                + (
                    "--bind", str(en_profile), "/run/oc-proof/gemini",
                    "--ro-bind", str(connector), "/run/oc-transport/metadata.sock",
                    "--ro-bind", str(en_root / "native-public-ca.pem"), "/run/oc-transport/metadata-ca.pem",
                    "--setenv", "SSL_CERT_FILE", "/run/oc-transport/metadata-ca.pem",
                    "--setenv", "REQUESTS_CA_BUNDLE", "/run/oc-transport/metadata-ca.pem",
                    "--setenv", "CURL_CA_BUNDLE", "/run/oc-transport/metadata-ca.pem",
                    "--ro-bind", str(callback), "/run/oc-transport/browser.sock",
                    "--ro-bind", str(en_root / "native" / "browser-offer"), "/usr/bin/xdg-open",
                    "--setenv", "BROWSER", "/run/oc-native/browser-offer",
                    "--chdir", "/run/oc-proof/empty", "--",
                    "/usr/bin/python3", "-IBS", "/run/oc-native/metadata-proxy.py", "enroll",
                ),
            )


class NativeNamespaceRefusalTest(unittest.TestCase):
    certificate = NativeNamespaceTest.certificate

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.root.chmod(0o700)
        (self.root / "native").mkdir(mode=0o700)
        self.build = StagedNativeBuild(self.root / "native/agy_acp_server.par", "fixture")

    def mounts(self, *, browser=False):
        profile = self.root / "profile"
        profile.mkdir(mode=0o700)
        cert = self.root / "ca.pem"
        cert.write_bytes(self.certificate)
        cert.chmod(0o600)
        connector = self.root / "metadata.sock"
        listener = self.enterContext(socket.socket(socket.AF_UNIX))
        listener.bind(str(connector))
        values = {"profile": profile, "connector": connector, "ca": cert, "mount_source": None}
        if browser:
            values["browser"] = self.root / "browser.sock"
        return values

    def test_staging_root_must_be_private_and_its_trees_new(self):
        self.root.chmod(0o750)
        with self.assertRaisesRegex(NativeNamespaceError, "Unverified"):
            prepare_signed_out_namespace(self.root, self.build)
        self.root.chmod(0o700)
        (self.root / "etc").write_bytes(b"")
        with self.assertRaisesRegex(NativeNamespaceError, "unavailable"):
            prepare_signed_out_namespace(self.root, self.build)
        with patch.object(native_namespace, "_private", return_value=False), \
                self.assertRaisesRegex(NativeNamespaceError, "not private"):
            native_namespace._new_tree(self.root / "fresh")

    def test_a_reserved_unit_name_must_have_the_fixed_shape(self):
        with self.assertRaisesRegex(NativeNamespaceError, "unit name"):
            prepare_cold_namespace(self.root, self.build, unit="other.service", **self.mounts())

    def test_signed_out_staging_refuses_an_existing_isolation_check(self):
        (self.root / "native/metadata-proxy.py").write_bytes(b"")
        with self.assertRaisesRegex(NativeNamespaceError, "isolation check"):
            prepare_signed_out_namespace(self.root, self.build)

    def test_metadata_mounts_need_real_sockets_and_a_fresh_public_certificate(self):
        mounts = self.mounts()
        (self.root / "native-public-ca.pem").write_bytes(b"")
        with self.assertRaisesRegex(NativeNamespaceError, "metadata relay"):
            prepare_cold_namespace(self.root, self.build, **mounts)

    def test_a_plain_file_is_not_a_metadata_or_callback_socket(self):
        mounts = self.mounts(browser=True)
        mounts["browser"].write_bytes(b"")
        with self.assertRaisesRegex(NativeNamespaceError, "callback mount"):
            prepare_enrollment_namespace(self.root, self.build, **mounts)
        for tree in ("etc", "work"):
            (self.root / tree).rename(self.root / f"used-{tree}")
        mounts["connector"].unlink()
        mounts["connector"].write_bytes(b"")
        with self.assertRaisesRegex(NativeNamespaceError, "metadata mounts"):
            prepare_cold_namespace(self.root, self.build, **{k: v for k, v in mounts.items() if k != "browser"})

    def test_certificate_must_be_a_protected_regular_file(self):
        pem = self.root / "shared.pem"
        pem.write_bytes(self.certificate)
        pem.chmod(0o622)
        with self.assertRaisesRegex(NativeNamespaceError, "not trusted"):
            public_certificate(pem)
        with self.assertRaisesRegex(NativeNamespaceError, "unavailable"):
            public_certificate(self.root / "missing.pem")


class InferenceNamespaceTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "slot-rt"
        self.root.mkdir(mode=0o700)
        self.verified = base / "verified-builds" / ("a" * 64)
        self.verified.mkdir(parents=True, mode=0o700)
        (self.verified / "agy_acp_server.par").write_bytes(b"par")
        (self.verified / "localharness_external").write_bytes(b"harness")
        (self.verified / "agy_acp_server.par").chmod(0o500)
        (self.verified / "localharness_external").chmod(0o500)
        self.verified.chmod(0o500)
        self.addCleanup(lambda: self.verified.chmod(0o700))
        self.build = StagedNativeBuild(self.verified / "agy_acp_server.par", "a" * 64)
        self.acp_state = base / "acp-state"
        self.acp_state.mkdir(mode=0o700)
        self.settings = base / "settings.json"
        self.settings.write_text('{"telemetry":{"enabled":false},"auth":{"type":"oauth-personal"}}', encoding="ascii")
        self.settings.chmod(0o400)
        self.token = base / "acp_token.json"
        self.token.write_text('{"refresh_token":"tok"}', encoding="ascii")
        self.token.chmod(0o400)
        self.sock_dir = base / "sock"
        self.sock_dir.mkdir(mode=0o700)
        self.connector_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.connector_sock.close)
        self.connector = self.sock_dir / "metadata.sock"
        self.connector_sock.bind(str(self.connector))
        self.lifeline_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.lifeline_sock.close)
        self.lifeline = self.sock_dir / "lifeline.sock"
        self.lifeline_sock.bind(str(self.lifeline))
        self.ca = self.root / "metadata.pem"
        self.ca.write_bytes(b"-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n")
        self.ca.chmod(0o400)

    def test_prepare_inference_namespace_enforces_lifeline_12h_ro_mounts_and_per_slot_proxy(self):
        import stat
        from oc_google.native_namespace import prepare_inference_namespace

        ns = prepare_inference_namespace(
            self.root,
            self.build,
            acp_state_dir=self.acp_state,
            settings_file=self.settings,
            token_file=self.token,
            connector=self.connector,
            lifeline=self.lifeline,
            ca=self.ca,
        )
        def _restore_work_perms():
            for d in (self.root / "work", self.root / "work" / "empty", self.root / "work" / "home",
                      self.root / "work" / "gemini", self.root / "work" / "gemini" / "antigravity-acp"):
                if d.exists():
                    d.chmod(0o700)
        self.addCleanup(_restore_work_perms)
        argv = list(ns.argv)
        self.assertIn("--property=RuntimeMaxSec=12h", argv)
        self.assertIn("--property=KillMode=control-group", argv)
        self.assertIn("--property=NoNewPrivileges=yes", argv)
        self.assertIn("--property=LimitCORE=0", argv[:argv.index("--")])
        # No tmpfs on /run/oc-proof/home (settled RO $HOME).
        for idx in range(len(argv) - 1):
            if argv[idx] == "--tmpfs":
                self.assertNotEqual(argv[idx + 1], "/run/oc-proof/home")
        # The environment is cleared, so temporary files go to the default /tmp, which is private to this namespace.
        self.assertIn("--clearenv", argv)
        self.assertNotIn("TMPDIR", argv)
        self.assertEqual([argv[i + 1] for i, arg in enumerate(argv) if arg == "--tmpfs"], ["/tmp"])
        self.assertNotIn("/tmp", [target for i, arg in enumerate(argv) if arg in ("--bind", "--ro-bind")
                                  for target in argv[i + 1:i + 3]])
        # Verified build mounted RO at /run/oc-native; metadata-proxy.py staged under per-slot transport, NEVER verified-builds!
        self.assertFalse((self.verified / "metadata-proxy.py").exists())
        self.assertTrue((self.root / "transport" / "metadata-proxy.py").is_file())
        self.assertEqual(argv[-4:], ["/usr/bin/python3", "-IBS", "/run/oc-transport/metadata-proxy.py", "inference"])
        # Confirm RO overlays for work, settings.json, acp_token.json, lifeline.sock, metadata.sock, metadata-proxy.py.
        ro_pairs = [
            (argv[i + 1], argv[i + 2]) for i in range(len(argv) - 2) if argv[i] == "--ro-bind"
        ]
        self.assertIn((str(self.root / "work"), "/run/oc-proof"), ro_pairs)
        self.assertIn((str(self.verified), "/run/oc-native"), ro_pairs)
        self.assertIn((str(self.settings), "/run/oc-proof/gemini/antigravity-acp/settings.json"), ro_pairs)
        self.assertIn((str(self.token), "/run/oc-proof/gemini/antigravity-acp/acp_token.json"), ro_pairs)
        self.assertIn((str(self.lifeline), "/run/oc-transport/lifeline.sock"), ro_pairs)
        self.assertIn((str(self.connector), "/run/oc-transport/metadata.sock"), ro_pairs)
        self.assertIn((str(self.root / "transport" / "metadata-proxy.py"), "/run/oc-transport/metadata-proxy.py"), ro_pairs)
        self.assertEqual(stat.S_IMODE((self.root / "work" / "empty").lstat().st_mode), 0o500)
        self.assertEqual(stat.S_IMODE((self.root / "work" / "home").lstat().st_mode), 0o500)
        self.assertEqual(stat.S_IMODE((self.root / "work" / "gemini").lstat().st_mode), 0o500)


class InferenceNamespaceValidationCoverageTests(InferenceNamespaceTest):
    def test_prepare_inference_namespace_rejects_untrusted_mounts_staging_oserror_and_bad_unit(self):
        from oc_google.native_namespace import prepare_inference_namespace

        # 1. Untrusted CA parent outside root triggers _validate_inference_inputs refusal.
        outside_ca = self.acp_state / "outside.pem"
        outside_ca.write_bytes(self.ca.read_bytes())
        outside_ca.chmod(0o400)
        with self.assertRaisesRegex(NativeNamespaceError, "Invalid private Google inference mounts"):
            prepare_inference_namespace(
                self.root,
                self.build,
                acp_state_dir=self.acp_state,
                settings_file=self.settings,
                token_file=self.token,
                connector=self.connector,
                lifeline=self.lifeline,
                ca=outside_ca,
            )

        # 2. Pre-existing transport/metadata-ca.pem causes OSError during staging -> NativeNamespaceError.
        transport = self.root / "transport"
        transport.mkdir(mode=0o700)
        (transport / "metadata-ca.pem").write_bytes(b"already-present")
        with self.assertRaisesRegex(NativeNamespaceError, "staging is unavailable"):
            prepare_inference_namespace(
                self.root,
                self.build,
                acp_state_dir=self.acp_state,
                settings_file=self.settings,
                token_file=self.token,
                connector=self.connector,
                lifeline=self.lifeline,
                ca=self.ca,
            )

        # 3. Clean root + explicit invalid unit name -> NativeNamespaceError; valid explicit unit succeeds.
        clean_root = Path(self.temp.name) / "slot-rt-2"
        clean_root.mkdir(mode=0o700)
        ca2 = clean_root / "metadata.pem"
        ca2.write_bytes(self.ca.read_bytes())
        ca2.chmod(0o400)
        with self.assertRaisesRegex(NativeNamespaceError, "Invalid native Google unit name"):
            prepare_inference_namespace(
                clean_root,
                self.build,
                acp_state_dir=self.acp_state,
                settings_file=self.settings,
                token_file=self.token,
                connector=self.connector,
                lifeline=self.lifeline,
                ca=ca2,
                unit="bad-unit.service",
            )
        clean_root3 = Path(self.temp.name) / "slot-rt-3"
        clean_root3.mkdir(mode=0o700)
        ca3 = clean_root3 / "metadata.pem"
        ca3.write_bytes(self.ca.read_bytes())
        ca3.chmod(0o400)
        explicit_unit = "oc-google-acp-" + ("a1" * 12) + ".service"
        ns = prepare_inference_namespace(
            clean_root3,
            self.build,
            acp_state_dir=self.acp_state,
            settings_file=self.settings,
            token_file=self.token,
            connector=self.connector,
            lifeline=self.lifeline,
            ca=ca3,
            unit=explicit_unit,
        )
        for d in (clean_root / "work", clean_root3 / "work"):
            for sub in (d, d / "empty", d / "home", d / "gemini", d / "gemini" / "antigravity-acp"):
                if sub.exists():
                    sub.chmod(0o700)
        self.assertEqual(ns.unit, explicit_unit)
        self.assertIn(f"--unit={explicit_unit}", ns.argv)

    def test_prepare_inference_namespace_supports_optional_private_mcp_socket_and_rejects_untrusted(self):
        from oc_google.native_namespace import prepare_inference_namespace

        # Reject a non-socket file passed as mcp_connector.
        bad_mcp = self.sock_dir / "mcp.sock"
        bad_mcp.write_bytes(b"not-a-socket")
        with self.assertRaisesRegex(NativeNamespaceError, "Invalid private Google inference mounts"):
            prepare_inference_namespace(
                self.root,
                self.build,
                acp_state_dir=self.acp_state,
                settings_file=self.settings,
                token_file=self.token,
                connector=self.connector,
                lifeline=self.lifeline,
                ca=self.ca,
                mcp_connector=bad_mcp,
            )
        bad_mcp.unlink()

        # Valid private Unix socket mcp.sock is mounted RO at /run/oc-transport/mcp.sock.
        mcp_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(mcp_sock.close)
        mcp_path = self.sock_dir / "mcp.sock"
        mcp_sock.bind(str(mcp_path))
        ns = prepare_inference_namespace(
            self.root,
            self.build,
            acp_state_dir=self.acp_state,
            settings_file=self.settings,
            token_file=self.token,
            connector=self.connector,
            lifeline=self.lifeline,
            ca=self.ca,
            mcp_connector=mcp_path,
        )
        def _restore_perms():
            for sub in (self.root / "work", self.root / "work" / "empty", self.root / "work" / "home",
                        self.root / "work" / "gemini", self.root / "work" / "gemini" / "antigravity-acp"):
                if sub.exists():
                    sub.chmod(0o700)
        self.addCleanup(_restore_perms)
        argv = list(ns.argv)
        ro_pairs = [(argv[i + 1], argv[i + 2]) for i in range(len(argv) - 2) if argv[i] == "--ro-bind"]
        self.assertIn((str(mcp_path), "/run/oc-transport/mcp.sock"), ro_pairs)
