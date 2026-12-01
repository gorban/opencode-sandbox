"""box.py fix round 3 (2026-11-30), from S2 re-review 2: R2-P2-1 (no way to fetch and run a package in a networked box), R2-P3-1 (a mounts.conf
and the standard mounts of the final OCI spec) and R2-P3-2 (five rules that no test needed). Every test here runs on the fake host only; nothing
starts real Podman. The standard-mount source cases are in test_box_round2.ReadBackBaseline and the pnpm entry cases in
test_box_round2.PnpmEntryPoint."""

import os
import pathlib
import shutil
import time
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests.box_support import IMAGE, mcp_spec
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_steps import NPM_INSTALL, PNPM_INSTALL, StepCase

NPM = '/opt/node/bin/npm'
NODE = '/opt/node/bin/node'
PNPM = '/opt/pnpm/bin/pnpm.mjs'
NPM_CI = [NPM, 'ci', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund']
NPM_AUDIT = [NPM, 'audit', 'signatures', '--workspaces=false']
NPM_LS = [NPM, 'ls', '--all', '--package-lock-only', '--workspaces=false']
# the table as box.py defines it, read at import, before any fixture patches it to the fake Podman's names
DEFAULT_OCI_SOURCES = dict(getattr(box, 'OCI_BIND_SOURCES', {}))
PODMANS_OWN_NAMES = {'/run/.containerenv': '.containerenv', '/etc/hostname': 'hostname', '/etc/hosts': 'hosts', '/etc/resolv.conf': 'resolv.conf',
                     '/dev/shm': 'shm', '/run/secrets': 'run/secrets'}


class NetworkedBoxesFetchAndRunNothing(StepCase):
    """R2-P2-1 and its bug class: a box with the network on runs one of a few closed command lines, never a way to fetch a package from
    the registry and run it (`npx`, `npm exec`, `npm init PKG`, `npm create`, `pnpm dlx`, `pnpx`, `pnx`, `pnpm exec`, `pnpm create`), and
    never a script of the repository."""

    NODE_FORMS = ([NODE, '-e', 'process.exit(0)'], [NODE, '--eval', 'x'], [NODE, '/work/evil.js'], [NODE, '/work/svelte.dev/x.mjs'],
                  [NODE, '/opt/node/lib/node_modules/npm/bin/npx-cli.js', 'pkg'],
                  [NODE, '/opt/node/lib/node_modules/npm/bin/npm-cli.js', 'exec', 'pkg'],
                  [NODE, '/opt/node/lib/node_modules/npm/bin/npm-cli.js', 'install', '--package-lock-only', '--workspaces=false',
                   '--ignore-scripts', '--no-audit', '--no-fund', '--before=2026-11-25T00:00:00Z'])
    NPX_FORMS = (['/opt/node/bin/npx', 'pkg'], ['/opt/node/bin/npx', '--yes', 'pkg'], ['/opt/node/bin/npx'], ['/opt/node/bin/npx', '-c', 'sh'],
                 ['/opt/node/lib/node_modules/npm/bin/npx-cli.js', 'pkg'], ['/opt/pnpm/bin/pnpx.mjs', 'pkg'], ['/opt/pnpm/bin/pnx.mjs', 'pkg'],
                 ['/usr/bin/npx', 'pkg'], ['npx', 'pkg'], ['npm', 'exec', 'pkg'])
    NPM_FORMS = tuple([NPM, *words] for words in (
        ['exec', 'pkg'], ['exec', '--', 'pkg'], ['x', 'pkg'], ['init', 'pkg'], ['init', '--yes', 'pkg'], ['init', '@scope/pkg'], ['init'],
        ['create', 'svelte'], ['innit'], ['run', 'x'], ['run-script', 'x'], ['rum', 'x'], ['urn', 'x'], ['start'], ['test'], ['t'], ['stop'],
        ['restart'], ['explore', 'pkg', '--', 'sh'], ['rebuild'], ['rb'], ['pack', 'pkg'], ['view', 'pkg'], ['publish'], ['add', 'pkg'],
        ['i', 'pkg'], ['install-test', 'pkg'], ['it'], ['cit'], ['install-ci-test'], ['update'], ['up'], ['uninstall', 'pkg'], ['link'],
        ['dlx', 'pkg'], ['help'], ['version'], ['prefix'], ['root'], ['bin'], ['config', 'set', 'x=y'], ['config', 'get', 'x'],
        ['config', 'ls', '-l'], ['config'], ['cache', 'ls'], ['get', 'x'], ['set', 'x=y'], ['completion'], ['sbom'], ['query', ':root'],
        ['install', 'pkg', '--package-lock-only', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund',
         '--before=2026-11-25T00:00:00Z'],
        ['install', 'exec', '--package-lock-only', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund',
         '--before=2026-11-25T00:00:00Z'],
        ['install', '--package-lock-only', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund', '--before=2026-11-25T00:00:00Z',
         'pkg'],
        ['ci', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund', 'pkg'],
        ['ls', '--all', '--package-lock-only', '--workspaces=false', 'pkg'],
        ['audit', 'signatures', '--workspaces=false', 'pkg'], ['audit', 'fix', '--workspaces=false'], ['audit', '--workspaces=false'],
        ['audit', 'signatures', 'signatures', '--workspaces=false'],
    ))
    NPM_FLAGS = ('--foreground-scripts', '--ignore-scripts=false', '--script-shell=/bin/sh', '--call=sh', '--userconfig=/work/rc',
                 '--globalconfig=/work/rc', '--prefix=/work', '--cache=/work', '--registry=https://evil.example/', '--init-module=/work/x.js',
                 '--yes', '-y', '--workspace=x', '--include-workspace-root', '--global', '-g', '--no-ignore-scripts', '--ignore-scripts=0',
                 '--before=x', '--min-release-age-exclude=-x', '--engine-strict=true')
    PNPM_SUBCOMMANDS = ('add', 'install-test', 'i', 'update', 'up', 'upgrade', 'remove', 'rm', 'un', 'uninstall', 'link', 'ln', 'unlink', 'import',
                        'rebuild', 'rb', 'prune', 'fetch', 'patch', 'patch-commit', 'patch-remove', 'outdated', 'list', 'ls', 'll', 'why', 'audit',
                        'licenses', 'publish', 'pack', 'run', 'run-script', 'test', 't', 'start', 'stop', 'restart', 'exec', 'dlx', 'create', 'x',
                        'env', 'self-update', 'setup', 'store', 'config', 'c', 'get', 'set', 'doctor', 'root', 'bin', 'dedupe', 'deploy',
                        'approve-builds', 'ignored-builds', 'sbom', 'init', 'cache', 'completion', 'server', 'recursive', 'multi', 'pnpx', 'pnx',
                        'dlx-install', 'install ', 'INSTALL', 'ci', 'clean', 'purge', 'catalogs', 'with', 'login', 'logout', 'whoami', 'view', 'info')

    def test_another_program_of_the_node_root_never_takes_an_npm_form(self):
        """The command line is judged by its first word too: `npx` or `node` followed by the words of a valid npm form is not that form."""
        for form in (NPM_INSTALL, NPM_CI, NPM_AUDIT, NPM_LS):
            for program in ('/opt/node/bin/npx', NODE, '/opt/node/bin/corepack', '/opt/node/bin/npm.cjs', '/opt/node/bin/npm ', '/opt/node/bin/npm\n',
                            '/opt/node/lib/node_modules/npm/bin/npm-cli.js', '/opt/node/lib/node_modules/npm/bin/npx-cli.js', '/usr/bin/npm', 'npm',
                            '/opt/node/bin/../bin/npm', '/opt/node/bin//npm', '/opt/node/bin/'):
                with self.subTest(program=program, form=form[1]):
                    refused(self, box.check_command, 'resolve', (program, *form[1:]))

    def pnpm_forms(self):
        good = list(PNPM_INSTALL)
        forms = []
        for sub in self.PNPM_SUBCOMMANDS:
            forms.append([*good[:4], sub, *good[5:]])                      # in the place of `install`
            forms.append([*good[:4], sub, *good[4:]])                      # before it
            forms.append([*good, sub])                                     # after it
            forms.append([*good[:2], sub, *good[2:]])                      # right after the entry point (`pnpm dlx --dir ...`)
            forms.append([*good[:2], sub, 'pkg'])
            forms.append([*good[:2], sub])
        for entry in ('/opt/pnpm/bin/pnpx.mjs', '/opt/pnpm/bin/pnpx.cjs', '/opt/pnpm/bin/pnx.mjs', '/opt/pnpm/dist/pnpm.mjs', '/opt/pnpm/dist/worker.js',
                      '/opt/pnpm/pnpm.cjs', '/opt/pnpm/bin/pnpm.cjs'):
            forms.append([good[0], entry, *good[2:]])                      # `pnpm dlx --dir /work/svelte.dev install ...` by another name
        for flag in ('-C', '--filter=x', '-r', '--recursive', '--workspace-root', '-w', '--global', '--allow-build=x', '--config.x=y',
                     '--shell-emulator', '--use-node-version=1.0.0', '--prefix=/work', '--reporter=x', '--registry=https://evil.example/',
                     '--ignore-scripts=false', '--no-frozen-lockfile', '--frozen-lockfile=false', '--lockfile-only', '--offline', '--prod'):
            forms.append([*good, flag])
            forms.append([*good[:2], flag, *good[2:]])
        return forms

    def test_the_controls_are_accepted(self):
        for step, command in (('resolve', NPM_INSTALL), ('resolve', NPM_CI), ('resolve', NPM_AUDIT), ('resolve', NPM_LS),
                              ('refresh-install', PNPM_INSTALL)):
            with self.subTest(step=step, command=command):
                box.check_command(step, tuple(command))

    def test_exactly_three_steps_have_a_network_and_each_has_a_closed_command(self):
        networked = sorted(name for name, step in box.STEPS.items() if step.network != 'none')
        self.assertEqual(networked, ['canary-pasta', 'refresh-install', 'resolve'])
        for name in ('mcp', 'mcp-cli', 'package', 'browsers', 'generate', 'refresh-sync', 'canary-none'):
            self.assertEqual(box.STEPS[name].network, 'none', name)

    def test_no_networked_step_runs_a_node_script_npx_or_a_package_fetching_subcommand(self):
        for step in ('resolve', 'refresh-install', 'canary-pasta'):
            for command in (*self.NODE_FORMS, *self.NPX_FORMS, *self.NPM_FORMS):
                with self.subTest(step=step, command=command):
                    refused(self, box.check_command, step, tuple(command))

    def test_resolve_takes_only_the_closed_npm_forms_and_no_extra_flag_or_word(self):
        for form in (NPM_INSTALL, NPM_CI, NPM_AUDIT, NPM_LS):
            box.check_command('resolve', tuple(form))
            for flag in self.NPM_FLAGS:
                for place in (len(form), 2):
                    command = [*form[:place], flag, *form[place:]]
                    with self.subTest(command=command):
                        refused(self, box.check_command, 'resolve', tuple(command))

    def test_the_resolve_step_refuses_pnpm_and_the_refresh_step_refuses_npm(self):
        for command in (PNPM_INSTALL, [PNPM, 'install'], [NODE, PNPM, 'install'], [NODE, PNPM, *NPM_INSTALL[1:]]):
            refused(self, box.check_command, 'resolve', tuple(command))
        for command in (NPM_INSTALL, NPM_CI, [NPM, 'exec', 'x'], [PNPM, *PNPM_INSTALL[2:]], ['/opt/node/bin/npx', *PNPM_INSTALL[2:]]):
            refused(self, box.check_command, 'refresh-install', tuple(command))

    def test_the_refresh_install_line_is_one_closed_form_for_every_pnpm_subcommand(self):
        box.check_command('refresh-install', tuple(PNPM_INSTALL))
        for command in self.pnpm_forms():
            with self.subTest(command=command):
                refused(self, box.check_command, 'refresh-install', tuple(command))

    def test_the_builder_judges_the_same_forms(self):
        root = self.scratch_root()
        pnpm, svelte_dev, work = (os.path.join(root, n) for n in ('pnpm', 'svelte.dev', 'work'))
        for directory in (pnpm, svelte_dev, work):
            os.mkdir(directory, 0o700)
        refresh = [self.node(), box.Mount(pnpm, '/opt/pnpm', 'ro,Z'), box.Mount(svelte_dev, box.WORK_SVELTE_DEV, 'rw,Z')]
        resolve = [self.node(), box.Mount(work, '/work', 'rw,Z')]
        self.build('refresh-install', refresh, PNPM_INSTALL)
        self.build('resolve', resolve, NPM_INSTALL)
        for command in ([NODE, '/opt/pnpm/bin/pnpx.mjs', *PNPM_INSTALL[2:]], [*PNPM_INSTALL[:4], 'dlx', *PNPM_INSTALL[5:]],
                        [*PNPM_INSTALL[:4], 'exec', 'sh']):
            refused(self, self.build, 'refresh-install', refresh, command)
        for command in ([NPM, 'exec', 'pkg'], ['/opt/node/bin/npx', 'pkg'], [NPM, 'init', 'pkg']):
            refused(self, self.build, 'resolve', resolve, command)


class StandardMountNames(StepCase):
    """R2-P3-1: the table of standard-mount sources is Podman's own names (the real names are confirmed on the supervised run), one per destination."""

    def test_the_table_is_exactly_podmans_own_names(self):
        self.assertEqual(DEFAULT_OCI_SOURCES, PODMANS_OWN_NAMES)
        self.assertEqual(len(set(DEFAULT_OCI_SOURCES.values())), len(DEFAULT_OCI_SOURCES), 'two destinations share a source name')


class MountsConf(StepCase):
    """R2-P3-1 and fix round 3b: a start is refused unless every mounts.conf Podman would read holds nothing but blank lines, `#` comments and the
    vendor's own line `/usr/share/rhel/secrets:/run/secrets`, and then only while `/usr/share/rhel/secrets` is absent, empty, or (fix round 4,
    the operator's host) holds only the vendor's three links whose targets do not exist. The files are the
    system default (`/usr/share/containers/mounts.conf`), the system override (`/etc/containers/mounts.conf`; in a distrobox both below the host's
    root, `/run/host`), the rootless user's (`$HOME/.config/containers/mounts.conf`) and an `$XDG_CONFIG_HOME/containers/mounts.conf`. All of it
    is looked at before any Podman call."""

    VENDOR = '/usr/share/rhel/secrets:/run/secrets\n'

    def host_root(self):
        path = self.s.root / 'host-root'
        path.mkdir(exist_ok=True)
        return path

    def plant(self, path, kind='file'):
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        text = {'file': '/home/x/.ssh/id_fake_key:/etc/hosts\n', 'empty': '', 'vendor': self.VENDOR,
                'vendor+line': self.VENDOR + '/home/x/.ssh/id_fake_key:/etc/hosts\n',
                'vendor:ro': '/usr/share/rhel/secrets:/run/secrets:ro\n', 'other destination': '/usr/share/rhel/secrets:/etc/hosts\n',
                'other source': '/home/x/.ssh:/run/secrets\n', 'indented': ' ' + self.VENDOR, 'crlf': '/usr/share/rhel/secrets:/run/secrets\r\n',
                'comments': '# the vendor file\n\n   \n' + self.VENDOR + '# end\n', 'not utf-8': b'\xff\xfe' + self.VENDOR.encode(),
                'oversized': self.VENDOR * 200 + '#' * 4096, 'oversized comments': '#' * 4097}.get(kind)
        if text is not None:
            path.write_bytes(text if isinstance(text, bytes) else text.encode())
        elif kind == 'dangling':
            os.symlink(str(self.s.root / 'nowhere'), str(path))
        elif kind == 'symlink':
            real = self.s.root / 'real-mounts.conf'
            real.write_text(self.VENDOR)
            os.symlink(str(real), str(path))
        elif kind == 'directory':
            path.mkdir()
        return path

    def remove(self, path):
        path = pathlib.Path(path)
        if path.is_dir() and not path.is_symlink():
            path.rmdir()
        else:
            path.unlink()

    def start(self):
        with mock.patch.object(box, 'HOST_ROOT', str(self.host_root()), create=True):
            return box.create_box(mcp_spec(self.s), **self.ctx)

    def planted_locations(self):
        host = self.host_root()
        return {'system default': host / 'usr/share/containers/mounts.conf', 'system override': host / 'etc/containers/mounts.conf',
                'rootless user': self.s.home / '.config/containers/mounts.conf'}

    def rhel_secrets(self):
        return self.host_root() / 'usr/share/rhel/secrets'

    def started_and_removed(self):
        self.start()
        box.remove_named(mcp_spec(self.s).name, deadline=time.monotonic() + 10)

    def test_a_start_with_none_of_them_works(self):
        for path in self.planted_locations().values():
            self.assertFalse(path.exists())
        self.started_and_removed()

    def test_the_vendor_file_is_accepted_wherever_it_is_with_comments_and_blank_lines_and_an_absent_or_empty_source(self):
        for what, path in self.planted_locations().items():
            for kind in ('vendor', 'comments', 'empty'):
                with self.subTest(what=what, kind=kind):
                    self.plant(path, kind)
                    try:
                        self.started_and_removed()                                  # source directory absent
                        self.rhel_secrets().mkdir(parents=True)
                        self.started_and_removed()                                  # source directory empty
                    finally:
                        self.remove(path)
                        if self.rhel_secrets().exists():
                            self.rhel_secrets().rmdir()

    def test_the_vendor_file_beside_the_operators_other_files_is_accepted_only_when_all_of_them_are_clean(self):
        default, override, user = self.planted_locations().values()
        self.plant(default, 'vendor')
        self.plant(override, 'comments')
        self.started_and_removed()
        self.plant(user, 'file')
        refused(self, self.start)

    def test_each_file_stops_the_start_before_any_podman_call(self):
        for what, path in self.planted_locations().items():
            for kind, reason in (('file', 'only the vendor line'), ('dangling', 'cannot open'), ('symlink', 'cannot open'),
                                 ('directory', 'not a regular file'), ('vendor+line', 'only the vendor line'), ('vendor:ro', 'only the vendor line'),
                                 ('other destination', 'only the vendor line'), ('other source', 'only the vendor line'),
                                 ('indented', 'only the vendor line'), ('crlf', 'only the vendor line'), ('not utf-8', 'UTF-8'),
                                 ('oversized', 'not a regular file'), ('oversized comments', 'not a regular file')):
                with self.subTest(what=what, kind=kind):
                    self.plant(path, kind)
                    try:
                        message = refused(self, self.start)
                    finally:
                        self.remove(path)
                    self.assertIn('mounts.conf', message)
                    self.assertIn(reason, message)
                    self.assertEqual(self.s.calls(), [], 'not one Podman call before the refusal')
                    self.assertEqual(self.s.containers(), {})

    def test_a_vendor_line_with_a_source_that_is_not_empty_stops_the_start(self):
        secrets = self.rhel_secrets()
        self.plant(self.planted_locations()['system default'], 'vendor')
        for what in ('a file', 'a hidden file', 'a directory', 'a link out', 'the source is a file', 'the source is a link'):
            with self.subTest(what=what):
                if what == 'the source is a file':
                    secrets.parent.mkdir(parents=True, exist_ok=True)
                    secrets.write_text('x')
                elif what == 'the source is a link':
                    secrets.parent.mkdir(parents=True, exist_ok=True)
                    (self.s.root / 'empty-dir').mkdir(exist_ok=True)
                    os.symlink(str(self.s.root / 'empty-dir'), str(secrets))
                else:
                    secrets.mkdir(parents=True)
                    if what == 'a file':
                        (secrets / 'id_fake_key').write_text('SECRET')
                    elif what == 'a hidden file':
                        (secrets / '.hidden').write_text('SECRET')
                    elif what == 'a directory':
                        (secrets / 'sub').mkdir()
                    else:
                        os.symlink('/etc/passwd', str(secrets / 'passwd'))
                try:
                    message = refused(self, self.start)
                finally:
                    if secrets.is_symlink() or secrets.is_file():
                        secrets.unlink()
                    else:
                        shutil.rmtree(secrets, ignore_errors=True)
                self.assertIn('/usr/share/rhel/secrets', message)
                self.assertEqual(self.s.calls(), [])
        self.started_and_removed()                                                  # control: absent again, accepted

    # -- fix round 4 (R3-P2-1): the operator's own host, where the vendor's source directory holds three links to files the host does not have
    VENDOR_LINKS = {'etc-pki-entitlement': '../../../../etc/pki/entitlement', 'redhat.repo': '../../../../etc/yum.repos.d/redhat.repo',
                    'rhsm': '../../../../etc/rhsm'}
    TARGETS = {'etc-pki-entitlement': 'etc/pki/entitlement', 'redhat.repo': 'etc/yum.repos.d/redhat.repo', 'rhsm': 'etc/rhsm'}

    def hosts_secrets(self, names=None):
        """The host's exact state: `/usr/share/rhel/secrets` below the host root, a plain directory with the vendor's links (all or `names`)."""
        secrets = self.rhel_secrets()
        secrets.mkdir(parents=True)
        for name in names if names is not None else self.VENDOR_LINKS:
            os.symlink(self.VENDOR_LINKS[name], str(secrets / name))
        return secrets

    def refuses_vendor_state(self, needle, path=None):
        """The vendor line is in the system default (or `path`); the start is refused naming the source directory and `needle`, before any Podman call."""
        self.plant(path or self.planted_locations()['system default'], 'vendor')
        calls = len(self.s.calls())
        message = refused(self, self.start)
        self.assertIn('/usr/share/rhel/secrets', message)
        for part in needle if isinstance(needle, tuple) else (needle,):
            self.assertIn(part, message)
        self.assertEqual(len(self.s.calls()), calls, 'not one Podman call before the refusal')
        self.assertEqual(self.s.containers(), {})
        return message

    def test_the_vendor_links_are_the_hosts_literal_text_and_resolve_to_the_targets(self):
        self.assertEqual(box.VENDOR_SECRETS_LINKS, self.VENDOR_LINKS)
        self.assertEqual(box.VENDOR_SECRETS_TARGETS, {name: '/' + path for name, path in self.TARGETS.items()})
        for name, text in box.VENDOR_SECRETS_LINKS.items():
            self.assertEqual(os.path.normpath(os.path.join('/usr/share/rhel/secrets', text)), box.VENDOR_SECRETS_TARGETS[name])

    def test_the_hosts_exact_state_is_accepted_at_each_location_of_the_vendor_file(self):
        for what, path in self.planted_locations().items():
            for kind in ('vendor', 'comments'):
                with self.subTest(what=what, kind=kind):
                    self.plant(path, kind)
                    secrets = self.hosts_secrets()
                    try:
                        self.assertEqual(sorted(os.listdir(secrets)), ['etc-pki-entitlement', 'redhat.repo', 'rhsm'])
                        self.started_and_removed()
                    finally:
                        shutil.rmtree(secrets)
                        self.remove(path)

    def test_the_vendor_state_is_looked_at_below_the_host_root_and_the_targets_too(self):
        self.plant(self.planted_locations()['system default'], 'vendor')
        secrets = self.hosts_secrets()
        # the same names outside the host root (the distrobox's own filesystem) are not what Podman copies from or links to
        outside = self.s.root / 'etc/rhsm'
        outside.mkdir(parents=True)
        (self.s.root / 'etc/pki').mkdir()
        (self.s.root / 'etc/pki/entitlement').write_text('x')
        self.started_and_removed()
        (self.host_root() / 'etc').mkdir()
        (self.host_root() / 'etc/rhsm').write_text('x')                           # the host's own target now exists
        self.refuses_vendor_state('etc/rhsm')
        (self.host_root() / 'etc/rhsm').unlink()
        self.started_and_removed()
        shutil.rmtree(secrets)
        self.started_and_removed()                                                # absent source: accepted

    def test_a_subset_of_the_vendor_links_is_accepted_and_an_empty_directory_still_is(self):
        self.plant(self.planted_locations()['system default'], 'vendor')
        for names in (['rhsm'], ['redhat.repo', 'etc-pki-entitlement'], []):
            with self.subTest(names=names):
                secrets = self.hosts_secrets(names)
                try:
                    self.started_and_removed()
                finally:
                    shutil.rmtree(secrets)

    def test_an_entry_that_is_not_one_of_the_vendors_stops_the_start(self):
        self.plant(self.planted_locations()['system default'], 'vendor')
        for name, text in (('extra', '../../../../etc/rhsm'), ('.hidden', '../../../../etc/rhsm'), ('rhsm2', '../../../../etc/rhsm2'),
                           ('Rhsm', '../../../../etc/rhsm'), ('rhsm ', '../../../../etc/rhsm'), ('id_fake_key', '/home/x/.ssh/id_fake_key'),
                           ('redhat.repo.bak', '../../../../etc/yum.repos.d/redhat.repo'), ('etc-pki-entitlement-key', '../../../../etc/pki/entitlement-key')):
            with self.subTest(name=name):
                secrets = self.hosts_secrets()
                os.symlink(text, str(secrets / name))
                try:
                    self.refuses_vendor_state(f'/usr/share/rhel/secrets/{name} is not one of the vendor')
                finally:
                    shutil.rmtree(secrets)

    def test_a_vendor_name_that_is_not_a_link_stops_the_start(self):
        self.plant(self.planted_locations()['system default'], 'vendor')
        for name in self.VENDOR_LINKS:
            for kind in ('file', 'empty directory', 'directory with a file', 'hard link'):
                with self.subTest(name=name, kind=kind):
                    secrets = self.hosts_secrets([n for n in self.VENDOR_LINKS if n != name])
                    entry = secrets / name
                    if kind == 'file':
                        entry.write_text('SECRET')
                    elif kind == 'hard link':
                        (self.s.root / 'target-file').write_text('SECRET')
                        os.link(str(self.s.root / 'target-file'), str(entry))
                    else:
                        entry.mkdir()
                        if kind == 'directory with a file':
                            (entry / 'id_fake_key').write_text('SECRET')
                    try:
                        self.refuses_vendor_state(f"/usr/share/rhel/secrets/{name} is not the vendor's link")
                    finally:
                        shutil.rmtree(secrets)

    def test_a_vendor_name_with_other_link_text_stops_the_start(self):
        self.plant(self.planted_locations()['system default'], 'vendor')
        for name, right in self.VENDOR_LINKS.items():
            for text in ('/' + right.replace('../', ''), right.replace('../', '', 1), '../' + right, right + '/', right + '2', right.upper(),
                         right.replace('etc', 'tmp', 1), '/home/x/.ssh', '/etc/passwd', '.', '..', 'x', right + '/../' + right.rsplit('/', 1)[-1],
                         './' + right, right.replace('../../', '..//..//', 1)):
                with self.subTest(name=name, text=text):
                    secrets = self.hosts_secrets([n for n in self.VENDOR_LINKS if n != name])
                    os.symlink(text, str(secrets / name))
                    try:
                        self.refuses_vendor_state(f"/usr/share/rhel/secrets/{name} is not the vendor's link")
                    finally:
                        shutil.rmtree(secrets)

    def test_a_vendor_link_whose_target_exists_stops_the_start(self):
        """Entitlement present means Podman would copy it into every box's /run/secrets."""
        self.plant(self.planted_locations()['system default'], 'vendor')
        for name, target in self.TARGETS.items():
            for kind in ('directory', 'file', 'dangling link', 'link to a directory', 'directory with a file'):
                with self.subTest(name=name, kind=kind):
                    secrets = self.hosts_secrets()
                    path = self.host_root() / target
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if kind == 'file':
                        path.write_text('x')
                    elif kind == 'dangling link':
                        os.symlink(str(self.s.root / 'nowhere'), str(path))
                    elif kind == 'link to a directory':
                        (self.s.root / 'real-dir').mkdir(exist_ok=True)
                        os.symlink(str(self.s.root / 'real-dir'), str(path))
                    else:
                        path.mkdir()
                        if kind == 'directory with a file':
                            (path / 'rhsm.conf').write_text('x')
                    try:
                        self.refuses_vendor_state((f'/{target}, the target of ', f'/usr/share/rhel/secrets/{name}, exists'))
                    finally:
                        shutil.rmtree(secrets)
                        if path.is_symlink() or path.is_file():
                            path.unlink()
                        else:
                            shutil.rmtree(path)
                        shutil.rmtree(self.host_root() / 'etc', ignore_errors=True)
        secrets = self.hosts_secrets()
        self.started_and_removed()                                                # control: nothing at the targets, accepted
        shutil.rmtree(secrets)

    def test_a_target_behind_a_link_or_a_file_on_the_way(self):
        self.plant(self.planted_locations()['system default'], 'vendor')
        secrets = self.hosts_secrets()
        etc = self.host_root() / 'etc'
        etc.mkdir()
        (etc / 'pki').write_text('a file in the way')                              # nothing can be below a file: the targets are absent
        self.started_and_removed()
        (etc / 'pki').unlink()
        (self.s.root / 'elsewhere').mkdir()
        os.symlink(str(self.s.root / 'elsewhere'), str(etc / 'pki'))              # a link on the way: where it leads is not looked at
        self.refuses_vendor_state('/etc/pki, on the way to the target')
        (etc / 'pki').unlink()
        os.symlink(str(self.s.root / 'elsewhere'), str(etc / 'rhsm'))              # a link as the target itself exists
        self.refuses_vendor_state('/etc/rhsm, the target')
        shutil.rmtree(secrets)

    def test_a_vendor_source_that_is_a_link_or_a_file_stops_the_start_even_when_it_would_lead_to_the_hosts_state(self):
        self.plant(self.planted_locations()['system default'], 'vendor')
        secrets = self.rhel_secrets()
        secrets.parent.mkdir(parents=True)
        real = self.s.root / 'real-secrets'
        real.mkdir()
        for name, text in self.VENDOR_LINKS.items():
            os.symlink(text, str(real / name))
        os.symlink(str(real), str(secrets))
        self.refuses_vendor_state('not a plain directory')
        secrets.unlink()
        secrets.write_text('x')
        self.refuses_vendor_state('not a plain directory')
        secrets.unlink()

    def test_a_listing_that_cannot_be_made_or_an_entry_that_cannot_be_looked_at_refuses(self):
        if os.getuid() == 0:
            self.skipTest('root can look at anything')
        self.plant(self.planted_locations()['system default'], 'vendor')
        secrets = self.hosts_secrets()
        secrets.chmod(0)
        try:
            self.refuses_vendor_state('could not be listed')
        finally:
            secrets.chmod(0o700)
        locked = self.host_root() / 'etc/pki'
        locked.mkdir(parents=True)
        locked.chmod(0)                                                            # the target below it cannot be looked at
        try:
            self.refuses_vendor_state(('/etc/pki/entitlement could not be looked at', 'cannot be ruled out'))
        finally:
            locked.chmod(0o700)
        shutil.rmtree(secrets)

    def test_an_entry_that_cannot_be_looked_at_in_a_listable_directory_refuses(self):
        """Fix round 5 (R4-P3-2): mode 0444 lets the directory be listed but not searched, so no entry can be lstat'ed. The entry is named and the
        start is refused, not skipped (mutant u26)."""
        if os.getuid() == 0:
            self.skipTest('root can look at anything')
        secrets = self.hosts_secrets()
        secrets.chmod(0o444)
        try:
            self.assertEqual(sorted(os.listdir(secrets)), ['etc-pki-entitlement', 'redhat.repo', 'rhsm'])   # listable ...
            with self.assertRaises(PermissionError):
                os.lstat(secrets / 'rhsm')                                                                   # ... but not searchable
            message = self.refuses_vendor_state('/usr/share/rhel/secrets/etc-pki-entitlement could not be looked at (PermissionError)')
            self.assertNotIn('could not be listed', message)
        finally:
            secrets.chmod(0o700)
            shutil.rmtree(secrets)
        secrets = self.hosts_secrets()
        self.started_and_removed()                                                # control: the same directory at 0755 is accepted
        shutil.rmtree(secrets)

    def vendor_line_locations(self):
        """Every file that can carry the vendor line: the three planted locations and `$XDG_CONFIG_HOME/containers/mounts.conf`, each with the
        environment it needs."""
        xdg = self.s.root / 'xdg'
        places = [(what, path, {}) for what, path in self.planted_locations().items()]
        return places + [('XDG_CONFIG_HOME', xdg / 'containers/mounts.conf', {'XDG_CONFIG_HOME': str(xdg)})]

    def test_a_hostile_vendor_source_stops_the_start_whichever_file_carries_the_vendor_line(self):
        """Fix round 5 (R4-P3-1): the source check follows the vendor line, not the file it is in. The user's own file is the one Podman reads first
        and must be judged like the system one (mutant u16 counted the line only in the system files)."""
        for what, path, environ in self.vendor_line_locations():
            for state, needle in (('an extra file', '/usr/share/rhel/secrets/id_fake_key is not one of the vendor'),
                                  ('a vendor name that is a file', "/usr/share/rhel/secrets/rhsm is not the vendor's link"),
                                  ('a vendor link with other text', "/usr/share/rhel/secrets/redhat.repo is not the vendor's link"),
                                  ('a target that exists', '/etc/rhsm, the target'),
                                  ('the source as a link', 'not a plain directory')):
                with self.subTest(what=what, state=state), mock.patch.dict(os.environ, environ):
                    secrets = self.rhel_secrets()
                    if state == 'the source as a link':
                        secrets.parent.mkdir(parents=True, exist_ok=True)
                        (self.s.root / 'empty-dir').mkdir(exist_ok=True)
                        os.symlink(str(self.s.root / 'empty-dir'), str(secrets))
                    else:
                        self.hosts_secrets()
                        if state == 'an extra file':
                            (secrets / 'id_fake_key').write_text('SECRET')
                        elif state == 'a vendor name that is a file':
                            (secrets / 'rhsm').unlink()
                            (secrets / 'rhsm').write_text('SECRET')
                        elif state == 'a vendor link with other text':
                            (secrets / 'redhat.repo').unlink()
                            os.symlink('/etc/passwd', str(secrets / 'redhat.repo'))
                        else:
                            (self.host_root() / 'etc').mkdir()
                            (self.host_root() / 'etc/rhsm').write_text('x')
                    try:
                        self.refuses_vendor_state(needle, path)
                    finally:
                        self.remove(path)
                        if secrets.is_symlink():
                            secrets.unlink()
                        else:
                            shutil.rmtree(secrets, ignore_errors=True)
                        shutil.rmtree(self.host_root() / 'etc', ignore_errors=True)
            with self.subTest(what=what, state='control: the host\'s exact state'), mock.patch.dict(os.environ, environ):
                self.plant(path, 'vendor')
                secrets = self.hosts_secrets()
                try:
                    self.started_and_removed()
                finally:
                    self.remove(path)
                    shutil.rmtree(secrets)

    def test_a_secrets_copy_that_is_not_empty_after_init_still_stops_the_start(self):
        """The pre-check passed (the host's exact state), but the final spec's /run/secrets has a file: the read-back refuses (test_box_steps)."""
        self.plant(self.planted_locations()['system default'], 'vendor')
        secrets = self.hosts_secrets()
        try:
            self.s.set_conf({'plant_secrets': []})
            self.started_and_removed()                                             # control: Podman's copy is empty, as the pre-check says
            self.s.set_conf({'plant_secrets': ['id_fake_key']})
            message = refused(self, self.start)
            self.assertIn('/run/secrets is not empty', message)
            self.assertEqual(self.s.containers(), {}, 'the refused box was removed')
        finally:
            shutil.rmtree(secrets)

    # -- fix round 4 (R3-P3-1): two rules of check_mounts_conf that no test needed (mutants s20 and s23)
    def test_a_hash_after_a_mount_is_not_a_comment_podman_uses_the_line(self):
        """Podman trims each line and uses it when it starts with `/`; only a line whose first non-blank character is `#` is skipped."""
        for text in ('/home/x/.ssh:/run/secrets # note\n', '/home/x/.ssh:/run/secrets#\n', '/home/x/.ssh#:/run/secrets\n',
                     '/usr/share/rhel/secrets:/run/secrets # the vendor line\n', '/usr/share/rhel/secrets:/run/secrets#\n',
                     '# fine\n/home/x/.ssh:/etc/hosts #\n', '\t/home/x/.ssh:/etc/hosts\t# note\n', ' /home/x/.ssh:/run/secrets # x\n'):
            for what, path in self.planted_locations().items():
                with self.subTest(what=what, text=text):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
                    try:
                        message = refused(self, self.start)
                    finally:
                        path.unlink()
                    self.assertIn('only the vendor line', message)
                    self.assertEqual(self.s.calls(), [])
        for text in ('# a comment\n', '   # indented\n', '\t#\n', '#/home/x/.ssh:/run/secrets\n', '# one\n\n# two # three\n'):
            with self.subTest(text=text):
                path = self.planted_locations()['rootless user']
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
                try:
                    self.started_and_removed()
                finally:
                    path.unlink()

    def test_the_users_file_is_looked_for_in_the_accounts_home_and_not_in_home(self):
        """Podman runs with the HOME `host_inner_env` gives it (the password database's), so a changed `$HOME` must not move the check."""
        other = self.s.root / 'other-home'
        other.mkdir()
        user_file = self.planted_locations()['rootless user']
        self.plant(user_file)                                                      # under account_home(): the scratch home
        self.assertNotEqual(os.path.realpath(other), os.path.realpath(self.s.home))
        with mock.patch.dict(os.environ, {'HOME': str(other)}):
            message = refused(self, self.start)
            self.assertIn(str(user_file), message)
            self.assertEqual(self.s.calls(), [])
            self.assertIn(str(user_file), box.mounts_conf_files())
            self.assertNotIn(str(other), ' '.join(box.mounts_conf_files()))
        self.remove(user_file)
        hostile_elsewhere = self.plant(other / '.config/containers/mounts.conf')   # a file only $HOME leads to: Podman never reads it
        with mock.patch.dict(os.environ, {'HOME': str(other)}):
            self.started_and_removed()
        self.remove(hostile_elsewhere)

    def test_the_source_directory_matters_only_when_a_vendor_line_is_there(self):
        secrets = self.rhel_secrets()
        secrets.mkdir(parents=True)
        (secrets / 'id_fake_key').write_text('SECRET')
        self.started_and_removed()                                                  # no mounts.conf names it: Podman does not copy it

    def test_the_xdg_config_home_file_stops_the_start_too(self):
        xdg = self.s.root / 'xdg'
        path = self.plant(xdg / 'containers/mounts.conf')
        with mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': str(xdg)}):
            message = refused(self, self.start)
        self.assertIn(str(path), message)
        self.assertEqual(self.s.calls(), [])
        with mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': 'relative/xdg'}):          # a relative one is ignored, as the XDG rules say
            self.plant(self.s.root / 'relative/xdg/containers/mounts.conf')
            self.assertNotIn('relative/xdg', ' '.join(box.mounts_conf_files()))

    def test_a_distrobox_that_does_not_show_the_host_root_refuses_instead_of_guessing(self):
        with mock.patch.object(box, 'HOST_ROOT', str(self.s.root / 'no-such-root'), create=True):
            message = refused(self, box.create_box, mcp_spec(self.s), **self.ctx)
        self.assertIn('host', message)
        self.assertEqual(self.s.calls(), [])

    def test_a_file_that_cannot_be_looked_at_refuses(self):
        if os.getuid() == 0:
            self.skipTest('root can look at anything')
        locked = self.s.home / '.config/containers'
        locked.mkdir(parents=True)
        (locked / 'mounts.conf').write_text('x')
        locked.chmod(0)
        try:
            message = refused(self, self.start)
        finally:
            locked.chmod(0o700)
        self.assertIn('mounts.conf', message)
        self.assertEqual(self.s.calls(), [])

    def test_the_files_looked_at_are_exactly_these(self):
        host, home = str(self.host_root()), str(self.s.home)
        with mock.patch.object(box, 'HOST_ROOT', host, create=True), mock.patch.dict(os.environ):
            os.environ.pop('XDG_CONFIG_HOME', None)
            with mock.patch.object(box, 'use_wrapper', lambda environ=None: True):
                self.assertEqual(box.mounts_conf_files(), [host + '/usr/share/containers/mounts.conf', host + '/etc/containers/mounts.conf',
                                                           home + '/.config/containers/mounts.conf'])
            with mock.patch.object(box, 'use_wrapper', lambda environ=None: False):
                self.assertEqual(box.mounts_conf_files(), ['/usr/share/containers/mounts.conf', '/etc/containers/mounts.conf',
                                                           home + '/.config/containers/mounts.conf'])
            with mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': '/xdg'}), mock.patch.object(box, 'use_wrapper', lambda environ=None: False):
                self.assertEqual(box.mounts_conf_files()[-1], '/xdg/containers/mounts.conf')


class FiveRulesOfTheFinalSpec(StepCase):
    """R2-P3-2: five rules of box.py that the suite did not need until now. Each test fails when its rule is taken out."""

    DOC = {'StaticDir': '/home/x/.local/share/containers/storage/overlay-containers/c1/userdata',
           'ConmonPidFile': '/run/user/1000/containers/overlay-containers/c1/userdata/conmon.pid'}
    RUN = '/run/user/1000/containers/overlay-containers/c1/userdata'

    REAL = {'/run/.containerenv': '.containerenv', '/etc/hostname': 'hostname', '/etc/hosts': 'hosts', '/etc/resolv.conf': 'resolv.conf',
            '/dev/shm': 'shm', '/run/secrets': 'run/secrets'}

    def setUp(self):
        super().setUp()
        if hasattr(box, 'OCI_BIND_SOURCES'):
            patcher = mock.patch.dict(box.OCI_BIND_SOURCES, self.REAL, clear=True)      # the fixture patches the table to the fake's names
            patcher.start()
            self.addCleanup(patcher.stop)

    def problems(self, mounts, spec_mounts=()):
        spec = box.RunSpec('package', IMAGE, (box.NODE_BIN,), ())
        found, _ = box.oci_problems({'mounts': mounts}, self.DOC, box.STEPS['package'], spec, list(spec_mounts))
        return [p for p in found if p.startswith('OCI mount')]

    def overlay(self, upper, work):
        return {'destination': '/app', 'type': 'overlay', 'source': self.RUN + '/merge',
                'options': ['lowerdir=/opt/src', 'upperdir=' + upper, 'workdir=' + work, 'private']}

    # 1. the overlay's upper and work directories
    def test_the_overlay_upper_and_work_directories_are_the_containers_own(self):
        app = [box.Mount('/opt/src', '/app', 'O')]
        for base in (self.DOC['StaticDir'], self.RUN):
            self.assertEqual(self.problems([self.overlay(base + '/overlay/upper', base + '/overlay/work')], app), [])
        refusal = ["OCI mount /app is not the argv's"]
        for upper, work in (('/home/x/.ssh', self.RUN + '/w'), (self.RUN + '/u', '/home/x/.ssh'), ('/home/x/.ssh', '/home/x/.ssh'),
                            (self.RUN + '/../../c2/upper', self.RUN + '/w'), (self.RUN + '/u', self.RUN + '/../../c2/work'),
                            (self.RUN + '-evil/u', self.RUN + '/w'), (self.RUN + '/u', 'relative/work'), ('/', self.RUN + '/w'),
                            (self.RUN + '/u', self.RUN + '//w'), (self.RUN + '/u/', self.RUN + '/w')):
            with self.subTest(upper=upper, work=work):
                self.assertEqual(self.problems([self.overlay(upper, work)], app), refusal)

    # 2. the standard mounts' types
    def test_each_fixed_mount_has_its_own_type(self):
        types = {'/tmp': 'tmpfs', '/run': 'tmpfs', '/var/tmp': 'tmpfs', '/proc': 'proc', '/dev': 'tmpfs', '/sys': 'sysfs',
                 '/dev/pts': 'devpts', '/dev/mqueue': 'mqueue', '/sys/fs/cgroup': 'cgroup'}
        self.assertEqual(box.OCI_BASELINE_TYPES, types)
        for dst, kind in types.items():
            self.assertEqual(self.problems([{'destination': dst, 'type': kind, 'source': kind}]), [], dst)
            for wrong in ('bind', 'overlay', 'tmpfs', 'proc', 'sysfs', 'devpts', 'cgroup2', ''):
                if wrong != kind:
                    with self.subTest(dst=dst, wrong=wrong):
                        self.assertEqual(self.problems([{'destination': dst, 'type': wrong, 'source': '/home/x', 'options': ['bind']}]),
                                         [f'OCI mount {dst} type'])

    def test_a_tmp_bound_from_the_home_is_refused(self):
        self.assertEqual(self.problems([{'destination': '/tmp', 'type': 'bind', 'source': '/home/x/.ssh', 'options': ['bind', 'rw']}]),
                         ['OCI mount /tmp type'])

    # 3. a destination listed twice
    def test_a_destination_listed_twice_is_refused(self):
        tmp = {'destination': '/tmp', 'type': 'tmpfs', 'source': 'tmpfs'}
        hosts = {'destination': '/etc/hosts', 'type': 'bind', 'source': self.RUN + '/hosts'}
        self.assertEqual(self.problems([tmp, hosts]), [])
        self.assertEqual(self.problems([tmp, dict(tmp)]), ['OCI mount /tmp twice'])
        self.assertEqual(self.problems([hosts, dict(hosts)]), ['OCI mount /etc/hosts twice'])
        app = [box.Mount('/opt/src', '/app', 'O')]
        once = self.overlay(self.RUN + '/u', self.RUN + '/w')
        self.assertEqual(self.problems([once], app), [])
        self.assertEqual(self.problems([once, dict(once)], app), ['OCI mount /app twice'])
        argv_bind = [box.Mount('/opt/node-root', '/opt/node', 'ro,z')]
        bind = {'destination': '/opt/node', 'type': 'bind', 'source': '/opt/node-root', 'options': ['bind', 'ro']}
        self.assertEqual(self.problems([bind], argv_bind), [])
        self.assertEqual(self.problems([bind, {**bind, 'source': '/home/x'}], argv_bind), ['OCI mount /opt/node twice', "OCI mount /opt/node is not the argv's"])

    # 4. the --timeout value
    def test_the_timeout_value_is_the_steps_own(self):
        root = self.scratch_root()
        work = os.path.join(root, 'w')
        os.mkdir(work, 0o700)
        cases = (('resolve', [self.node(), box.Mount(work, '/work', 'rw,Z')], NPM_INSTALL),
                 ('package', [self.node(), self.app()], ['/opt/node/bin/node', '--version']))
        for step, mounts, command in cases:
            args = self.build(step, mounts, command)
            at = args.index('--timeout')
            wanted = str(box.STEPS[step].timeout)
            self.assertEqual(args[at + 1], wanted)
            ctx = dict(self.ctx)
            self.assertTrue(box.check_run_args(args, step=step, **ctx))
            for bad in ('999999', '1', '0', '-1', '', 'x', str(int(wanted) + 1), wanted + '0', ' ' + wanted, wanted + '\n', '0' + wanted):
                with self.subTest(step=step, bad=bad):
                    changed = list(args)
                    changed[at + 1] = bad
                    refused(self, box.check_run_args, changed, step=step, **ctx)
            equals_form = [w for k, w in enumerate(args) if k not in (at, at + 1)]
            equals_form.insert(at, f'--timeout={wanted}')
            refused(self, box.check_run_args, equals_form, step=step, **ctx)

    # 5. the sandbox refusal in check_source
    def test_a_mount_source_under_the_sandbox_root_is_refused_by_check_source_itself(self):
        work = os.path.join(self.scratch_root(), 'w')
        os.mkdir(work, 0o700)
        mounts = [self.node(), box.Mount(work, '/work', 'rw,Z')]
        self.build('resolve', mounts, NPM_INSTALL)                               # control: accepted
        with mock.patch.object(box, 'SANDBOX_NAME', '.local'):                    # the whole persistent directory is now below the sandbox root
            message = refused(self, self.build, 'resolve', mounts, NPM_INSTALL)
        self.assertIn('nothing under the sandbox directory is ever mounted', message)
