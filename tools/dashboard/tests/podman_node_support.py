"""A throwaway rootless-Podman Node box for the real probes (gated behind OC_DASHBOARD_PODMAN=1).

Node 26.13.1 is fetched once per process from the pinned URL (sha256 checked against the value r11 records), extracted into a
fresh scratch directory (never executed on the host) and mounted `:ro,Z` into the boxes. The image is the Fedora image that already
exists locally plus libatomic (which Node needs and that image lacks): one derived image built here by copying this machine's
libatomic.so.1 in (no network, no RUN step), and removed by cleanup(). Nothing is installed on the host and nothing here runs npm, node or a package on the host. Every container is `--rm` (and carries `--timeout`); `cleanup()` removes the scratch directory
and removes any container of this probe that is left.
"""
import atexit
import hashlib
import io
import os
import pathlib
import shutil
import sys
import tarfile
import tempfile
import unittest
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box  # noqa: E402

NODE_URL = 'https://nodejs.org/dist/v26.13.1/node-v26.13.1-linux-x64.tar.gz'
NODE_SHA256 = '518674de2b621728a5e4486f5fb3b7d2900bb3cc4aa97969edaa463db99f9778'
BASE_IMAGE = 'registry.fedoraproject.org/fedora:latest'
LIBATOMIC = ('/usr/lib64/libatomic.so.1.2.0', '/usr/lib64/libatomic.so.1')
NPMRC = ('registry=https://registry.npmjs.org/\nreplace-registry-host=never\nignore-scripts=true\nengine-strict=true\n'
         'save-exact=true\nallow-git=none\nallow-remote=none\nallow-file=none\nallow-directory=none\naudit=false\nfund=false\n')

_ENV = None
MARKER = ': oc-s5-probe; '
NAME_STEM = box.NAME_PREFIX + 's5probe-'          # the names this probe gives its containers start with this


class Unavailable(Exception):
    pass


def available():
    return os.environ.get('OC_DASHBOARD_PODMAN') == '1'


class NodeEnv:
    """Node 26.13.1 extracted at <root>/persistent/installs/node/26.13.1 (the persistent Node root; <root>/persistent is 0700 and
    stands in for the account directory: tests patch box.default_persistent to it) and one local image: the existing Fedora image plus libatomic, built here and
    removed by cleanup()."""

    def __init__(self):
        self.root = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))          # a directory the guard accepts as a mount source
        os.chmod(self.root, 0o700)
        self.persistent = self.root / 'persistent'
        self.node_dir = self.persistent / 'installs' / 'node' / '26.13.1'      # the persistent Node root of box.py's grammar
        self.image_id = None
        self.image_tag = box.probe_tag('libatomic')       # unique per run (random 128 bits), in the guard's probe namespace
        self.runs = 0
        self.names = []                                   # the containers this probe started, by name: the only ones it removes

    def podman(self, args, timeout=600, stdin=None):
        return box.run_command(box.host_command([box.PODMAN, *args]), timeout=timeout, stdin=stdin)

    def prepare(self):
        self.persistent.mkdir(mode=0o700)
        status, out, err = self.podman(['image', 'inspect', '--format', '{{.Id}}', BASE_IMAGE], timeout=60)
        base_id = out.decode().strip()                                      # the probe builds FROM the local image's ID (a digest-pinned or ID reference is what the guard accepts)
        if status != 0 or not box.IMAGE_ID.fullmatch(out.decode().strip()):
            raise Unavailable('the local image %s is missing: %s' % (BASE_IMAGE, err[:100]))
        # Node needs libatomic.so.1, which the Fedora image lacks: one derived image that only copies this machine's copy in
        # (no RUN step, no network, no capability); removed in cleanup()
        source = next((p for p in LIBATOMIC if os.path.isfile(p)), None)
        if source is None:
            raise Unavailable('no libatomic.so.1 on this machine')
        context = self.root / 'context'
        context.mkdir()
        shutil.copyfile(source, context / 'libatomic.so.1')
        recipe = self.root / 'Containerfile'                       # a file, never stdin: the guard reads it (no-network round 2)
        recipe.write_text('FROM %s\nCOPY libatomic.so.1 /usr/lib64/libatomic.so.1\n' % base_id)
        status, out, err = self.podman(['build', '--pull=never', '--layers=false', '--network=none', '-t', self.image_tag, '-f', str(recipe),
                                        str(context)], timeout=600)
        if status != 0:
            raise Unavailable('cannot build the probe image: %s' % err[-300:].decode('utf-8', 'replace'))
        status, out, err = self.podman(['image', 'inspect', '--format', '{{.Id}}', self.image_tag], timeout=60)
        self.image_id = out.decode().strip()
        if status != 0 or not box.IMAGE_ID.fullmatch(self.image_id):
            raise Unavailable('the probe image has no usable ID')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(NODE_URL, headers={'User-Agent': 'dashboard-probe/1'})
        try:
            data = opener.open(req, timeout=180).read(200 * 1024 * 1024)
        except OSError as exc:
            raise Unavailable('cannot fetch Node: %s' % exc)
        if hashlib.sha256(data).hexdigest() != NODE_SHA256:
            raise Unavailable('the Node tarball does not match the pinned sha256')
        stage = self.root / 'stage'
        stage.mkdir()
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
            tar.extractall(stage, filter='data')
        self.node_dir.parent.mkdir(parents=True)
        (stage / 'node-v26.13.1-linux-x64').rename(self.node_dir)
        shutil.rmtree(stage)

    def argv(self, command, work=None, network='none', env=(), name=None):
        """The `podman run` words of a probe box: box.py's fixed flags, a closed environment, the Node root :ro,Z, an optional work
        directory :rw,Z at /work, an optional name of its own (NAME_STEM...). (box.py's step grammar has no `sh -c` and no /work
        working directory, which the canaries need.)"""
        if network != 'none':
            raise unittest.SkipTest('a box with a network does not run until the egress relay lands (docs/prds/prd_l1.md): no probe starts one')
        args = ['run', *box.FIXED_FLAGS, box.NETWORK_NONE, '--timeout', str(box.CLI_TIMEOUT)]
        if name is not None:
            args += ['--name', name]
        for env_name, value in (*box.FIXED_ENV, *env):
            args += ['--env', '%s=%s' % (env_name, value)]
        args += ['-v', '%s:/opt/node:ro,z' % self.node_dir]
        if work is not None:
            args += ['-v', '%s:/work:rw,Z' % work]
        return args + [self.image_id, *command]

    def sh(self, script, work, network='none', env=(), timeout=120):
        """One `/bin/sh -c` in a box with the scratch directory at /work."""
        self.runs += 1
        name = box.probe_name('s5probe')                   # a random 128-bit suffix, never a process ID
        self.names.append(name)
        cmd = box.host_command([box.PODMAN, *self.argv(['/bin/sh', '-c', MARKER + script], work, network, env, name)])
        return box.run_command(cmd, timeout=timeout + 60)

    def leftover_containers(self):
        """Containers that still exist and that look like this probe's: every box here is --rm, so this should be empty.
        Listed only (never removed from here); the generator's boxes are named by box.py's session names, so they are found
        by their command."""
        status, out, err = self.podman(['ps', '-a', '--no-trunc', '--filter', 'name=' + box.NAME_PREFIX,
                                        '--format', '{{.ID}} {{.Names}} {{.Command}}'], timeout=60)
        return [line.split()[0] for line in out.decode().splitlines()
                if NAME_STEM in line or '/opt/gen/launch.mjs' in line or 'oc-s5-probe' in line]

    def cleanup(self):
        """Remove only what this probe started: its containers by the exact names it generated (a name the guard does not know
        was never created, and is skipped), its own image tag (never --force) and its scratch directory. Each step on its own."""
        steps = [lambda n=name: self.podman(['rm', '-f', '-t', '0', '--ignore', n], timeout=60) for name in self.names]
        if self.image_id:
            steps.append(lambda: self.podman(['rmi', self.image_tag], timeout=120))
        steps.append(lambda: box.remove_scratch_tree(str(self.root)))
        for step in steps:
            try:
                step()
            except box.PodmanRefused:
                pass
            except Exception as exc:
                sys.stderr.write('node probe cleanup step failed: %s\n' % exc)


def get():
    """The process-wide NodeEnv (prepared once). Raises Unavailable when the probe cannot run here."""
    global _ENV
    if _ENV is None:
        env = NodeEnv()
        atexit.register(env.cleanup)
        try:
            env.prepare()
        except BaseException:
            env.cleanup()
            raise
        _ENV = env
    return _ENV


def hard_cleanup():
    """For the watchdog of the test classes that use this module: remove what the probe started (by recorded name) and its
    scratch directory, each step on its own; the atexit hook does not run when the process leaves by os._exit."""
    env = _ENV
    if env is not None:
        try:
            env.cleanup()
        except Exception as exc:
            sys.stderr.write('node probe cleanup failed: %s\n' % exc)
