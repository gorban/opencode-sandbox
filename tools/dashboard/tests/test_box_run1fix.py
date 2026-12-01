"""PR 1 fix round after supervised real-Podman run 1 (2026-11-30, Podman 6.2.0, SELinux enforcing, no distrobox).

Run 1 was the first time the Podman guard met a real Podman. Nothing was damaged: every failure was a refusal or an error. Each test here
reproduces one of them with the pinned fake Podman (or a hand-built `podman inspect` document of the shape the run showed) and names the
real-Podman test it stands for. The real-Podman tests themselves stay gated (`OC_DASHBOARD_PODMAN=1`) and wait for the second supervised run."""

import ast
import io
import json
import os
import pathlib
import shutil
import signal
import time
import types
import unittest
import unittest.mock

from tools.dashboard import box, images
from tools.dashboard.images import CheckError, HostResult
from tools.dashboard.tests import test_box_podman as probes
from tools.dashboard.tests.box_support import BoundedTestCase, IMAGE, Scratch, mcp_spec
from tools.dashboard.tests.test_box import refused

ROOT = pathlib.Path(__file__).resolve().parents[3]
DRIVER = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'podman_driver.py'
REAL_NETNS_DIRECTORY = getattr(box, 'netns_directory', None)      # the unpatched function (tests patch box.netns_directory)
SID = '1' * 32
IDENT = 'c' * 64
STATIC = '/home/u/.local/share/containers/storage/overlay-containers/' + IDENT + '/userdata'
HOME_OF_OVERLAY = STATIC + '/overlay/123456789'
MERGE = HOME_OF_OVERLAY + '/merge'
# what the box.py read-back takes Podman 6 to write (the annotation values are Podman's own fixed ones: see box.ANNOTATION_VALUES)
PODMAN6_ANNOTATIONS = {'io.container.manager': 'libpod', 'io.podman.annotations.autoremove': 'TRUE', 'io.podman.annotations.init': 'FALSE',
                       'io.podman.annotations.privileged': 'FALSE', 'io.podman.annotations.publish-all': 'FALSE',
                       'org.opencontainers.image.stopSignal': '15', 'io.podman.annotations.pids-limit': '1024', 'org.systemd.property.KillSignal': '15',
                       'org.systemd.property.TimeoutStopUSec': 'uint64 10000000'}


def overlay_bind(destination, lowerdir, *, merge=MERGE, home=HOME_OF_OVERLAY, options=None):
    options = options if options is not None else f'lowerdir={lowerdir},upperdir={home}/upper,workdir={home}/work,private,userxattr'
    return f'{merge}:{destination}:{options}'


def podman_document(spec, *, mounts=None, overlay_listed=True, overlay_mount=None, overlay_binds=None, annotations=None, static=STATIC):
    """A `podman inspect` document of a box that is exactly the step, in the shape box.py takes Podman 6 to give it: the argv's bind mounts in
    `Mounts` and `Binds`, the overlay listed once in each at the merged directory of the container's own overlay, the annotations Podman itself writes.
    `overlay_mount` (a dict merged into the overlay's `Mounts` entry) and `overlay_binds` (the list of `Binds` strings of the overlay) change it."""
    step = box.STEPS[spec.step]
    wanted = list(spec.mounts if mounts is None else mounts)
    listed, binds = [], []
    for mount in wanted:
        if mount.opts == 'O':
            if overlay_listed:
                listed.append({'Type': 'bind', 'Source': MERGE, 'Destination': mount.dst, 'Mode': '', 'RW': True, **(overlay_mount or {})})
                binds += overlay_binds if overlay_binds is not None else [overlay_bind(mount.dst, mount.src)]
        else:
            options = mount.opts.split(',')
            listed.append({'Type': 'bind', 'Source': mount.src, 'Destination': mount.dst,
                           'Mode': ''.join(o for o in options if o in ('z', 'Z')), 'RW': 'rw' in options})
            binds.append(f'{mount.src}:{mount.dst}:{mount.opts},rprivate,nosuid,nodev,rbind')
    return {
        'Name': spec.name, 'Id': IDENT, 'OCIRuntime': 'crun', 'Path': spec.command[0], 'Args': list(spec.command[1:]), 'StaticDir': static,
        'ProcessLabel': 'system_u:system_r:container_t:s0:c1,c2', 'Mounts': listed,
        'Config': {'Env': [f'{n}={v}' for n, v in step.env] + ['container=oci', 'OC_DASHBOARD_CANARY=1'],
                   'Labels': {box.LABEL_KEY: spec.label.split('=', 1)[1]}, 'OpenStdin': step.interactive,
                   'Annotations': dict(PODMAN6_ANNOTATIONS if annotations is None else annotations)},
        'HostConfig': {'Binds': binds, 'NetworkMode': 'none' if step.network == 'none' else 'pasta', 'AutoRemove': True, 'CapAdd': [],
                       'Devices': [], 'Dns': [], 'DnsOptions': None, 'DnsSearch': None, 'ExtraHosts': None, 'IpcMode': 'private',
                       'PidMode': 'private', 'UTSMode': 'private', 'CgroupMode': 'private', 'UsernsMode': '', 'Privileged': False,
                       'ReadonlyRootfs': True, 'SecurityOpt': ['no-new-privileges'], 'Tmpfs': {'/tmp': 'rw'}, 'VolumesFrom': None,
                       'ShmSize': 65536000, 'Memory': 4 * 1024 ** 3, 'PidsLimit': 1024}}


class OverlayAndAnnotationsAsPodman6ListsThem(BoundedTestCase):
    """Run 1, `Canaries.test_the_exact_flags_start_boxes_that_see_what_the_design_says`: 'the box Podman built differs from the step
    (mounts differ from the argv: /app; binds differ from the argv; annotations)'. Podman 6 lists the `:O` mount in `Mounts` and `Binds`
    and writes `io.container.manager` among the annotations; the box was right and the read-back was not. Run-1 fix round 2: the accepted
    form is as narrow as is known (one entry in each list at `<StaticDir>/overlay/<n>/merge`, the options exactly the argv's lowerdir and the
    container's own upperdir and workdir), and the annotations are judged by key and value."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        self.spec = box.with_session(mcp_spec(self.s), SID)
        self.mounts = list(self.spec.mounts)
        self.app = next(m.src for m in self.mounts if m.dst == '/app')

    def problems(self, **options):
        return box.inspect_problems(podman_document(self.spec, **options), box.STEPS['mcp'], self.spec, self.mounts)

    def refused_overlay(self, label, **options):
        problems = self.problems(**options)
        with self.subTest(label):
            self.assertTrue([p for p in problems if p.startswith('mounts differ from the argv: /app [/app: Mounts')], problems)
            self.assertTrue([p for p in problems if p.startswith('binds differ from the argv [/app: Mounts')], problems)
        return problems

    def test_the_overlay_as_podman_6_is_taken_to_list_it_and_its_annotations_are_the_box(self):
        self.assertEqual(self.problems(), [])

    def test_older_podman_lists_no_overlay_in_either_list_and_that_is_the_box_too(self):
        self.assertEqual(self.problems(overlay_listed=False), [])

    def test_the_argv_source_is_no_longer_taken_for_the_overlay(self):
        """Run-1 review P3-2 (m05, m12): the first round accepted any path inside `StaticDir` or the argv's own source."""
        listing = {'overlay_mount': {'Source': self.app}, 'overlay_binds': [f'{self.app}:/app:lowerdir={self.app}']}
        self.refused_overlay('the argv source', **listing)

    def test_the_overlay_is_one_entry_at_the_exact_container_directory_form(self):
        sibling = STATIC + 'X/overlay/1/merge'
        forms = {'a host directory': '/etc', 'the home': os.path.expanduser('~'), 'nothing': '', 'relative': 'overlay/merge',
                 'another container': STATIC.replace(IDENT, 'd' * 64) + '/overlay/1/merge',
                 'a way out of the directory': STATIC + '/overlay/../../../../../etc', 'the static directory': STATIC,
                 'a sibling of the static directory': sibling, 'its config': STATIC + '/config.json', 'its secrets': STATIC + '/run/secrets',
                 'a deep path': STATIC + '/a/b/c/d', 'below the merge': MERGE + '/sub', 'no number': STATIC + '/overlay//merge',
                 'a number with a slash': STATIC + '/overlay/1/2/merge', 'the upper directory': HOME_OF_OVERLAY + '/upper'}
        for label, source in forms.items():
            self.refused_overlay(label, overlay_mount={'Source': source}, overlay_binds=[overlay_bind('/app', self.app, merge=source)])
        problems = self.refused_overlay('a sibling, through the listing text', overlay_mount={'Source': sibling},
                                        overlay_binds=[overlay_bind('/app', self.app, merge=sibling)])
        # Round 3 (R2-P3-3, x09 and x10): the same wrong sources with an upperdir and a workdir that are CONSISTENT with them, so that only the form of the
        # source can refuse them (the first round's cases made the options inconsistent too, and the options check refused them instead)
        for label, source in {'a sibling of the static directory': sibling, 'a number with a dot-dot': STATIC + '/overlay/1/../2/merge',
                              'a number with a slash': STATIC + '/overlay/1/2/merge', 'no number': STATIC + '/overlay//merge',
                              'a number that is a dot-dot': STATIC + '/overlay/../merge', 'a number with a space': STATIC + '/overlay/1 2/merge',
                              'another container, consistently': STATIC.replace(IDENT, 'd' * 64) + '/overlay/1/merge',
                              'a path outside the container, consistently': '/home/u/.ssh/overlay/1/merge'}.items():
            home = source[:-len('/merge')]
            self.refused_overlay(label + ', options consistent', overlay_mount={'Source': source},
                                 overlay_binds=[overlay_bind('/app', self.app, merge=source, home=home)])
        # Round 3, x10 again: the source is wrong and the options are the container's own exact ones (the source's number is the options' number), so that
        # nothing but the form of the source can refuse it
        for label, source in {'a sibling of the static directory, same number': STATIC + 'X/overlay/123456789/merge',
                              'a dot directory': STATIC + '/./overlay/123456789/merge', 'a doubled slash': STATIC + '//overlay/123456789/merge',
                              'a longer static directory': STATIC + 'XYZ/overlay/123456789/merge'}.items():
            self.refused_overlay(label + ', exact options', overlay_mount={'Source': source}, overlay_binds=[overlay_bind('/app', self.app, merge=source)])
        # and the good form with a number of other characters
        for number in ('1', '123456789', 'a1B2', '0'):
            home = f'{STATIC}/overlay/{number}'
            self.assertEqual(self.problems(overlay_mount={'Source': home + '/merge'},
                                           overlay_binds=[overlay_bind('/app', self.app, merge=home + '/merge', home=home)]), [], number)
        self.assertIn(sibling, ' '.join(problems))                                      # the refusal names what Podman listed
        self.assertTrue(self.problems(static=''), 'no container directory to be at')
        self.assertTrue(self.problems(static='/'))
        self.assertTrue(self.problems(static=STATIC + '/'))                              # not normalised

    def test_the_two_lists_must_agree_and_the_entry_is_the_one_podman_writes(self):
        cases = {
            'Mounts only': {'overlay_binds': []},
            'Binds only': None,
            'a Binds string for another source': {'overlay_binds': [overlay_bind('/app', self.app, merge=HOME_OF_OVERLAY.replace('1234', '9999') + '/merge')]},
            'a Binds string for another destination': {'overlay_binds': [overlay_bind('/other', self.app)]},
            'two Mounts entries': 'twice-mounts', 'two Binds strings': {'overlay_binds': [overlay_bind('/app', self.app)] * 2},
            'a volume': {'overlay_mount': {'Type': 'volume'}}, 'an overlay type': {'overlay_mount': {'Type': 'overlay'}},
            'read-only': {'overlay_mount': {'RW': False}}, 'a label mode': {'overlay_mount': {'Mode': 'Z'}}, 'RW as a string': {'overlay_mount': {'RW': 'true'}},
            'a bind without options': {'overlay_binds': [f'{MERGE}:/app']},
            'a bind with a fourth field': {'overlay_binds': [overlay_bind('/app', self.app) + ':x']},
            'another lowerdir': {'overlay_binds': [overlay_bind('/app', '/home/u')]},
            'a second lowerdir': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},lowerdir=/home/u,upperdir={HOME_OF_OVERLAY}/upper,workdir={HOME_OF_OVERLAY}/work')]},
            'an upperdir in the home': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},upperdir=/home/u/.ssh,workdir={HOME_OF_OVERLAY}/work')]},
            'a workdir in the home': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},upperdir={HOME_OF_OVERLAY}/upper,workdir=/home/u')]},
            'an upperdir of another overlay': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},upperdir={STATIC}/overlay/2/upper,workdir={HOME_OF_OVERLAY}/work')]},
            'no workdir': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},upperdir={HOME_OF_OVERLAY}/upper')]},
            'a flag nobody knows': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},upperdir={HOME_OF_OVERLAY}/upper,workdir={HOME_OF_OVERLAY}/work,shared')]},
            'an option nobody knows': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},upperdir={HOME_OF_OVERLAY}/upper,workdir={HOME_OF_OVERLAY}/work,volatile=1')]},
            'a repeated upperdir': {'overlay_binds': [overlay_bind('/app', self.app, options=f'lowerdir={self.app},upperdir={HOME_OF_OVERLAY}/upper,upperdir={HOME_OF_OVERLAY}/upper,workdir={HOME_OF_OVERLAY}/work')]},
        }
        for label, options in cases.items():
            if label == 'Binds only':
                document = podman_document(self.spec)
                document['Mounts'] = [m for m in document['Mounts'] if m['Destination'] != '/app']
            elif options == 'twice-mounts':
                document = podman_document(self.spec)
                document['Mounts'].append(dict(document['Mounts'][-1]))
            else:
                document = podman_document(self.spec, **options)
            problems = box.inspect_problems(document, box.STEPS['mcp'], self.spec, self.mounts)
            with self.subTest(label):
                self.assertTrue([p for p in problems if p.startswith('mounts differ from the argv: /app [/app: Mounts')], problems)
                self.assertTrue([p for p in problems if p.startswith('binds differ from the argv [/app: Mounts')], problems)

    def test_the_options_podman_6_may_add_to_an_overlay_are_a_closed_list(self):
        for flags in ('', ',private', ',userxattr', ',private,userxattr', ',rprivate,rbind,nosuid,nodev,rw'):
            options = f'lowerdir={self.app},upperdir={HOME_OF_OVERLAY}/upper,workdir={HOME_OF_OVERLAY}/work{flags}'
            self.assertEqual(self.problems(overlay_binds=[overlay_bind('/app', self.app, options=options)]), [], flags)

    def test_a_listing_that_names_the_overlay_prints_what_podman_listed_for_the_next_run(self):
        problems = self.problems(overlay_mount={'Source': '/etc', 'Type': 'overlay', 'RW': False}, overlay_binds=['/etc:/app:O'])
        text = ' '.join(problems)
        for needle in ("'/etc'", "'overlay'", 'False', '/etc:/app:O'):
            self.assertIn(needle, text)

    def test_every_other_mount_is_still_compared_exactly_and_a_missing_one_is_a_difference(self):
        """A user configuration's volume, a changed source, and (run-1 review m14) a bind the argv names that `Mounts` or `Binds` lacks."""
        document = podman_document(self.spec)
        document['Mounts'].append({'Type': 'bind', 'Source': '/leak', 'Destination': '/leak', 'Mode': '', 'RW': False})
        document['HostConfig']['Binds'].append('/leak:/leak:ro')
        problems = box.inspect_problems(document, box.STEPS['mcp'], self.spec, self.mounts)
        self.assertTrue([p for p in problems if p.startswith('mounts differ from the argv: /leak')], problems)
        self.assertIn('binds differ from the argv', problems)
        plain = [i for i, m in enumerate(self.mounts) if m.opts != 'O']
        self.assertTrue(plain)
        for index in plain:
            mount = self.mounts[index]
            changed = podman_document(self.spec)
            at = [i for i, m in enumerate(changed['Mounts']) if m['Destination'] == mount.dst][0]
            changed['Mounts'][at] = {**changed['Mounts'][at], 'Source': '/leak'}
            changed['HostConfig']['Binds'] = [b.replace(mount.src, '/leak', 1) if b.startswith(mount.src + ':') else b for b in changed['HostConfig']['Binds']]
            problems = box.inspect_problems(changed, box.STEPS['mcp'], self.spec, self.mounts)
            self.assertTrue([p for p in problems if p.startswith('mounts differ') and mount.dst in p], (mount.dst, problems))
            self.assertIn('binds differ from the argv', problems)
            for key in ('Mounts', 'Binds'):
                missing = podman_document(self.spec)
                if key == 'Mounts':
                    missing['Mounts'] = [m for m in missing['Mounts'] if m['Destination'] != mount.dst]
                else:
                    missing['HostConfig']['Binds'] = [b for b in missing['HostConfig']['Binds'] if not b.startswith(mount.src + ':')]
                problems = box.inspect_problems(missing, box.STEPS['mcp'], self.spec, self.mounts)
                needle = 'mounts differ from the argv: ' + mount.dst if key == 'Mounts' else 'binds differ from the argv'
                self.assertIn(needle, problems, (key, mount.dst, problems))

    def test_a_destination_the_argv_does_not_overlay_is_never_taken_for_an_overlay(self):
        """The overlay allowance is keyed by the argv's own `:O` destinations: the same listing for an argv with no overlay is a difference."""
        mounts = [m for m in self.mounts if m.opts != 'O']
        document = podman_document(self.spec)                                          # lists /app at the merged directory
        problems = box.inspect_problems(document, box.STEPS['mcp'], self.spec, mounts)
        self.assertTrue([p for p in problems if p.startswith('mounts differ from the argv: /app')], problems)

    def test_annotations_are_podmans_own_keys_with_podmans_own_values(self):
        """Run-1 review P3-3: judged by key and value, in the inspect read-back and in the final OCI spec alike. A problem names the key WITH its value."""
        self.assertEqual(self.problems(annotations=dict(PODMAN6_ANNOTATIONS)), [])
        self.assertEqual(self.problems(annotations={'io.container.manager': 'libpod'}), [])
        for stop in ('0', '9', '15', '64'):
            self.assertEqual(self.problems(annotations={'org.opencontainers.image.stopSignal': stop}), [], stop)
        for key, value in (('x', 'y'), ('run.oci.handler', 'krun'), ('io.kubernetes.cri-o.Created', 'now'), ('com.example.note', 'y'),
                           ('io.podman', 'y'), ('org.opencontainers', 'y'), ('org.opencontainers.image.title', 'x'),
                           ('io.container.manager.anything', 'libpod'), ('io.container.managerZ', 'libpod'), ('io.podman.annotations.', 'x'),
                           ('io.podman.annotations.seccomp', 'unconfined'), ('io.podman.annotations.cpu-quota', '1'),
                           ('org.systemd.property.TasksMax', 'uint64 18446744073709551615'), ('org.systemd.property.Delegate', 'true'),
                           ('org.systemd.property.MemoryMax', 'uint64 18446744073709551615'), ('org.systemd.property.', 'x'),
                           ('org.systemd.property.KillSignal.x', '15'), ('org.systemd.property.killsignal', '15'), ('io.podman.annotations.pids-limit.x', '1024')):
            with self.subTest(key):
                problems = self.problems(annotations={**PODMAN6_ANNOTATIONS, key: value})
                self.assertEqual(problems, [f'annotations: {key}={value}'], problems)
        for key, value in (('io.container.manager', 'crio'), ('io.container.manager', ''), ('io.podman.annotations.privileged', 'TRUE'),
                           ('io.podman.annotations.autoremove', 'FALSE'), ('io.podman.annotations.init', 'TRUE'),
                           ('io.podman.annotations.publish-all', 'TRUE'), ('org.opencontainers.image.stopSignal', 'SIGKILL'),
                           ('org.opencontainers.image.stopSignal', '9;'), ('org.opencontainers.image.stopSignal', '123'),
                           ('io.container.manager', 5), ('io.container.manager', None), ('io.container.manager', ['libpod'])):
            with self.subTest((key, value)):
                problems = self.problems(annotations={**PODMAN6_ANNOTATIONS, key: value})
                self.assertEqual(len(problems), 1, problems)
                self.assertTrue(problems[0].startswith(f'annotations: {key}='), problems)
        document = podman_document(self.spec)
        document['Config']['Annotations'] = ['io.container.manager']
        self.assertEqual([p for p in box.inspect_problems(document, box.STEPS['mcp'], self.spec, self.mounts) if p.startswith('annotations')], ['annotations: (not a mapping)'])
        self.assertEqual(box.annotation_problems(None), [])
        self.assertEqual(box.annotation_problems({}), [])

    def test_the_annotations_podman_6_2_writes_from_the_flags_are_accepted_with_the_values_the_flags_imply_and_no_others(self):
        """Run 2 (2026-12-01) refused `io.podman.annotations.pids-limit`, `org.systemd.property.KillSignal` and `org.systemd.property.TimeoutStopUSec`: they follow from the
        argv (`--pids-limit 1024`; the default stop signal SIGTERM, 15; the default stop timeout, 10 s, in microseconds). The run's log names the keys, not the values; the numbers
        here are the ones the argv implies, which `box.derived_annotations` computes from the flags and the test does not take from it."""
        implied = {'io.podman.annotations.pids-limit': ['1024'], 'org.systemd.property.KillSignal': ['15'],
                   'org.systemd.property.TimeoutStopUSec': ['uint64 10000000']}
        for key, values in implied.items():
            for value in values:
                self.assertEqual(self.problems(annotations={**PODMAN6_ANNOTATIONS, key: value}), [], (key, value))
        for key, values in {'io.podman.annotations.pids-limit': ['1025', '1023', '', '1024 ', ' 1024', 'unlimited', '01024', '1024\n', '-1'],
                            'org.systemd.property.KillSignal': ['9', '14', 'SIGTERM', 'int32 9', 'uint64 15', '15 ', '', 'int32 15', 'int64 15', 'uint32 15', 'int32  15', ' 15', '015', '+15', '15.0', 'int32 15 '],
                            'org.systemd.property.TimeoutStopUSec': ['10', '9000000', '10000001', 'uint64 10', 'uint64 9000000', 'uint32 10000000', '10000000 ', '', '10000000', 'int64 10000000', 'uint64  10000000', 'uint64 10000000 ', ' uint64 10000000', 'uint64 010000000', 'UINT64 10000000']}.items():
            for value in values:
                with self.subTest(key, value=value):
                    problems = self.problems(annotations={**PODMAN6_ANNOTATIONS, key: value})
                    self.assertEqual(problems, [f'annotations: {key}={value}'.replace('\n', '\\n')], problems)
        for key in implied:                                                           # a number that is not a string
            self.assertEqual(len(self.problems(annotations={**PODMAN6_ANNOTATIONS, key: int(implied[key][0].split()[-1])})), 1)
        # the values follow the flags: other flags, other numbers (the flags every box carries are `box.FIXED_FLAGS`)
        flags = ('--pids-limit', '77', '--stop-signal', 'SIGKILL', '--stop-timeout=3')
        derived = box.derived_annotations(flags)
        for key, good, bad in (('io.podman.annotations.pids-limit', '77', '1024'), ('org.systemd.property.KillSignal', '9', '15'), ('org.systemd.property.TimeoutStopUSec', 'uint64 3000000', 'uint64 10000000')):
            self.assertTrue(derived[key].fullmatch(good), key)
            self.assertFalse(derived[key].fullmatch(bad), key)
        self.assertEqual(box.derived_annotations(('--stop-signal', '15'))['org.systemd.property.KillSignal'].pattern, box.derived_annotations(())['org.systemd.property.KillSignal'].pattern)
        self.assertEqual(int(box.FIXED_FLAGS[box.FIXED_FLAGS.index('--pids-limit') + 1]), 1024)
        self.assertEqual([w for w in box.FIXED_FLAGS if w.startswith('--stop-')], ['--stop-signal=SIGTERM', '--stop-timeout=10'])      # since R2F-P3-1

    def test_the_final_oci_spec_is_held_to_the_same_annotations(self):
        step, spec = box.STEPS['mcp'], self.spec
        config = {'annotations': dict(PODMAN6_ANNOTATIONS)}
        found, _ = box.oci_problems(config, podman_document(spec), step, spec, self.mounts)
        self.assertEqual([p for p in found if 'annotations' in p], [])
        for key, value in (('org.systemd.property.TasksMax', 'uint64 1'), ('io.podman.annotations.privileged', 'TRUE'), ('org.systemd.property.KillSignal', '9'),
                           ('org.systemd.property.TimeoutStopUSec', 'uint64 1'), ('io.podman.annotations.pids-limit', '1'),
                           ('io.container.manager.x', 'libpod'), ('io.container.manager', 'crio'), ('run.oci.handler', 'krun')):
            config = {'annotations': {**PODMAN6_ANNOTATIONS, key: value}}
            found, _ = box.oci_problems(config, podman_document(spec), step, spec, self.mounts)
            self.assertEqual([p for p in found if 'annotations' in p], [f'OCI annotations: {key}={value}'], (key, found))

    def test_the_whole_box_through_create_box_with_annotations_as_podman_writes_them(self):
        """Through the real read-back (`create_box`): the fake Podman answers `inspect` with what the test patches in (it cannot know the id of a
        container's directory before it exists, so the overlay listing is judged by the unit tests above)."""
        ctx = dict(repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)
        box.Session.start(self.s.base, session_id=SID)
        self.s.set_conf({'inspect_patch': {'Config.Annotations': PODMAN6_ANNOTATIONS}})
        box.create_box(mcp_spec(self.s), **ctx)
        self.assertEqual(len(self.s.containers()), 1)
        box.remove_named(self.spec.name, deadline=time.monotonic() + 10)
        for notes, needle in (({**PODMAN6_ANNOTATIONS, 'x': 'y'}, 'annotations: x'),
                              ({**PODMAN6_ANNOTATIONS, 'org.systemd.property.TasksMax': 'uint64 1'}, 'annotations: org.systemd.property.TasksMax'),
                              ({**PODMAN6_ANNOTATIONS, 'io.podman.annotations.privileged': 'TRUE'}, 'annotations: io.podman.annotations.privileged=TRUE')):
            self.s.set_conf({'inspect_patch': {'Config.Annotations': notes}})
            with self.assertRaises(box.BoxError) as caught:
                box.create_box(mcp_spec(self.s), **ctx)
            self.assertIn(needle, str(caught.exception))
            self.assertEqual(self.s.containers(), {}, 'the refused box was removed')


class Podman62FromSupervisedRun2(BoundedTestCase):
    """Supervised run 2 (2026-12-01, Podman 6.2.0, SELinux enforcing): the read-back refused a correct box for the reasons below. The run's log names the keys and the mounts
    (`mount label mode of /opt/node`, `/opt/svelte-docs`; `annotations: io.podman.annotations.pids-limit, org.systemd.property.KillSignal, org.systemd.property.TimeoutStopUSec`, in
    inspect and in the OCI spec) but not the values Podman listed: the cases use what the argv implies and the forms the read-back now accepts; a refusal prints them."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        box.Session.start(self.s.base, session_id=SID)
        self.ctx = dict(repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)

    def spec_with_labels(self):
        return box.with_session(mcp_spec(self.s), SID)

    def mounts_listing(self, spec, mode_of):
        """`Mounts` of an inspect document as the fake builds it, with the `Mode` that `mode_of(mount)` gives for each bind mount."""
        return [{'Type': 'bind', 'Source': m.src, 'Destination': m.dst, 'Mode': mode_of(m), 'RW': 'rw' in m.opts.split(',')} for m in spec.mounts if m.opts != 'O']

    def test_the_label_mode_podman_lists_for_a_z_or_Z_mount_is_exactly_the_argvs_letter_or_empty(self):
        """Podman 6.2.0 (supervised run 3, `podman-6.2-netns-probe.txt`): for `:ro,Z` `Mode` is `Z` right after `create` and EMPTY after `init` (`z` likewise; a mount without a letter lists
        empty). `create_box` inspects after `init`; both forms are real. Nothing else: not `ro,Z`, not a list, not the other letter, not None."""
        spec = self.spec_with_labels()
        mounts = list(spec.mounts)
        labelled = {m.dst: next(o for o in m.opts.split(',') if o in ('z', 'Z')) for m in mounts if set(m.opts.split(',')) & {'z', 'Z'}}
        self.assertEqual(labelled, {'/opt/node': 'z', '/opt/svelte-docs': 'Z'})          # the two mounts of the log
        other = {'z': 'Z', 'Z': 'z'}

        def mode_problems(dst, mode):
            document = podman_document(spec)
            for item in document['Mounts']:
                if item['Destination'] == dst:
                    item['Mode'] = mode
            return [p for p in box.inspect_problems(document, box.STEPS['mcp'], spec, mounts) if p.startswith(f'mount label mode of {dst}')]
        for dst, letter in labelled.items():
            for mode in ('', letter):                                                       # after init, right after create
                self.assertEqual(mode_problems(dst, mode), [], (dst, mode))
            for mode in (f'ro,{letter}', f'{letter},ro', f'rw,{letter}', 'ro', 'rw', other[letter], f'{letter},{letter}', f'{letter}{letter}', f'{letter},{other[letter]}',
                         f' {letter}', f'{letter} ', f'{letter}\n', letter.upper() + letter.lower(), 'x', 'private', 'rprivate', None, 0, ['']):
                with self.subTest(dst=dst, mode=mode):
                    self.assertEqual(len(mode_problems(dst, mode)), 1, mode)
        # the mounts the argv gives no letter list nothing else either
        self.assertTrue(box.mount_mode_ok('', []))
        for mode in ('z', 'Z', 'ro', 'rw', 'ro,rw', None, 5, ['z'], ('',)):
            self.assertFalse(box.mount_mode_ok(mode, []), mode)
        for mode in (None, 5, ['z'], ('z',), b'z', 'ro,z', 'z,ro', 'Z'):
            self.assertFalse(box.mount_mode_ok(mode, ['z']), mode)
        self.assertTrue(box.mount_mode_ok('z', ['z']))
        self.assertTrue(box.mount_mode_ok('', ['z']))

    def test_a_refused_label_mode_prints_what_podman_listed_and_what_the_argv_says(self):
        spec = self.spec_with_labels()
        document = podman_document(spec)
        for item in document['Mounts']:
            if item['Destination'] == '/opt/node':
                item['Mode'] = 'weird'
        problems = box.inspect_problems(document, box.STEPS['mcp'], spec, list(spec.mounts))
        self.assertIn("mount label mode of /opt/node (Podman lists 'weird', the argv says 'z')", problems)

    def test_the_whole_mcp_box_with_what_podman_62_listed_passes_the_read_back_and_a_changed_value_is_refused_and_removed(self):
        """The mcp step (`/opt/svelte-docs` ro,Z; `/opt/node` ro,z; `/app` O) through `create_box` and the fake engine, with an inspect in the form Podman 6.2 gave: no label letters
        in `Mode`, the three argv-derived annotations in `Config.Annotations` and in the final spec. Before run 2's fix: 'mount label mode of /opt/svelte-docs; ... of /opt/node;
        annotations: ...; OCI annotations: ...' (run 2's refusal, test_mcp_cli...)."""
        spec = self.spec_with_labels()
        conf = {'inspect_patch': {'Mounts': self.mounts_listing(spec, lambda m: ''), 'Config.Annotations': PODMAN6_ANNOTATIONS},
                'oci_patch': {'annotations': PODMAN6_ANNOTATIONS}}
        self.s.set_conf(conf)
        box.create_box(mcp_spec(self.s), **self.ctx)
        self.assertEqual(len(self.s.containers()), 1)
        box.remove_named(spec.name, deadline=time.monotonic() + 10)
        for label, change, needle in (
                ('a killsignal that is not the stop signal', {'oci_patch': {'annotations': {**PODMAN6_ANNOTATIONS, 'org.systemd.property.KillSignal': '9'}}},
                 'OCI annotations: org.systemd.property.KillSignal=9'),
                ('another stop timeout', {'inspect_patch': {**conf['inspect_patch'], 'Config.Annotations': {**PODMAN6_ANNOTATIONS, 'org.systemd.property.TimeoutStopUSec': 'uint64 1'}}},
                 'annotations: org.systemd.property.TimeoutStopUSec=uint64 1'),
                ('the type word of an int32 kill signal (a form nobody saw), in the OCI spec', {'oci_patch': {'annotations': {**PODMAN6_ANNOTATIONS, 'org.systemd.property.KillSignal': 'int32 15'}}},
                 'OCI annotations: org.systemd.property.KillSignal=int32 15'),
                ('the type word of an int32 kill signal, in inspect', {'inspect_patch': {**conf['inspect_patch'], 'Config.Annotations': {**PODMAN6_ANNOTATIONS, 'org.systemd.property.KillSignal': 'int32 15'}}},
                 'annotations: org.systemd.property.KillSignal=int32 15'),
                ('a bare timeout without its uint64, in the OCI spec', {'oci_patch': {'annotations': {**PODMAN6_ANNOTATIONS, 'org.systemd.property.TimeoutStopUSec': '10000000'}}},
                 'OCI annotations: org.systemd.property.TimeoutStopUSec=10000000'),
                ('a bare timeout without its uint64, in inspect', {'inspect_patch': {**conf['inspect_patch'], 'Config.Annotations': {**PODMAN6_ANNOTATIONS, 'org.systemd.property.TimeoutStopUSec': '10000000'}}},
                 'annotations: org.systemd.property.TimeoutStopUSec=10000000'),
                ('a label list `ro,Z` instead of the letter', {'inspect_patch': {**conf['inspect_patch'], 'Mounts': self.mounts_listing(spec, lambda m: 'ro,Z' if m.dst == '/opt/svelte-docs' else '')}},
                 'mount label mode of /opt/svelte-docs'),
                ('another pids limit', {'oci_patch': {'annotations': {**PODMAN6_ANNOTATIONS, 'io.podman.annotations.pids-limit': '99999'}}},
                 'OCI annotations: io.podman.annotations.pids-limit=99999'),
                ('another systemd property', {'oci_patch': {'annotations': {**PODMAN6_ANNOTATIONS, 'org.systemd.property.TasksMax': 'uint64 1'}}},
                 'OCI annotations: org.systemd.property.TasksMax=uint64 1'),
                ('a label letter that is not the argv\'s', {'inspect_patch': {**conf['inspect_patch'], 'Mounts': self.mounts_listing(spec, lambda m: 'Z' if m.dst == '/opt/node' else '')}},
                 'mount label mode of /opt/node')):
            with self.subTest(label):
                self.s.set_conf({**conf, **change})
                with self.assertRaises(box.BoxError) as caught:
                    box.create_box(mcp_spec(self.s), **self.ctx)
                self.assertIn(needle, str(caught.exception))
                self.assertEqual(self.s.containers(), {}, 'the refused box was removed')

    def test_the_package_step_with_the_node_root_listed_without_its_label_letter_passes(self):
        """`Canaries.test_the_overlay_works...` and `HostileConfiguration`: the package step (`/opt/node` ro,z; `/app` O) on Podman 6.2."""
        spec = box.with_session(box.RunSpec('package', IMAGE, (box.NODE_BIN,), mounts=(box.Mount(str(self.s.node), '/opt/node', 'ro,z'), box.Mount(str(self.s.app), '/app', 'O'))), SID)
        document = podman_document(spec)
        for item in document['Mounts']:
            item['Mode'] = ''
        self.assertEqual(box.inspect_problems(document, box.STEPS['package'], spec, list(spec.mounts)), [])


    def test_the_host_ls_of_the_secrets_directory_is_refused_until_it_is_recorded_for_the_container_that_named_it(self):
        """Run 2: `HostileConfiguration.test_a_planted_mounts_conf_copies...` listed the `/run/secrets` source of the final spec with `box.host_dir_empty` and the guard answered
        'ls is `ls -A DIR` for a directory the OCI config of a container this process created named': the test helper had not recorded that directory (create_box records it
        before it lists it). The guard is right; the helper (`built()`) records what the spec named, as create_box does."""
        self.s.set_conf({'plant_secrets': ['id_fake_key']})
        spec = box.with_session(mcp_spec(self.s), SID)
        args = box.build_run_args(spec, session=SID, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node)
        for words in (args, ['init', spec.name]):
            status, _, err = box.run_command(box.host_command([box.PODMAN, *words]), timeout=30)
            self.assertEqual(status, 0, err)
        status, out, _ = box.run_command(box.host_command([box.PODMAN, 'inspect', '--type', 'container', '--format', 'json', spec.name]), timeout=30)
        document = json.loads(out.decode())[0]
        path = box.record_oci_config(document, spec.name)
        status, text, _ = box.run_command(box.host_command(['/usr/bin/cat', path]), timeout=30)
        problems, sources = box.oci_problems(json.loads(text.decode()), document, box.STEPS['mcp'], spec, list(spec.mounts))
        self.assertEqual(len(sources), 1, problems)
        with self.assertRaisesRegex(box.PodmanRefused, 'ls is `ls -A DIR` for a directory the OCI config of a container this process created named'):
            box.host_dir_empty(sources[0])                                                        # not recorded: refused, as in run 2
        with self.assertRaises(box.PodmanRefused):
            box.record_read_path('dir', 'oc-dashboard-' + '2' * 32, sources[0])                    # and not for a container this process did not create
        box.record_read_path('dir', spec.name, sources[0])
        self.assertFalse(box.host_dir_empty(sources[0]))                                          # recorded: the copy of the operator's file is there
        for other in (os.path.dirname(sources[0]), '/etc', sources[0] + '/..'):
            with self.assertRaises(box.PodmanRefused, msg=other):
                box.host_command(['/usr/bin/ls', '-A', other])


def what_podman_writes(argv, operator_stop_timeout):
    """The two annotations Podman 6.2 derives from how a box is stopped, as a model of Podman and not of box.py: the value of `--stop-timeout=N` and `--stop-signal=NAME` in the
    create argv when it has them, else what the operator's containers.conf (`stop_timeout`) and Podman's default say. Written independently of `box.derived_annotations`."""
    timeout = next((int(word.split('=', 1)[1]) for word in argv if word.startswith('--stop-timeout=')), operator_stop_timeout)
    name = next((word.split('=', 1)[1] for word in argv if word.startswith('--stop-signal=')), 'SIGTERM')
    return {**PODMAN6_ANNOTATIONS, 'org.systemd.property.KillSignal': f'{int(signal.Signals[name])}',
            'org.systemd.property.TimeoutStopUSec': f'uint64 {timeout * 1_000_000}'}


class StopFlagsAreTheBoxesOwn(BoundedTestCase):
    """R2F-P3-1: without `--stop-signal` and `--stop-timeout`, Podman derives `org.systemd.property.KillSignal` and `TimeoutStopUSec` from the image and from the operator's
    containers.conf `[engine] stop_timeout`, so an operator with a `stop_timeout` other than Podman's 10 s had every box refused by the read-back. The fix is at the root: every box
    carries both flags (box.FIXED_FLAGS), so the annotations are the argv's own, whatever the operator's configuration says."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        box.Session.start(self.s.base, session_id=SID)
        self.ctx = dict(repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)
        self.spec = box.with_session(mcp_spec(self.s), SID)
        self.argv = box.build_run_args(self.spec, **self.ctx)

    def mounts_listing(self):
        return [{'Type': 'bind', 'Source': m.src, 'Destination': m.dst, 'Mode': '', 'RW': 'rw' in m.opts.split(',')} for m in self.spec.mounts if m.opts != 'O']

    def set_annotations(self, inspect_annotations, oci_annotations=None):
        self.s.set_conf({'inspect_patch': {'Mounts': self.mounts_listing(), 'Config.Annotations': inspect_annotations},
                         'oci_patch': {'annotations': oci_annotations or inspect_annotations}})

    def test_every_box_argv_carries_both_flags_once(self):
        self.assertEqual([w for w in self.argv if w.startswith('--stop-')], ['--stop-signal=SIGTERM', '--stop-timeout=10'])
        self.assertEqual([w for w in box.FIXED_FLAGS if w.startswith('--stop-')], ['--stop-signal=SIGTERM', '--stop-timeout=10'])

    def test_the_expected_values_follow_from_those_flags(self):
        derived = box.derived_annotations(box.FIXED_FLAGS)
        self.assertTrue(derived['org.systemd.property.KillSignal'].fullmatch('15'))
        self.assertTrue(derived['org.systemd.property.TimeoutStopUSec'].fullmatch('uint64 10000000'))
        self.assertTrue(box.ANNOTATION_VALUES['org.systemd.property.TimeoutStopUSec'].fullmatch('uint64 10000000'))
        self.assertFalse(box.ANNOTATION_VALUES['org.systemd.property.TimeoutStopUSec'].fullmatch('10000000'))          # the form Podman 6.2.0 was seen to write, nothing looser
        self.assertFalse(box.ANNOTATION_VALUES['org.systemd.property.KillSignal'].fullmatch('int32 15'))
        self.assertFalse(box.ANNOTATION_VALUES['org.systemd.property.TimeoutStopUSec'].fullmatch('uint64 30000000'))
        changed = box.derived_annotations(('--stop-signal=SIGKILL', '--stop-timeout=30'))
        self.assertTrue(changed['org.systemd.property.KillSignal'].fullmatch('9'))
        self.assertTrue(changed['org.systemd.property.TimeoutStopUSec'].fullmatch('uint64 30000000'))

    def test_an_operator_stop_timeout_no_longer_refuses_the_box(self):
        """The operator's `stop_timeout` is modelled by `what_podman_writes` (it counts only when the argv has no `--stop-timeout`). Before the fix 30, 0, 600 and 1 refused the box with
        'annotations: org.systemd.property.TimeoutStopUSec=uint64 30000000' (inspect and OCI)."""
        for operator in (10, 30, 0, 600, 1, 3600):
            with self.subTest(stop_timeout=operator):
                self.set_annotations(what_podman_writes(self.argv, operator))
                box.create_box(mcp_spec(self.s), **self.ctx)
                self.assertEqual(len(self.s.containers()), 1)
                box.remove_named(self.spec.name, deadline=time.monotonic() + 10)

    def test_a_different_annotation_value_is_still_refused_and_the_box_removed(self):
        good = what_podman_writes(self.argv, 30)
        for label, key, value in (('the operator\'s timeout written in spite of the flag', 'org.systemd.property.TimeoutStopUSec', 'uint64 30000000'),
                                  ('a timeout of zero', 'org.systemd.property.TimeoutStopUSec', 'uint64 0'),
                                  ('a kill signal other than SIGTERM', 'org.systemd.property.KillSignal', 'int32 9'),
                                  ('a bare kill signal that is not 15', 'org.systemd.property.KillSignal', '9')):
            for where in ('inspect', 'oci'):
                with self.subTest(label, where=where):
                    wrong = {**good, key: value}
                    self.set_annotations(wrong if where == 'inspect' else good, wrong if where == 'oci' else good)
                    with self.assertRaises(box.BoxError) as caught:
                        box.create_box(mcp_spec(self.s), **self.ctx)
                    self.assertIn(f'annotations: {key}={value}', str(caught.exception))
                    self.assertEqual(self.s.containers(), {}, 'the refused box was removed')

    def accepted(self, args):
        box.check_run_args(args, step='mcp', **{**self.ctx})

    def test_the_step_grammar_takes_exactly_the_two_flags(self):
        self.accepted(self.argv)
        position = self.argv.index('--stop-signal=SIGTERM')
        for label, change in (
                ('no signal', lambda a: [w for w in a if not w.startswith('--stop-signal')]),
                ('no timeout', lambda a: [w for w in a if not w.startswith('--stop-timeout')]),
                ('another timeout', lambda a: [('--stop-timeout=30' if w.startswith('--stop-timeout') else w) for w in a]),
                ('timeout 0', lambda a: [('--stop-timeout=0' if w.startswith('--stop-timeout') else w) for w in a]),
                ('another signal', lambda a: [('--stop-signal=SIGKILL' if w.startswith('--stop-signal') else w) for w in a]),
                ('a number for the signal', lambda a: [('--stop-signal=15' if w.startswith('--stop-signal') else w) for w in a]),
                ('the separate form', lambda a: [*a[:position], '--stop-signal', 'SIGTERM', *a[position + 1:]]),
                ('the signal twice', lambda a: [*a[:position], '--stop-signal=SIGTERM', *a[position:]]),
                ('the timeout twice', lambda a: [*a[:position], '--stop-timeout=10', *a[position:]]),
                ('the timeout of the operator beside ours', lambda a: [*a[:position], '--stop-timeout=30', *a[position:]])):
            with self.subTest(label):
                refused(self, self.accepted, change(self.argv))

class Run3CanaryNetworkNamespaceJoinedByPath(BoundedTestCase):
    """Supervised run 3 (2026-12-01): `Canaries.test_the_exact_flags_start_boxes_that_see_what_the_design_says` failed in `create_box` with
    "refused: the box Podman built differs from the step ('OCI namespace joined by path')". A pasta box's network namespace is one Podman created itself, and the final OCI spec names it by path.
    The log does not print the path; its form comes from Podman's source (`box.netns_path_problem`): `$XDG_RUNTIME_DIR/netns/netns-<uuid>`, and `NetworkSettings.SandboxKey` of `podman inspect` is the same string.
    The one path accepted is that, for the network namespace of a pasta box, and nothing else."""

    NAME = 'netns-0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0'
    JOINED = 'OCI namespace joined by path'

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        box.Session.start(self.s.base, session_id=SID)
        self.ctx = dict(repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)
        self.directory = str(self.s.base / 'netns')
        os.mkdir(self.directory, 0o700)
        patch = unittest.mock.patch.object(box, 'netns_directory', lambda: self.directory, create=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.path = f'{self.directory}/{self.NAME}'
        pathlib.Path(self.path).write_bytes(b'')

    def pasta_spec(self):
        return box.RunSpec('canary-pasta', IMAGE, ('/bin/bash', '-c', box.CANARY_SCRIPT.replace('__PORT__', '9').replace('__CONTROL__', box.CANARY_CONTROL_ADDRESS)))

    def namespaces(self, **paths):
        return [{'type': t, **({'path': paths[t]} if t in paths else {})} for t in ('pid', 'network', 'ipc', 'uts', 'mount', 'cgroup')]

    def conf(self, *, sandbox=True, **paths):
        conf = {'oci_patch': {'linux.namespaces': self.namespaces(**paths)}}
        if sandbox:
            conf['inspect_patch'] = {'NetworkSettings': {'SandboxKey': paths.get('network', self.path) if sandbox is True else sandbox}}
        return conf

    def create(self, spec, conf):
        self.s.set_conf(conf)
        return box.create_box(spec, **self.ctx)

    def refused(self, spec, conf):
        self.s.set_conf(conf)
        message = refused(self, box.create_box, spec, **self.ctx)
        self.assertIn(self.JOINED, message)
        self.assertEqual(self.s.containers(), {}, 'the refused box was removed')
        return message

    def test_the_network_namespace_of_a_pasta_box_at_podmans_netns_path_is_accepted(self):
        self.create(self.pasta_spec(), self.conf(network=self.path))
        self.assertEqual(len(self.s.containers()), 1)

    def test_the_same_path_for_a_box_without_a_network_is_refused(self):
        self.refused(mcp_spec(self.s), self.conf(network=self.path))

    def test_no_other_path_namespace_or_form_is_accepted(self):
        uid = os.getuid()
        for label, paths in (
                ('the namespace of a process', {'network': '/proc/1/ns/net'}), ('the namespace of the caller', {'network': '/proc/self/ns/net'}),
                ('a host path', {'network': '/home/user/.ssh/netns-0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0'}),
                ('the root netns directory', {'network': f'/run/netns/{self.NAME}'}),
                ('another user\'s directory', {'network': f'/run/user/{uid + 1}/netns/{self.NAME}'}),
                ('a name that is not Podman\'s', {'network': f'{self.directory}/netns-x'}),
                ('upper-case hex', {'network': f'{self.directory}/{self.NAME.upper()}'}),
                ('a name with a suffix', {'network': f'{self.path}.x'}),
                ('a trailing newline', {'network': self.path + '\n'}),
                ('a `..` in the path', {'network': f'{self.directory}/../netns/{self.NAME}'}),
                ('a subdirectory', {'network': f'{self.directory}/sub/{self.NAME}'}),
                ('the directory itself', {'network': self.directory}),
                ('an empty-looking name', {'network': f'{self.directory}/netns-'}),
                ('the pid namespace at the netns path', {'pid': self.path, 'network': self.path}),
                ('the ipc namespace at the netns path', {'ipc': self.path}), ('the mount namespace at the netns path', {'mount': self.path}),
                ('the uts namespace at the netns path', {'uts': self.path}), ('the cgroup namespace at the netns path', {'cgroup': self.path}),
                ('the network and one more', {'network': self.path, 'uts': '/proc/1/ns/uts'})):
            with self.subTest(label):
                planted = paths.get('network', '')           # the file is there in every case that can have one: only the form refuses
                if os.path.dirname(planted) == self.directory and not os.path.lexists(planted):
                    pathlib.Path(planted).write_bytes(b'')
                self.refused(self.pasta_spec(), self.conf(sandbox=paths.get('network', self.path), **paths))

    def test_the_path_must_be_the_one_inspect_names_as_the_sandbox(self):
        for label, sandbox in (('inspect names nothing', False), ('inspect names a process namespace', '/proc/1/ns/net'), ('inspect names another file of the directory', f'{self.directory}/netns-ffffffff-ffff-ffff-ffff-ffffffffffff'),
                               ('inspect names an empty string', '')):
            with self.subTest(label):
                conf = self.conf(sandbox=sandbox, network=self.path)
                if sandbox is False:
                    conf.pop('inspect_patch', None)
                message = self.refused(self.pasta_spec(), conf)
                self.assertIn('sandbox', message)

    def test_the_path_must_be_a_plain_file_in_a_real_directory_of_this_user(self):
        link = f'{self.directory}/netns-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        os.symlink('/proc/1/ns/net', link)
        os.mkdir(f'{self.directory}/netns-bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')
        for label, path in (('a link to a process namespace', link), ('a directory', f'{self.directory}/netns-bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'),
                            ('a file that is not there', f'{self.directory}/netns-cccccccc-cccc-cccc-cccc-cccccccccccc')):
            with self.subTest(label):
                self.refused(self.pasta_spec(), self.conf(network=path))
        with self.subTest('the directory is a link'):
            real = self.directory + '-real'
            os.rename(self.directory, real)
            os.symlink(real, self.directory)
            self.refused(self.pasta_spec(), self.conf(network=self.path))

    def test_the_refusal_names_the_path_and_the_reason(self):
        message = self.refused(self.pasta_spec(), self.conf(sandbox='/x', network=self.path))
        self.assertIn(f"inspect names '/x' as the sandbox, not '{self.path}'", message)
        message = self.refused(mcp_spec(self.s), self.conf(network=self.path))
        self.assertIn('this step has no pasta network', message)

    def test_the_real_directory_is_the_users_own_runtime_directory(self):
        self.assertEqual(REAL_NETNS_DIRECTORY(), f"/run/user/{os.getuid()}/netns")


class Run3VendorSecretsMountOfTheHostIsTheAcceptedLine(BoundedTestCase):
    """Supervised run 3: `HostileConfiguration.test_the_pinned_override_defeats_a_hostile_user_configuration` expected no `/run/secrets` source in the final OCI spec and got
    ['/tmp/oc-box-real-84sf1xin/run/overlay-containers/11a337f3255b733faf2fcd3434c97f0a8b5879ab75cf4acaf05d9b32c5eb305a/userdata/run/secrets']: the vendor mounts.conf line
    `/usr/share/rhel/secrets:/run/secrets`, which `box.check_mounts_conf` accepts while its source copies nothing, materialised by Podman in the container's own userdata. box.py's read-back
    already treats it as that (it returns the source for `create_box` to list, and `create_box` requires it empty); the test's expectation was wrong, so it now excludes exactly that."""

    USERDATA = '/tmp/oc-box-real-84sf1xin/run/overlay-containers/11a337f3255b733faf2fcd3434c97f0a8b5879ab75cf4acaf05d9b32c5eb305a/userdata'
    SOURCE = USERDATA + '/run/secrets'

    def document(self):
        return {'StaticDir': self.USERDATA, 'ConmonPidFile': self.USERDATA + '/conmon.pid'}

    def test_the_source_of_the_log_is_the_one_the_test_now_accepts_and_no_other(self):
        self.assertEqual(probes.secrets_sources_problems([self.SOURCE], self.document()), [])
        self.assertEqual(probes.secrets_sources_problems([], self.document()), [])
        for label, sources in (('the operator\'s directory', ['/usr/share/rhel/secrets']), ('a host path', ['/home/user/.ssh']),
                               ('another container\'s userdata', [self.SOURCE.replace('11a337f3', '22b448f4')]),
                               ('a `..`', [self.USERDATA + '/run/../run/secrets']), ('the userdata itself', [self.USERDATA]),
                               ('twice', [self.SOURCE, self.SOURCE]), ('one more', [self.SOURCE, '/etc/secrets']), ('a sub-path', [self.SOURCE + '/x'])):
            with self.subTest(label):
                self.assertTrue(probes.secrets_sources_problems(sources, self.document()), sources)

    def test_the_read_back_lists_exactly_that_source_and_refuses_any_other(self):
        spec = box.with_session(box.RunSpec('package', 'ab' * 32, (box.NODE_BIN,), (box.Mount('/x/node', '/opt/node', 'ro,z'), box.Mount('/x/app', '/app', 'O'))), SID)
        mounts = list(spec.mounts)
        document = {**self.document(), 'GraphDriver': {}}
        step = box.STEPS['package']

        def config(source):
            return {'process': {}, 'mounts': [{'destination': '/run/secrets', 'type': 'bind', 'source': source, 'options': ['bind', 'ro']}]}
        problems, sources = box.oci_problems(config(self.SOURCE), document, step, spec, mounts)
        self.assertEqual(sources, [self.SOURCE])
        self.assertFalse([p for p in problems if 'run/secrets' in p or '/run/secrets' in p], problems)
        for other in ('/usr/share/rhel/secrets', '/home/user/.ssh', self.USERDATA + '/run/../x', '/tmp/oc-box-real-84sf1xin/run/overlay-containers/zz/userdata/run/secrets'):
            problems, sources = box.oci_problems(config(other), document, step, spec, mounts)
            self.assertEqual(sources, [], other)
            self.assertIn('OCI mount /run/secrets source', problems, other)

    def test_a_planted_mounts_conf_is_still_refused_and_only_the_vendor_line_is_accepted(self):
        with Scratch() as scratch:
            conf = pathlib.Path(scratch.base) / 'mounts.conf'
            for text, accepted in ((box.MOUNTS_CONF_VENDOR_LINE + '\n', True), ('# comment\n\n', True),
                                   ('/home/user/.ssh:/run/secrets\n', False), ('/usr/share/rhel/secrets:/etc/x\n', False),
                                   (box.MOUNTS_CONF_VENDOR_LINE + '\n/home/user/.ssh:/root/.ssh\n', False), (box.MOUNTS_CONF_VENDOR_LINE + ' \n', False)):
                conf.write_text(text)
                with self.subTest(text=text), unittest.mock.patch.object(box, 'mounts_conf_files', lambda: [str(conf)]), \
                        unittest.mock.patch.object(box, 'check_vendor_secrets_source', lambda: None):
                    if accepted:
                        box.check_mounts_conf()
                    else:
                        refused(self, box.check_mounts_conf)


class Run3ObservedFormsAreTheOnlyOnes(BoundedTestCase):
    """R3F-P3-1: Podman 6.2.0 was seen to list (supervised run 3, `podman-6.2-netns-probe.txt`, `podman-6.2-annotation-probe.txt`): `HostConfig.NetworkMode` exactly `pasta` for the box's own
    `--network=pasta:--map-guest-addr,none` (the options are not included); the mount `Mode` `Z` right after `create` and empty after `init`; `KillSignal` `15`, `TimeoutStopUSec` `uint64 10000000`
    and `pids-limit` `1024` after `init`. The read-back accepts those and no near-form (the near-forms of the annotations and the mode are in the tests above)."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        box.Session.start(self.s.base, session_id=SID)
        self.ctx = dict(repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node, session=SID)
        self.spec = box.with_session(box.RunSpec('canary-pasta', IMAGE, ('/bin/bash', '-c', box.CANARY_SCRIPT.replace('__PORT__', '9').replace('__CONTROL__', box.CANARY_CONTROL_ADDRESS))), SID)
        self.mcp = box.with_session(mcp_spec(self.s), SID)

    def mode_problems(self, spec, mode, step):
        document = podman_document(spec, mounts=[])
        document['HostConfig']['NetworkMode'] = mode
        return [p for p in box.inspect_problems(document, box.STEPS[step], spec, list(spec.mounts)) if p.startswith('network mode')]

    def test_the_constant_is_the_name_podman_lists_for_the_pasta_argv(self):
        self.assertEqual(box.PASTA_NETWORK_MODE, 'pasta')
        self.assertEqual(box.NETWORK_PASTA, '--network=pasta:--map-guest-addr,none')

    def test_a_pasta_box_lists_exactly_pasta(self):
        self.assertEqual(self.mode_problems(self.spec, 'pasta', 'canary-pasta'), [])
        for mode in ('pasta:--map-guest-addr,none', 'pasta:', 'pasta ', ' pasta', 'pasta\n', 'pastax', 'pasta2', 'Pasta', 'PASTA', 'pasta,none', 'bridge', 'slirp4netns', 'host', 'none', '', None,
                     'ns:/proc/1/ns/net', 'container:x', 'private', 'default'):
            with self.subTest(mode=mode):
                problems = self.mode_problems(self.spec, mode, 'canary-pasta')
                self.assertEqual(len(problems), 1, mode)
                self.assertIn(f'(Podman lists {ascii(str(mode))})', problems[0])

    def test_a_box_without_a_network_lists_exactly_none(self):
        self.assertEqual(self.mode_problems(self.mcp, 'none', 'mcp'), [])
        for mode in ('pasta', 'None', 'none ', 'nonex', 'bridge', 'host', '', None):
            with self.subTest(mode=mode):
                self.assertEqual(len(self.mode_problems(self.mcp, mode, 'mcp')), 1, mode)

    def test_the_whole_pasta_box_through_create_box(self):
        self.s.set_conf({})
        box.create_box(self.spec, **self.ctx)
        self.assertEqual(len(self.s.containers()), 1)
        box.remove_named(self.spec.name, deadline=time.monotonic() + 10)
        self.s.set_conf({'inspect_patch': {'HostConfig.NetworkMode': 'pasta:--map-guest-addr,none'}})
        message = refused(self, box.create_box, self.spec, **self.ctx)
        self.assertIn("network mode (Podman lists 'pasta:--map-guest-addr,none')", message)
        self.assertEqual(self.s.containers(), {}, 'the refused box was removed')


class Podman62McpLauncher(BoundedTestCase):
    """Run 2: the five `McpThroughTheRealPath` probes failed with empty output (`b''`: the driver child had ended) and no session lock to look for. Their common cause is the read-back
    refusing the box before it started (the one-shot `mcp-cli` probe shows the refusal text on the child's stderr): the launcher exits, nothing is relayed. The driver, the voucher and
    the stdio were not at fault: no 'not taken over' line, and the refusal is the one of `create_box`. With the annotations Podman 6.2 wrote, the launcher refuses and relays nothing;
    with them accepted it starts the box and relays the requests."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()

    def run_launcher(self, conf, lines=b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'):
        self.s.set_conf(conf)
        out = io.BytesIO()
        status = box.cmd_mcp([], client_in=io.BytesIO(lines), client_out=out)
        return status, out.getvalue()

    def test_the_launcher_relays_when_the_annotations_are_the_ones_the_flags_imply_and_relays_nothing_when_one_is_not(self):
        lines = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        conf = {'inspect_patch': {'Config.Annotations': PODMAN6_ANNOTATIONS}, 'oci_patch': {'annotations': PODMAN6_ANNOTATIONS}}
        self.assertEqual(self.run_launcher(conf, lines), (0, lines))
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
        for notes in ({**PODMAN6_ANNOTATIONS, 'org.systemd.property.TimeoutStopUSec': 'uint64 99'}, {**PODMAN6_ANNOTATIONS, 'org.systemd.property.TasksMax': 'uint64 5'}):
            with self.assertRaises(box.BoxError) as caught:
                self.run_launcher({'inspect_patch': {'Config.Annotations': notes}, 'oci_patch': {'annotations': notes}}, lines)
            self.assertIn('annotations: org.systemd.property.', str(caught.exception))
            self.assertEqual(self.s.starts()[1:], [])
            self.assertEqual(self.s.containers(), {})
            self.assertEqual(os.listdir(self.s.base / 'sessions'), [])


    def test_the_real_podman_helper_records_the_directories_the_spec_named_before_it_lists_them(self):
        """`HostileConfiguration.built()` (a real-Podman test, gated) is the one place that lists such a directory by hand; it records what `oci_problems` returned, as create_box does."""
        tree = ast.parse((ROOT / 'tools' / 'dashboard' / 'tests' / 'test_box_podman.py').read_text())
        built = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'built')
        calls = [c for c in ast.walk(built) if isinstance(c, ast.Call) and getattr(c.func, 'attr', '') == 'record_read_path' and c.args and getattr(c.args[0], 'value', '') == 'dir']
        self.assertEqual(len(calls), 1)
        lines = {c.lineno for c in ast.walk(built) if isinstance(c, ast.Call) and getattr(c.func, 'attr', '') == 'oci_problems'}
        self.assertTrue(lines and calls[0].lineno > min(lines))


class TheOciConfigIsReadOnlyThroughWhatInspectNamed(BoundedTestCase):
    """Run 1, six `HostileConfiguration` errors: 'cat reads only the OCI config.json that `podman inspect` of a container this process
    created named'. The test helper asked the host's `cat` for `OCIConfigPath` without recording it; `create_box` always did. Both now read
    through `box.record_oci_config`, which records the path only for the document of a container this process created: its `Name` is that
    container's, its `Id` is 64 hex, its `StaticDir` ends in `<Id>/userdata` and `OCIConfigPath` is exactly `<StaticDir>/config.json`; it raises
    otherwise (run-1 review P3-1)."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        box.Session.start(self.s.base, session_id=SID)
        self.spec = box.with_session(mcp_spec(self.s), SID)
        # the way the real-Podman probes (`HostileConfiguration.built`) make a box: create, init, inspect by hand, without `create_box`, which
        # records the path of the OCI config itself
        args = box.build_run_args(self.spec, session=SID, repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node)
        for words in (args, ['init', self.spec.name]):
            status, _, err = box.run_command(box.host_command([box.PODMAN, *words]), timeout=30)
            self.assertEqual(status, 0, err)
        status, out, _ = box.run_command(box.host_command([box.PODMAN, 'inspect', '--type', 'container', '--format', 'json', self.spec.name]),
                                         timeout=30)
        self.assertEqual(status, 0)
        self.document = json.loads(out.decode())[0]

    def cat(self, path):
        return box.host_command(['/usr/bin/cat', path])

    def refuses(self, document, name=None, label=''):
        with self.subTest(label):
            with self.assertRaises(box.PodmanRefused):
                box.record_oci_config(document, self.spec.name if name is None else name)
            with self.assertRaises(box.PodmanRefused):
                self.cat(document.get('OCIConfigPath') or '/x/config.json')

    def test_cat_of_what_inspect_named_is_refused_until_it_is_recorded_and_then_that_file_only(self):
        path = self.document['OCIConfigPath']
        self.assertTrue(os.path.isfile(path))
        # a container's config.json is in the box's own directory; the refusal of run 1 is the state before the record
        with self.assertRaises(box.PodmanRefused) as caught:
            self.cat(path)
        self.assertIn('cat reads only the OCI config.json', str(caught.exception))
        self.assertEqual(box.record_oci_config(self.document, self.spec.name), path)
        status, text, err = box.run_command(self.cat(path), timeout=30)
        self.assertEqual(status, 0, err)
        self.assertEqual(json.loads(text.decode())['ociVersion'], '1.0.2')
        for other in (path + 'x', os.path.dirname(path) + '/other.json', os.path.dirname(os.path.dirname(path)) + '/config.json',
                      '/etc/passwd', os.path.dirname(path) + '/../userdata/config.json'):
            with self.assertRaises(box.PodmanRefused, msg=other):
                self.cat(other)

    def test_a_document_that_is_not_this_containers_or_names_another_place_is_refused_and_nothing_is_recorded(self):
        document, static = self.document, self.document['StaticDir']
        ident = document['Id']
        self.assertTrue(static.endswith('/' + ident + '/userdata'))
        scratch_home = os.path.dirname(os.path.dirname(os.path.dirname(static)))
        cases = {
            'another container\'s name': ({**document, 'Name': 'oc-dashboard-' + '2' * 32}, None),
            'no name': ({k: v for k, v in document.items() if k != 'Name'}, None),
            'no id': ({k: v for k, v in document.items() if k != 'Id'}, None),
            'an id that is not hex': ({**document, 'Id': 'z' * 64}, None),
            'a short id': ({**document, 'Id': ident[:12]}, None),
            'the id of another container': ({**document, 'Id': 'e' * 64}, None),
            'an id that is not hex, the directory named for it': ({**document, 'Id': 'z' * 64, 'StaticDir': os.path.dirname(os.path.dirname(static)) + '/' + 'z' * 64 + '/userdata', 'OCIConfigPath': os.path.dirname(os.path.dirname(static)) + '/' + 'z' * 64 + '/userdata/config.json'}, None),
            'no static directory': ({k: v for k, v in document.items() if k != 'StaticDir'}, None),
            'the root as static directory': ({**document, 'StaticDir': '/', 'OCIConfigPath': '/config.json'}, None),
            'the home as static directory': ({**document, 'StaticDir': scratch_home, 'OCIConfigPath': scratch_home + '/config.json'}, None),
            'a static directory that is not the id\'s userdata': ({**document, 'StaticDir': os.path.dirname(static), 'OCIConfigPath': os.path.dirname(static) + '/config.json'}, None),
            'a static directory with a slash at the end': ({**document, 'StaticDir': static + '/'}, None),
            'a relative static directory': ({**document, 'StaticDir': static.lstrip('/')}, None),
            'a path outside': ({**document, 'OCIConfigPath': '/etc/passwd'}, None),
            'a sibling directory': ({**document, 'OCIConfigPath': static + 'X/config.json'}, None),
            'a deep path': ({**document, 'OCIConfigPath': static + '/overlay/1/merge/config.json'}, None),
            'another file': ({**document, 'OCIConfigPath': static + '/hostname'}, None),
            'the directory': ({**document, 'OCIConfigPath': static + '/'}, None),
            'not normalised': ({**document, 'OCIConfigPath': static + '/../userdata/config.json'}, None),
            'empty': ({**document, 'OCIConfigPath': ''}, None),
            'not a document': ('x', None),
            'a name this process did not create': ({**document, 'Name': 'oc-dashboard-' + '2' * 32}, 'oc-dashboard-' + '2' * 32)}
        for label, (changed, name) in cases.items():
            if not isinstance(changed, dict):
                with self.subTest(label), self.assertRaises(box.PodmanRefused):
                    box.record_oci_config(changed, self.spec.name)
                continue
            self.refuses(changed, name, label)
        with self.assertRaises(box.PodmanRefused):                                       # the real path was never recorded by any of them
            self.cat(document['OCIConfigPath'])

    def test_a_container_this_process_did_not_create_is_never_read(self):
        stranger = box.NAME_PREFIX + '2' * 32
        with self.assertRaises(box.PodmanRefused):
            box.record_oci_config({**self.document, 'Name': stranger}, stranger)
        with self.assertRaises(box.PodmanRefused):
            self.cat(self.document['OCIConfigPath'])


class ThePositiveControlRunsInsideTheControlFixture(BoundedTestCase):
    """Run 1, `Canaries.test_the_positive_control_reaches_the_host_without_the_option`: 'run --network=pasta: none or the pasta forms only'.
    Plain pasta is the negative control: it is a network box.py never writes, so only `box.negative_control_networks()` allows it."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def test_the_probe_helper_reaches_the_fake_engine_with_plain_pasta_and_only_inside_the_fixture(self):
        status, out, err = probes.run_positive_control(IMAGE)
        self.assertEqual(status, 0, err)
        runs = [call['args'] for call in self.s.calls() if call['args'][:1] == ['run']]
        self.assertEqual(len(runs), 1)
        self.assertIn('--network=pasta', runs[0])
        self.assertNotIn(box.NETWORK_PASTA, runs[0])
        argv = [box.PODMAN, 'run', '--rm', '--pull=never', '--cap-drop=all', '--network=pasta', IMAGE, '/bin/true']
        with self.assertRaises(box.PodmanRefused):
            box.host_command(argv)                                                      # the same call outside the fixture is the run-1 refusal
        with box.negative_control_networks():
            box.host_command(argv)

    def test_the_networks_the_builder_writes_are_the_networks_the_guard_accepts(self):
        """Builder and guard agree exactly: `box.NETWORK_NONE` and `box.NETWORK_PASTA` pass, and no other pasta form does without the fixture."""
        for flag in (box.NETWORK_NONE, box.NETWORK_PASTA):
            box.host_command([box.PODMAN, 'run', '--rm', '--pull=never', '--cap-drop=all', flag, IMAGE, '/bin/true'])
        for flag in ('--network=pasta', '--network=pasta:--map-gw', '--network=pasta:--map-guest-addr,none,--map-gw', '--network=pasta:-T,auto',
                     '--network=pasta:--map-guest-addr,169.254.1.2', '--network=host', '--network=slirp4netns', '--network=bridge'):
            with self.assertRaises(box.PodmanRefused, msg=flag):
                box.host_command([box.PODMAN, 'run', '--rm', '--pull=never', '--cap-drop=all', flag, IMAGE, '/bin/true'])
        self.assertEqual(box.NETWORK_PASTA, '--network=' + box.NETWORK_RUN[1])
        self.assertEqual(box.NETWORK_NONE, '--network=' + box.NETWORK_RUN[0])


class TheDriversConfigurationIsInTheScratchTheRegistryNames(BoundedTestCase):
    """Run 1, five `McpThroughTheRealPath` errors: 'scratch path /tmp/oc-box-real-XXXX/driver-a.json is not below a scratch directory this
    process made'. The directory was made, and recorded, before `Scratch()` isolated the registry for the test; the executor judges the
    driver's start (and its one argument, the configuration file) against the registry in force. The configuration now goes into the
    Scratch's own directory."""

    def setUp(self):
        self.outer = box.make_scratch_dir('oc-box-real-')                              # what RealPodman.setUp makes, before the Scratch
        self.addCleanup(shutil.rmtree, self.outer, True)
        self.s = Scratch()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.words = lambda path: ['/usr/bin/python3', '-I', '-B', str(DRIVER), str(path)]

    def test_the_old_place_is_refused_with_the_message_of_run_1_and_the_new_one_is_judged_as_the_scratch_it_is(self):
        old = pathlib.Path(self.outer) / 'driver-a.json'
        with self.assertRaises(box.PodmanRefused) as caught:
            box.check_program(self.words(old), None)
        self.assertIn('is not below a scratch directory this process made', str(caught.exception))
        case = types.SimpleNamespace(scratch=self.s, root=pathlib.Path(self.outer))
        path = probes.driver_config(case, 'a', {'argv': ['mcp']})
        self.assertEqual(path.parent, self.s.root)
        self.assertEqual(json.loads(path.read_text()), {'argv': ['mcp']})
        box.check_program(self.words(path), None)                                      # judged and allowed
        for bad in (self.s.root.parent / 'driver-a.json', self.s.root / '..' / 'x' / 'driver-a.json', pathlib.Path('/tmp/driver-a.json'),
                    pathlib.Path(self.outer) / 'driver-a.json'):
            with self.assertRaises(box.PodmanRefused, msg=str(bad)):
                box.check_program(self.words(bad), None)

    def test_the_driver_child_takes_over_the_scratchs_directory_its_parent_made(self):
        """Run-1 fix round 2, the five `McpThroughTheRealPath` probes: the driver is a child of the test process that made the Scratch. Through the
        executor and the real helper (a child process that only reports what its registry holds), the child holds the Scratch's directory, and neither the
        directory made before the isolation nor anything else of /tmp."""
        listing = box.run_program(['/usr/bin/python3', '-I', '-B', str(ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'scratch_state.py')],
                                  env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True, timeout=60)
        self.assertEqual(listing.returncode, 0, listing.stderr)
        state = json.loads(listing.stdout)
        self.assertEqual(state, {'scratch': [str(self.s.root)], 'dropped': []})
        self.assertNotIn(self.outer, state['scratch'])

    def test_every_driver_of_the_real_path_probes_takes_its_configuration_from_that_helper(self):
        """The two places that wrote `case.root / ...json` call `driver_config` now (read from the source: the real-Podman classes are gated)."""
        tree = ast.parse((ROOT / 'tools' / 'dashboard' / 'tests' / 'test_box_podman.py').read_text())
        users = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                calls = [c for c in ast.walk(node) if isinstance(c, ast.Call) and getattr(c.func, 'id', '') == 'driver_config']
                if calls:
                    users.add(node.name)
        self.assertEqual(users, {'__init__', 'test_mcp_cli_runs_the_one_shot_command_and_cleans_up'})
        source = (ROOT / 'tools' / 'dashboard' / 'tests' / 'test_box_podman.py').read_text()
        self.assertNotIn("case.root / f'driver-", source)
        self.assertNotIn("self.root / 'cli.json'", source)


class TheCanaryListenerWordsAreTheOnesTheGuardAccepts(BoundedTestCase):
    """Run 1, `test_images`: 'the canary listener words are not (directory, port, nonce, address, limit)'. That refusal is the guard answering
    the deliberately bad address of `test_a_port_that_is_taken_is_retried_and_other_failures_are_named` (its listener thread prints the
    traceback and the test passes); the words `images.CanaryListener` really builds, for its default and for a loopback address, are
    accepted by the one judgement of the pinned listener."""

    def setUp(self):
        self.top = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, str(self.top), True)

    def words_of(self, **options):
        seen = []

        class Host:
            def canary_listener(self, code, words, *, timeout):
                seen.append((code, list(words), timeout))
                return HostResult(1, b'', b'stopped at once')

        listener = images.CanaryListener(Host(), self.top / 'build', **options)
        with self.assertRaises(CheckError):
            listener.__enter__()
        self.assertTrue(seen)
        return seen[0]

    def test_the_default_and_a_loopback_address_are_accepted_and_a_bad_one_is_not(self):
        for options in ({}, {'address': '127.0.0.1'}, {'address': '10.1.2.3', 'limit': 1500}):
            code, words, timeout = self.words_of(**options)
            self.assertEqual(code, images.CANARY_LISTENER)
            self.assertEqual(len(words), 5)
            box.check_program(['/usr/bin/python3', '-I', '-B', '-c', code, *words], None)
        code, words, _ = self.words_of(address='not-an-address')
        with self.assertRaises(box.PodmanRefused):
            box.check_program(['/usr/bin/python3', '-I', '-B', '-c', code, *words], None)


class ProductionBuildTakesLayersFalseOnceAndNothingBroader(BoundedTestCase):
    """Run 2 left 45 untagged intermediate images after a failed production build (`--layers` defaults to true). S1 asked for exactly
    `--layers=false` in the build argv (S1 -> S2, requests.md). The production `check_build_args` is an allowlist, so the flag is one more
    word of it: accepted once, in any position among the flags, and no other spelling of the option."""

    BASE = ['build', '--pull=never', '--no-cache', '--network=none', '--no-hosts', '--http-proxy=false',
            '--label', 'oc-dashboard-image=userspace', '--tag', 'localhost/oc-dashboard-userspace:build-aaaaaaaaaaaa',
            '--file', '/tmp/oc-box-scratch-x/Containerfile', '--iidfile', '/tmp/oc-box-scratch-x/iid',
            '--build-arg', 'SNAPSHOT=20260101T000000Z', '/tmp/oc-box-scratch-x/context']

    def with_layers(self, *words, at=2):
        return [*self.BASE[:at], *words, *self.BASE[at:]]

    def test_the_argv_without_it_is_still_accepted_and_with_it_once_in_any_flag_position(self):
        box.check_build_args(self.BASE)
        for at in (1, 2, 3, 4, 5, 6, 12):
            with self.subTest(at=at):
                box.check_build_args(self.with_layers('--layers=false', at=at))
        box.check_build_args([w.replace('--network=none', '--network=pasta:--map-guest-addr,none') for w in self.with_layers('--layers=false')])

    def test_every_other_spelling_and_a_repeat_are_refused(self):
        for words in (['--layers'], ['--layers=true'], ['--layers='], ['--layers=False'], ['--layers=0'], ['--layers=no'], ['--layers', 'false'],
                      ['--no-layers'], ['--layers=false', '--layers=false'], ['--layers=false', '--layers=true'], ['--layers=false ']):
            with self.subTest(words=words):
                refused(self, box.check_build_args, self.with_layers(*words))

    def test_it_widens_nothing_else(self):
        for words in (['--squash'], ['--squash-all'], ['--cache-from', 'x'], ['--cache-to', 'x'], ['--rm=false'], ['--force-rm=false'],
                      ['--network=host'], ['--layers=false', '--net=host'], ['--layers=false', '--squash'], ['--layers=false', '-v', '/:/h']):
            with self.subTest(words=words):
                refused(self, box.check_build_args, self.with_layers(*words))
        self.assertEqual(box.BUILD_PLAIN.count('--layers=false'), 1)
        self.assertEqual([w for w in box.BUILD_PLAIN if 'layers' in w], ['--layers=false'])

    def test_the_host_runner_refuses_a_wrong_spelling_before_any_process_starts_and_the_probe_path_is_unchanged(self):
        with Scratch() as scratch:
            host = box.HostRunner()
            for words in (['--layers'], ['--layers=true'], ['--layers=false', '--layers=false']):
                with self.subTest(words=words):
                    refused(self, host.podman, self.with_layers(*words), timeout=5)
            self.assertEqual(scratch.calls(), [])
        self.assertEqual(box.BUILD_OPTIONS['--layers'], 'b')


if __name__ == '__main__':
    unittest.main()
