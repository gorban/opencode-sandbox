"""A stand-in for lock_review.py in the tests of gate.run_lock_review. It reads its behaviour from the `_fake_reviewer` key of the JSON
file named by `--lock` (`exit`, `output`, `record`): it writes its own argv (JSON) to `record`, prints `output` and exits with `exit`."""
import json
import sys

args = sys.argv[1:]
control = {}
if '--lock' in args:
    try:
        with open(args[args.index('--lock') + 1]) as stream:
            control = json.load(stream).get('_fake_reviewer') or {}
    except (OSError, ValueError, AttributeError):
        control = {}
if control.get('record'):
    with open(control['record'], 'w') as stream:
        stream.write(json.dumps(args))
print(control.get('output', ''))
sys.exit(int(control.get('exit', 0)))
