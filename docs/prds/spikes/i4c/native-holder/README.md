# Native Google holder Gate 2 offline fixture

The [reviewed Gate 1 walkthrough](https://github.com/gorban/opencode-sandbox/blob/27cfc043814aa7afca5c80a393236c5f00395883/docs/prds/spikes/i4c/native-holder/WALKTHROUGH.md)
(SHA-256 `2d37db8e5661c3bd843e7f716304400eccbc529a952cdd7355b9c98ecc453874`)
defines the native qualification gates. This private slice exercises the owner ordering and
verifier logic on Linux against synthetic inputs.

```sh
python3 -B -m unittest discover -s docs/prds/spikes/i4c/native-holder -v
```

- The guest owner reserves the bounded local prompt write first. The final stop and
  lineage checks, physical prompt write and written transition share the journal fence.
  The owner spends the single
  inference attempt durably, reads it back, rechecks lineage and deadline, and makes
  one physical nonblocking write. A reopened guest journal can report a spent digest.
  It has no write authority. Socketpair tests cover early dispatch, stop, changed
  lineage, deadline, a partial write, and SIGKILL on both sides of the first write.
- A checked fake receipt binds text to the attempt and request digest. The response
  challenge must appear whole in the first event, including when an early prefix sat
  unread in the ACP queue until after release. Tool accounting requires a terminal
  watermark from every source and one event per sequence through that watermark.
- The host fence serializes an fsynced stop marker and the result-slot transaction.
  SQLite readers cannot block a stop. A marker whose sync fails still holds release if
  present after reopening. Publication requires matching, already verified guest and
  final host records. Tests cover replay before and after stop, reopening the journal,
  and substituting records.

The tests use private temporary directories, anonymous pipes and socketpairs. The owner
journal assumes an independently protected local scratch directory. Fixture test records stand
in for trusted fake, lineage and host witnesses. The physical write primitive expects a connected
socket already under the owner's sole custody. Its close-on-exec check and the socketpair tests
exercise parts of the writer contract. Attesting every FD and proving its unique custody while
the native holder and gate survive is still open. The observer verifier exercises events supplied
by the tests. Real source coverage, producer watermarks and the bounded drain remain open.

The host controller must use the same protected run directory and publication fence for stop
and release. If stop returns an error, keep publication quiesced across exporter restart
until the controller can confirm the durable stop or abandon the run. The marker itself holds
release once visible. A failure before marker creation or loss of an unsynced marker after a
storage failure leaves stop uncertain, so the controller must keep that run held.

## Native qualification status

No pinned CLI bundle and loader/runtime manifest or continuously enforced disposable guest
controller record accompanied this slice. The tracked `native_artifacts.py` pins standalone
editor artifacts. A workstation `agy` path supplies no reviewed CLI pin. The offline fixture
has no native invocation, authentication or inference path. Both native outcomes remain
unqualified.

To continue under the reviewed plan, provision and verify the exact CLI bundle, effective
settings and continuously controlled guest. Measure its credential backend and the observable
local transport with synthetic state. The resulting native fixture still needs immutable
credential lineage, known-present custody controls, attested retirement, complete tool dispatch
observation, and reconciled host enforcement through destruction. Keep inference closed if
only signed-out or authentication evidence can be established. Public routing and human review
retain their existing gates.
