# Offline Claude picker source verification

This fixture checks the frozen source archive for the sealed named-Claude
picker matrix. It verifies the raw archive and every Git-derived member
against independently supplied pins. It reads member bytes without extracting
them and reports the checked archive and manifest digests.

Run it in a trusted Linux mount namespace whose procfs configuration is
outside the intake producer's control. The stage is a private directory
owned by the verifier's user, with the frozen `candidate-source.tar` and
the independently pinned `source-manifest.json`.

The artifact-byte check also expects the three fixed image archive names
and the pinned cache archive in that stage. Supply the expected artifact
record from a separate private directory containing only
`expected-artifacts.json`. Obtain both expected SHA-256 pins independently
of the stage and its producer.

```bash
python3 -IBS docs/prds/spikes/i4f/claude-picker/source-archive/verify_source.py \
  --artifact-bytes STAGE MANIFEST_SHA256 PIN_DIR PIN_SHA256
```

The output separates measured byte counts and SHA-256 digests from declared
image IDs. Archive-format qualification, image import, the cache producer
and sealed picker runs remain separate.

Run the synthetic suite from the repository root.

```bash
python3 -B -m unittest discover -s docs/prds/spikes/i4f/claude-picker/source-archive -p 'test_*.py'
```

Human review remains open.
