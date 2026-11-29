# Offline Claude picker source verification

This fixture checks the frozen source archive for the sealed named-Claude
picker matrix. It verifies the raw archive and every Git-derived member
against independently supplied pins. It reads member bytes without extracting
them and reports the checked archive and manifest digests.

Run it in a trusted Linux mount namespace whose procfs configuration is
outside the intake producer's control. The stage is a private directory
owned by the verifier's user, with the frozen `candidate-source.tar` and
the independently pinned `source-manifest.json`. Receipt verification,
image intake, the cache producer and all sealed picker runs remain separate
steps.

Run the synthetic suite from the repository root.

```bash
python3 -B -m unittest discover -s docs/prds/spikes/i4f/claude-picker/source-archive -p test_verify_source.py
```

Human review remains open.
