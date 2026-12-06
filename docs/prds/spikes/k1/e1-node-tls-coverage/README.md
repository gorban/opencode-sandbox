# Standalone E1 Node TLS coverage proof

This offline proof measures the archived `node_tls.mjs` and `node_tls_probe.mjs` with Node v24.22.3. It runs the unchanged CLI against an unmatched matrix and runs the unchanged five archived behavior tests in a separate container. The measured pair uses two workers and seven tests per run. The matching rows use an injected EventEmitter and `fixture.invalid` at port `0`. Both measured runs use the same code and differ by the first synthetic matrix row's `kind`, from `dns` to `ip`.

## Run the focused tests

From the checkout root, run

```bash
python3 -B -m unittest discover -s docs/prds/spikes/k1/e1-node-tls-coverage -p test_prove.py
```

The focused tests use fake loaders, synthetic OCI members and synthetic native reports. They check early refusal, archive seals and stdin custody, ordered image layers, private store pin failure, and the native denominator and raw range checks.

## Offline qualification

Run from the Linux host with local `/usr/bin/podman`, a nonroot user with a mapped Podman session, and enough space in the private runtime tmpfs for stdin spooling. The pre-load check requires at least 79,333,376 available bytes on the filesystem containing the store's `TMPDIR`. This is the exact 62,556,160-byte archive plus 16 MiB of headroom. Keep the private evidence directory on a filesystem that can also hold the local vfs store and bounded reports.

Place the approved local archive at the fixed name `exact-node.oci.tar` inside a fresh caller-owned `0700` directory outside the checkout. Its SHA-256 is `21b6cdbbc41a526cc7ea975390435819cb177b94b2b551c74083cea9e1670211`. Use the Linux amd64 release leaf `d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c` and config `b791832e17c3a8a5897bdb5087381ffbc07b77bc634d204bf603b5f63c1ffe57`. The runner verifies the leaf, config and ordered layers before passing the sealed anonymous copy to local Podman on stdin. The runtime session should already exist under `/run/user/<uid>`.

```bash
cd /absolute/path/to/private-e1-stage
python3 -I -B /absolute/path/to/oc-sandbox/docs/prds/spikes/k1/e1-node-tls-coverage/prove.py
```

The runner reads the three archived Git blobs from the reviewed checkout HEAD and reads four exact local runtime blobs from `f2daf6fdcabe2bb07cee290311ecec8c1d788613`. Use a trusted checkout that already has those objects. A depth-one checkout without them refuses before archive or evidence I/O. The command creates one exclusive `e1-node-tls-evidence` child. Use a fresh private directory for another run. Each slot gets a fresh empty store and network-disabled container. A setup failure before store verification removes only the still-proven private directories. A failed pin preserves residual scratch for diagnosis. A successful run verifies removal of all four stores, runtimes and containers before emitting `qualified.json`. The raw reports, stderr, and exit status remain in the private evidence child.

## Expected native evidence

The earlier private qualification on `f2daf6fdcabe2bb07cee290311ecec8c1d788613` measured 63/63 lines, 15/15 functions, and 22/22 branches. Its declining run kept the same denominators and changed the single native identity at line 9 from `BRDA:9,2,0,4` to `BRDA:9,2,0,0`, giving 21/22. V8 reports the exact DNS assignment span `[358,385)` with count 4 then 0 in the matrix worker and count 0 in the supplemental worker in both runs. The earlier verifier refused two alternative declines that changed the native branch denominator.

The tracked command requires byte-identical full and decline LCOV SHA-256s `f1d29ad705f8e0043bb670fab415f2632c69a4f141fa479d39eb5af86e5d9b30` and `ae056dcba6807224189d3299ce889e2d80ebd50d20f26f1396cfab58e7c97b68`, plus the independent raw V8 witness. The tracked replay on `cd97d7d31d1487621703f573c8e244c3a2856d75` reproduced both native report digests. It used `prove.py` SHA-256 `6f0b642a55d46828968680ee01416de8e6665890cde2f96f9c328b258ca3c63b`. The unchanged CLI and five archived behavior tests passed separately. Both measured slots passed all seven tests, and all four private stores and runtimes were removed. Sonar registration requires a separate reviewed import change.
