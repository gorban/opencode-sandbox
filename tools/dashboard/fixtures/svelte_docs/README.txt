Fixtures of tools/dashboard/svelte_docs.py (tests only; nothing here is read at run time).

github-svelte-dev-commit-22418bc.json  The real GET /repos/sveltejs/svelte.dev/commits/22418bc... answer (recorded
                                       2026-11-28), trimmed to the fields svelte_docs.py reads plus the parent SHA;
                                       the author and the signature were dropped.
registry-mcp-time.json                 The real `time` entry of the @sveltejs/mcp packument for 0.1.31 (recorded
                                       2026-11-28), trimmed.

Every other API answer used by the tests is built in tests/svelte_docs_support.py in the documented GitHub and
registry shapes (with the real SHAs of the C.1 table), because the unauthenticated GitHub rate limit of the host
was exhausted when the fixtures were recorded. The tests never touch the network.
live-slugs-2026-11-26.txt              The 206 keys of the live https://svelte.dev/docs/experimental/sections.json
                                       (recorded 2026-11-26): slugs only, no titles or text.

upstream-licences/<key>/<file>        The four real root licence files of the doc repositories, byte for byte (do not
                                       edit, re-wrap or re-save them: the tests pin their sha256 and an editor that
                                       changes a line end or adds a final newline breaks the pin). Source: the file
                                       `LICENSE.md` (svelte) or `LICENSE` (kit, cli, ai-tools) on `main` of
                                       https://github.com/sveltejs/<repository>, read through the GitHub contents API
                                       (https://api.github.com/repos/sveltejs/<repository>/contents/<file>, base64)
                                       and decoded; fetched 2026-11-30 (by the reviewer of fix round 2). Used by
                                       test_svelte_docs_round3.py to prove that is_mit_notice and read_license accept
                                       the notices the first real refresh will meet. The sha256 pins are in that test.
                                         svelte/LICENSE.md   ed402323cd03e1bd096ad620548e05437207069df96272e2d9a98276aa443533
                                         kit/LICENSE         3572965e1f08277c2edc0cca242bc4c27a50ec1d5bbe5b0918511e3d2a467178
                                         cli/LICENSE         5d370bd735429fe179b36a40b5e9da846ad283c3d64bfb9eb99cba4eff9f6b2c
                                         ai-tools/LICENSE    b94e2313723c4920d2919417a85261d02123a9ee3a0deb79a43c2cd960d5dd1d
                                       These are `main`, not the pinned tags: the tags' files may differ (a year); the
                                       first supervised refresh is the check against the tags.
