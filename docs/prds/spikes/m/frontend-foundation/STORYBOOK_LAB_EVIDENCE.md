# Storybook and component tests: evidence from a separate lab

Input for the Storybook question in [prd_m3a3](../../../prd_m3a3.md#order-of-work). **This is not the Step 3 qualification and does not replace any part of it.** It records what already worked in a separate lab, so the spike knows where to look.

## Two setups

The lab used two setups. Read every result below with its setup.

| | A. With SvelteKit | B. Without SvelteKit | Product plan |
|---|---|---|---|
| Framework package | `@storybook/sveltekit` 11.0.7 | `@storybook/svelte-vite` 11.0.7 | Not chosen, docs read at 10.6 |
| SvelteKit | 3.4.0, no adapter, no app routes | None | 3, with the static adapter |
| Stories | 8 of two components, then a catalog of 10 control examples | 151 of a full dashboard, in 25 files (lab layer 78) | Not written |
| Node | 24.18.0 | 24.18.0 | 26.13.1 |

Both used Svelte 5.59.1 with its `async` option on, Vite 8.3.8, Vitest 4.1.12 in browser mode and Playwright 1.65.1. The lab has no ESLint or Prettier, and its lockfiles were not reviewed for the product.

## What worked

**With SvelteKit 3**

- **The 8 stories pass in Chromium and WebKit** at 320 × 900 and 1280 × 800: 32 of 32. The same stories give the same results without SvelteKit, and both story indexes are identical.
- **Async Svelte builds.** With the option off, the build stops with `experimental_async`, as it should.
- **Coverage is the same.** For the two components, Istanbul reports identical positions and counts with and without SvelteKit, in both engines.
- **The catalog of 10 builds** and has the same index as without SvelteKit. Three of its stories were played through by keyboard in both engines and widths.
- **The 8 stories also run under Tauri** 2.13.1 in WebKitGTK, in the lab's development preview under Xvfb and with Storybook's highlight feature off. The lab's content policy reported no violation there. The product's release policy was not tried.

**Without SvelteKit**

- **The 151 dashboard stories run as tests** in Chromium and WebKit, at 320 and 1280 px, without network.

**Accessibility.** axe-core 4.14.0 was run directly, not through the Storybook add-on.

- With SvelteKit: the 8 stories in WebKitGTK and three of the 10 examples in both engines. No violations and no incomplete results.
- Without SvelteKit: the 151 stories in both engines and widths, light and dark. No violations. Incomplete results were not recorded, and three rules about whole pages were off (`region`, `landmark-one-main`, `page-has-heading-one`).

## What we learned

1. **SvelteKit 3 refuses `svelte.config.js`** (`config_file_unsupported`). Options such as `async` go into the SvelteKit plugin in the Vite config.
2. **SvelteKit needs `src/app.html`** even when only Storybook is built (`app_template_missing`).
3. **A separate Vite config for Storybook** has to set the `async` option itself. It is not taken from the app's config.
4. **Two warnings remain under SvelteKit.** Its Vite plugin does not support the HTML hook of Vitest's test page (`transform_index_html_unsupported`), and WebKit falls back to its default session. The second also appears without SvelteKit. All tests passed with both.
5. **Rendering is not checking.** 83 of the 151 dashboard stories have a play function. The other 68 only render. Count coverage from the first group alone, or a story can hide a missing test.
6. **A story can pass in Storybook and fail as a test.** One loading story waited for its text to be inserted (`findByText`) but checked only once that it was visible. That check, `.toBeVisible()`, is now inside `waitFor`.
7. **The Svelte compiler adds branches.** Printed values get a fallback and snippet parameters get a default. Istanbul counts them, and no test reaches them. A coverage rule for `.svelte` files has to deal with that openly.
8. **Do not trust reported entries for files that no test loads.** Three identical runs each left out one or two such files, without a word, and gave one or two others positions that do not fit the source. Files that were loaded were always right. The list of files has to come from Git.
9. **Vitest documents V8 coverage for Chromium only,** so two engines need Istanbul.

## What the spike still has to show

- The product's pinned Node and npm.
- The static adapter, app routes and the mocks for `$app/*`.
- The full set of stories under SvelteKit. The lab built 18 stories there, in two catalogs, not the 151. 8 ran as tests, and three of the other 10 were played through by keyboard.
- The Storybook accessibility add-on and the Svelte story format.
- License and age review of the packages under prd_f.
- The content policy of a product release.
- That a release build contains no story code.
