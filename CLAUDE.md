# CLAUDE.md — working notes for PCAP Lens

Wireshark-like `.pcap`/`.pcapng` viewer for VS Code. TypeScript extension +
stdlib-only Python backend that orchestrates `tshark`. See README.md for the
user-facing description (users only: it is the Marketplace page) and
CONTRIBUTING.md for building, testing and releasing (not packaged).

## Commands

| Task                      | Command                                                                                                                                                  |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Install dev deps          | `uv sync` and `pnpm install`                                                                                                                             |
| Build extension           | `pnpm run compile` (tsc → `out/`, then esbuild → `dist/extension.js`, what VS Code runs; `pnpm run watch:bundle` rebuilds it on save)                    |
| Lint everything           | `pnpm run lint && pnpm run format:check && uv run ruff check && uv run ruff format --check && uv run mypy`                                               |
| Format                    | `make format` (ruff --fix, ruff format, eslint --fix, Prettier)                                                                                          |
| Backend tests             | `uv run pytest -n auto --dist loadfile` (pytest-xdist, as `make test-backend` and CI; plain `uv run pytest` is serial; tshark tests skip without tshark) |
| Acceptance scenarios only | `uv run pytest test/backend/acceptance` (pytest-bdd, Gherkin in `features/`)                                                                             |
| TS unit + webview tests   | `pnpm run test:unit` (mocha; includes the Chromium e2e test of the webview)                                                                              |
| VS Code smoke test        | `pnpm run test:extension` (downloads VS Code; use `xvfb-run -a` on headless Linux; `PCAP_VSCODE_VERSION=minimum` or a version for another VS Code)       |
| Regenerate fixtures       | `uv run python test/fixtures/generate.py`                                                                                                                |
| Coverage                  | `make coverage` (pytest-cov and c8; summaries in the terminal, HTML in `coverage/`; CI's Linux job adds both to the run summary)                         |
| Perf check                | `uv run python test/fixtures/generate.py --large 1000000 test/fixtures/large-1m.pcap && uv run python -u test/perf/bench.py test/fixtures/large-1m.pcap` |
| Stress check              | `uv run python -u test/perf/stress.py --seeds 20 <small and large captures>` (overlapping random requests at one backend)                                |
| Real captures             | `make realworld` (`test/realworld/run.py --fetch wireshark`, then `--fetch tcpdump --quick`; downloads into `~/.cache/pcap-lens-realworld`)              |
| AI answer evals (by hand) | `pnpm run evals` (asks a model the cases in `test/evals/cases.json`; `-- --prompts <dir>` / `--answers <dir>` without a model)                           |
| Package                   | `pnpm run package` (vsce, `--no-dependencies`)                                                                                                           |
| Prepare a release         | `pnpm run release:prepare 0.2.0` on `dev`, PR `dev` → `main`, merge, then `pnpm run release:tag 0.2.0` (refuses until main holds it) and push the tag    |
| Icon / screenshots        | `node scripts/render-icon.js` / `node scripts/screenshots.js` (after `pnpm run compile`; `CHROMIUM_PATH` for another Chromium)                           |
| Update dev deps           | `make update` (`ncu -u` within `.ncurc.cjs`, `pnpm install`, `pnpm run codicons`, `pnpm run worldmap`, `uv lock --upgrade`, `uv sync`)                   |

The `Makefile` wraps all of these (`make` lists the targets; `make check` = lint + tests).

## Toolchain

- **Python 3.12+ supported, 3.14 for development**: `requires-python >=3.12`,
  ruff `py312`, mypy `3.12` (CI also runs `mypy --python-version 3.14`);
  `.python-version` is 3.14 (uv's dev venv and CI's main jobs), and the CI job
  `python-3-12` runs the backend and webview tests on 3.12. The extension
  enforces the same minimum (`MIN_PYTHON` in `src/backendClient.ts`). Code
  must stay 3.12-compatible: every module starts with `from __future__ import
annotations` (ruff's isort `required-imports` adds it; 3.12/3.13 evaluate
  annotations eagerly, so forward references need it), `except (A, B):` keeps
  its parentheses (3.14's PEP 758 form is a SyntaxError before), PEP 695
  generics are fine (3.12). 3.13+/3.14-only APIs go behind `sys.version_info`
  checks: `compression.zstd` (packet comments of `.zst` captures are "can't be
  read" before 3.14; `generate.py` needs 3.14 for the `.zst` fixtures), and
  the TLS-PSK fixture (`SSLContext.set_psk_client_callback`, 3.13) skips its
  tests on 3.12. **Finding Python** (`findPython`): `pythonCandidates` =
  `python3.14`, `python3.13`, `python3.12`, `python3`, `python` (Windows: `py
-3.14` … `py -3`, `python`, `python3`), then `uv python find --no-project
--system ">=3.12"` with uv from PATH, `~/.local/bin` or `~/.cargo/bin`
  (`uvCandidates`; a desktop-launched VS Code often lacks `~/.local/bin`;
  `--system` skips a workspace `.venv`). _PCAP: Install Python…_
  (`installPython` in `commands/setup.ts`, offered by `offerSetupHelp` and the
  walkthrough) runs `uv python install 3.14` as a task (`ProcessExecution`,
  task type `pcapViewer.installPython` in `taskDefinitions`; it runs on the
  remote machine in a remote window) and re-runs the environment check when
  it exits 0; without uv it links python.org and uv's install page (it never
  pipes an install script into a shell).
- **pnpm** (version pinned by `packageManager` in package.json; use
  `corepack enable pnpm`). pnpm refuses to install until every dependency with
  an install script is allowed or denied: `pnpm-workspace.yaml` denies
  `keytar` and `@vscode/vsce-sign` (vsce's publishing/signing helpers, unused)
  and allows `esbuild` (its postinstall checks the platform binary).
  `vsce package` runs with `--no-dependencies` because its dependency check
  runs `npm list`, which doesn't understand pnpm's layout (the extension has
  no runtime npm dependencies anyway). `.vscode/settings.json` makes VS Code's
  npm tasks use pnpm.
- **Bundle**: VS Code runs `dist/extension.js` (`main`), one esbuild bundle of
  the host code (`pnpm run bundle`, part of `compile`; CommonJS, Node 20,
  `vscode` external, not minified so logged stack traces stay readable). vsce
  warned about the 115 JavaScript files of the tsc output (over 100 means
  "bundle your extension"); the package now holds the bundle and the webview's
  own scripts (`src/webview/` stays unbundled: classic scripts and ES modules
  under the CSP nonce), and `.vscodeignore` drops all of `out/`. tsc still
  type-checks and builds `out/` for the unit tests and c8. The smoke test runs
  against the bundle, so module instances differ from its own imports of
  `out/src`: the panel classes (static `all`/`panels`) come from the
  extension's API (`api.panels`), never from an import.
- **Dependency updates**: `pnpm dlx npm-check-updates -u` reads `.ncurc.cjs`:
  `@types/vscode` is never bumped (it must not exceed `engines.vscode`, or vsce
  refuses to package; raise both together), `@types/node` stays on Node 20
  (VS Code 1.90's extension host), and peer ranges are respected
  (typescript-eslint caps TypeScript, so TS 7 waits). mocha 12's CommonJS
  entry requires ES modules (require(esm): Node 20.19+), which VS Code 1.90's
  extension host (Node 20.9) can't, so the smoke suite runs on mocha 11, the
  `mocha-smoke` alias (`npm:mocha@^11`; ncu and Dependabot keep it on 11),
  and the unit tests on mocha 12. `@vscode/test-electron` stays on 3.x
  (`.ncurc.cjs`, Dependabot): 4.0 declares Node ≥ 24.5, and CI, the release
  workflow and the dev tools run on Node 22 (Codex review of the 0.40.5
  release PR; raise them together). Node ≥ 22.13
  is needed for the dev tools. Python dev tools: `uv lock --upgrade`;
  pytest 9.2 needs pytest-bdd ≥ 9.0.1 (9.0.0 read
  `FixtureManager._arg2fixturedefs`, which 9.2 renamed: every acceptance
  scenario failed), so pyproject asks for that and no pytest cap.
- Node tests that start the backend use `PCAP_VIEWER_PYTHON` if set, else the
  uv `.venv` interpreter, so they run on 3.14 even when the system `python3` is older.
- pytest turns `ResourceWarning` into errors: leaked tshark pipes are bugs.
- **Parallel backend tests**: CI and `make` run pytest-xdist with
  `-n auto --dist loadfile` (a file's tests stay in one worker, in order;
  6 min → under 2 locally, coverage unchanged). Each worker runs
  `pytest_configure`, so each has its own empty home and cache folder
  (`XDG_CACHE_HOME`: on Windows `~` is USERPROFILE, not HOME, so the first
  CI run had four workers racing on scapy's cache pickle); tests must not
  share fixed ports, files outside `tmp_path` or the home's state across
  files (the loopback capture test picks a port from the clock and filters
  on it).
- **Tests use an empty home**: tshark reads the personal configuration
  (preferences, Decode As, colors) and loads personal plugins from the home
  folder, so a developer's own Wireshark setup changed results (a personal
  UDP/9999 dissector or Decode As rule turned `mixed.pcapng`'s UDP rows into
  another protocol and failed four coloring tests on one machine). pytest's
  `pytest_configure` (`test/backend/conftest.py`) sets `HOME`, `APPDATA` and
  `XDG_CONFIG_HOME` to a temporary folder and drops `WIRESHARK_CONFIG_DIR`/
  `WIRESHARK_PLUGIN_DIR` for the session; the Node tests that start the
  backend (`test/webview/harness.js`, `backendClient.test.ts`) swap them in
  only around `client.start()`, since Playwright finds its browsers under
  the real home. A test that needs a personal file writes it there (or sets
  its own `HOME`, as `test_plugins.py` does).
- **Coverage**: pytest-cov (`[tool.coverage.*]` in pyproject: branch,
  `patch = ["subprocess"]` so the backend started as a child process counts,
  data in `coverage/`) and c8 (`.c8rc.json`: the compiled `out/src` the unit
  tests load, mapped to the `.ts` sources, `src/webview/**` (not codicons or
  worldmap.js), `release.mjs` and `grade.mjs`). The webview scripts run in
  the Chromium e2e tests: under c8, `trackCoverage(browser)`
  (`test/webview/harness.js`) collects each page's V8 coverage with
  Playwright and writes it into c8's `NODE_V8_COVERAGE` folder, the served
  URLs mapped back to the files (one numbering per process: both e2e suites
  run in one mocha). The VS Code-dependent host code only runs in the smoke
  test: with `PCAP_HOST_COVERAGE=<dir>` (CI's Linux job: `coverage/host`)
  `test/extension/suite/coverage.ts` takes V8's precise coverage through
  `node:inspector` and writes the bundle's share in c8's format, which
  `c8 report --temp-directory <dir>` maps through `dist/extension.js`'s
  source map to `src/*.ts`; a report of its own, since the bundle's
  functions don't line up with tsc's. No thresholds: the numbers are for finding
  untested code (backend 93%; TypeScript and webview 95%, the viewer's
  modules 89%).
- **Accessibility checks**: `axeViolations(page)` in `test/webview/harness.js`
  runs axe-core (WCAG 2.0/2.1 A and AA, evaluated through the debugging
  protocol, so the CSP doesn't block it; `preload: false`, since its
  stylesheet fetches are refused) on the viewer after the e2e tests and on
  every panel as its test left it; both assert no violations.
- Tests change a service limit or tshark helper (`FIRST_BATCH`,
  `stream_lines`, `find_tool`, `MAX_FILTER_ARG`…) with the `patch_service`
  fixture (`test/backend/conftest.py`), which sets the name in every
  `pcap_backend.service` module that imports it; `monkeypatch.setattr` on
  `pcap_service` no longer reaches the code.
- **Formatting and lint rules**: Prettier (`.prettierrc.json`: 100 columns
  like ruff, 80 for Markdown, double quotes, trailing commas, LF) formats
  TS/JS/CSS/HTML/JSON/YAML/Markdown; `eslint-config-prettier` (last in
  `eslint.config.mjs`) turns off the ESLint style rules. Python goes through
  ruff (`[tool.ruff]`: pycodestyle, pyflakes, isort, naming, pyupgrade,
  bugbear, bandit, pylint, pytest-style, logging, T20 because the backend's
  stdout is the protocol, …; deliberate stderr prints and catch-alls carry
  `noqa` with a reason). `.editorconfig` and `.gitattributes` (LF everywhere,
  captures binary) cover the rest. CI checks formatting once, on Linux.
  Mass-reformat commits go in `.git-blame-ignore-revs`. Prettier needed two
  passes on `main.js` once; run it again if `format:check` still complains.
- **CI** (`.github/workflows/ci.yml`) runs everything on Linux (apt tshark),
  macOS (`brew install --formula wireshark`; Wireshark 5.0 leaves
  `ENABLE_SEPARATE_PROJECT_NAME` off on Apple, meant for app bundles, so
  Homebrew's build puts `wka`, the RADIUS dictionaries and the other data
  files in `share/` while tshark reads `share/wireshark/`, and
  ff:ff:ff:ff:ff:ff wasn't "Broadcast": the job links them there, as does
  `realworld.yml`; 5.0 also names TCP port 80 "www-http", IANA's name, which
  the name-resolution scenario and the smoke test accept, writes the bits
  before a bit field's name (".... 0000 0001 1000 = Flags: 0x018"), and
  warns "(Probable) Massive scanner detected" on a SYN without TCP options
  (`tcp.fingerprint.scanner`), as the fixtures' scapy SYNs are: the expert
  tests add `tsharkMatches(…, "tcp.fingerprint.scanner")` warnings. The
  Node tests found these on their first 5.0 run, 2026-12-13, where the
  backend's passed) and Windows (`choco install
wireshark`, `C:\Program Files\Wireshark` added to PATH; tried three times,
  30 s and 60 s apart, until `tshark.exe` exists, since the Chocolatey feed
  fails now and then, once even with exit code 0 and nothing installed): lint, backend and
  acceptance tests with tshark, unit + Chromium e2e tests, and the VS Code
  smoke test (Linux under xvfb), plus a Linux job on Python 3.12 and one
  running the smoke test on the oldest VS Code `engines.vscode` allows
  (`PCAP_VSCODE_VERSION=minimum`; `runTest.ts` reads the version from
  package.json, so raising the engine moves the job). Ubuntu
  26.04 (`ubuntu-latest` from 2026-10-19) enforces the apparmor package's
  tshark profile, so the Linux jobs add the local rules of `sandbox.py`'s
  hint when `/etc/apparmor.d/tshark` exists (else every fixture read fails;
  checked on `ubuntu-26.04` runners). It runs on
  pull requests, pushes to `main` and `dev`, and by hand (`workflow_dispatch`).
  **No run twice**: a newer push cancels a branch's or PR's run in progress
  (`concurrency`; never on `main` or tags), and every job skips a PR from
  `dev` (the release PR), since dev's push run tested that commit and its
  checks show on the PR. The smoke test's VS Code download isn't cached:
  restoring a cache of it took as long as the download (tried in 2026-11).
  `runTest.ts` downloads it first (`downloadVSCode`: 6 tries over about
  four minutes, 60 s idle timeout): a pinned version is looked up in VS Code's release list with no
  fallback, and that request once timed out at the 15 s default, failing the
  oldest-VS-Code job on main before any test ran; another time it
  answered something that wasn't JSON for over 30 s (`RETRY_WAITS_MS`).
  The unit/webview mocha run has a 10 s timeout (`--timeout 10000` in
  `test:unit`): the Windows runner once took over 2 s on a 30 ms test.
- **Repository upkeep**: `codeql.yml` (javascript-typescript, python and
  actions, `build-mode: none`, security-extended; pushes, PRs, weekly),
  `realworld.yml` (the real-capture harness, see _Real-capture testing_) and
  `.github/dependabot.yml` (npm for the pnpm lockfile, uv, github-actions;
  weekly, grouped, into `dev`; it ignores `@types/vscode`, `@types/node`
  majors and `@vscode/codicons`, which `make update` vendors). Issue forms in
  `.github/ISSUE_TEMPLATE/` (the bug form asks for the versions,
  `tshark --version` and _PCAP: Show Log_); `SECURITY.md` points to private
  advisories. Third-party actions (`astral-sh/setup-uv`, `pnpm/action-setup`)
  are pinned to a commit with the version as a comment (CodeQL's
  unpinned-tag alert); GitHub's own `actions/*` and `github/*` keep major
  tags. Dependabot updates both kinds.

## Layout

- `src/extension.ts` activation, config-change handling. `src/pcapEditor.ts`
  the custom editor provider (re-exports the session and document, so
  importers use `./pcapEditor`), `src/editorSession.ts` one
  `PcapEditorSession` per panel (load, webview messages, rpc forwarding),
  `src/pcapDocument.ts` the document (unsaved comment edits). `src/backendClient.ts`
  JSON-RPC client (no `vscode` import: unit-testable). `src/settingsModel.ts`
  pure settings helpers. `src/commands/` command implementations
  (`export.ts`, `coloring.ts`, `dissectors.ts`, `tls.ts`, `merge.ts`,
  `filterButtons.ts`, `importHexDump.ts`, `openFile.ts`, `plugins.ts`, …).
  `src/luaChoice.ts` per-capture Lua choices. `src/luaTemplate.ts` the New
  Lua Dissector template and its name/port checks (pure). `src/hexDump.ts` guesses a hex
  dump's layout (pure).
  `src/rotation.ts` recognises rotated capture pieces (pure).
  AI: `src/aiFilter.ts`, `aiCaptureFilter.ts`, `aiDissector.ts`,
  `aiExplain.ts`, `aiSummary.ts`, `aiTriage.ts`, `aiCompare.ts`, `aiScans.ts`, `aiAnomaly.ts`, `aiTools.ts`
  (tool specs, `runTool`, `runToolLoop`), `aiToolReports.ts` (the report tools' text), `aiCapturePath.ts` (the file a tool's `capture` names), `aiModel.ts` (model choice),
  `aiPrivacy.ts` (address stand-ins), `aiAgentQuery.ts` (what the viewer's
  buttons ask the agent) and `aiConsent.ts` are pure prompt
  builders/parsers; `src/ai.ts` (`FilterAssistant`) and
  `src/lmTools.ts` (the tools API, declared locally) talk to `vscode.lm`;
  `src/commands/ai.ts` holds commands, consent and the `@pcap` participant;
  `src/commands/toolCaptures.ts` the tools' backends for named captures.
  `src/mcpConfig.ts` the MCP server's command line and configuration
  snippets (pure); `src/commands/mcp.ts` its VS Code registration.
  `src/captureModel.ts` pure capture/editing helpers (file names, durations,
  date-times as bigint ns; packet numbers as typed, `parsePacketNumber` and
  `packetNumberProblem` for Go to Packet and Compare with Packet: thousands
  separators only between groups of three (Codex review: stripping them
  anywhere read "1,2" as 12), no error in an empty box, no upper bound while the capture is still read,
  `session.lastFrame`, since `openInfo.frames` is the first batch's count
  until "done"); `src/tempCaptures.ts` unsaved captures;
  `src/commands/capture.ts` and `editCapture.ts` (start/stop, editing),
  `src/commands/withBackend.ts` (active or short-lived backend),
  `src/commands/pickers.ts` (`pickKeepingCurrent`: a single-choice
  QuickPick that opens on the current choice; `showQuickPick` highlights
  the first item, so Enter changed the time format, profile, a
  preference or an extcap option; a smoke test presses Enter and ↓ in the
  time format picker).
  `src/environment.ts` the setup check (pure); `src/commands/setup.ts` the
  walkthrough's commands and context keys. `src/remote.ts` remote-window
  helpers (pure); `src/commands/reveal.ts` shows saved files.
  `src/commandMenu.ts` the viewer's ☰ command list from package.json (pure).
  `src/plugins.ts` the TShark plugins picker's rows (pure).
  `src/wiresharkProfile.ts` Wireshark profiles: the setting's name, the
  pickers' rows, what an import writes (pure); `src/commands/profiles.ts`.
  `src/firewall.ts` firewall ACL rules for a packet (pure);
  `src/commands/firewall.ts`. `src/wiresharkApp.ts` where the Wireshark
  app is and its arguments (pure); `src/commands/wireshark.ts`.
  `src/protocolsModel.ts` Enabled Protocols' states and overrides (pure);
  `src/commands/protocols.ts`. `src/decryptionKeys.ts` decryption keys'
  shapes, labels and checks (pure); `src/commands/decryption.ts` the key
  store (secret storage) and its command.
  `src/recentCaptures.ts` the Recent Captures list (pure);
  `src/commands/recent.ts` its tree view and commands.
  `src/extcapModel.ts` extcap options' values, checks and labels (pure).
  `src/captureReport.ts` the capture report as Markdown or HTML (pure);
  `src/commands/report.ts`. `src/commands/compare.ts` the other capture of
  a comparison (picking it, its profile). `src/replayModel.ts` Replay to
  Service's presets, remembered destinations and options (pure).
  `src/sequenceModel.ts` the sequence check's parameters (pure).
- `src/webview/` plain JS/CSS/HTML (no build step). `lib.js` = pure helpers
  shared with Node tests (a classic script, `window.PcapLib`, like the panels'
  scripts and `worldmap.js`, the Endpoints map's land outline that
  `scripts/world-map.mjs` generates from world-atlas); `menus.js` (classic,
  `window.PcapMenus`: the context-menu engine, loaded by the editor and every
  panel) and `panelkit.js` (classic, `window.PcapPanel`, panels only: the
  element builders `h` and `s` (SVG), icon buttons, row menus, `copied`:
  a copy button shows a check and "Copied" for 1.5 s at its old width, and
  `#panel-announce`, a polite live region, says "Copied" for menu copies
  too; the viewer's `copy()` announces through `#announce`; `focusIfIdle`:
  a panel's table, list, tree or chart takes the focus when its first
  content arrives and nothing in the panel has it (statistics (the I/O
  graph's chart), Export Objects, flow and TCP graphs, VoIP's selected
  call, the packet window), so the arrows work at once; stats.js's
  `buildToolbar` puts the focus back on the control it rebuilt, by id or
  `aria-label`; `focusFirst(...candidates)` focuses the first that is on
  the page, enabled and shown: a rule removed in the coloring editor hands
  the focus to the next rule's Remove, else the one above, else Add Rule,
  and a capture moved or removed in Replay keeps it on the same button,
  the other arrow at an end, another Remove or Add Captures…, each with
  an announcement; they redrew the list and left it on the page; Replay's
  `renderCaptures` also keeps the focused control's `aria-label` across any
  redraw, since the targets' answer, late on macOS CI, redrew the list under
  the focus); `main.js` = the editor's entry, an ES module (`<script
type="module" nonce>`: imports inherit the nonce, and VS Code's resource
  server allows the CORS fetch) that imports `viewer/*.js`, one module per
  part of the UI (`core` = shared state, constants, element lookups and
  rpc, and imports nothing, so it is evaluated first; `host`, `list`,
  `columns`, `selection`, `detail`, `diagram`, `filterbar`, `autocomplete`,
  `navigation`, `menu` (menus.js plus key bindings), `contextmenu`,
  `commandmenu`, `toolbar`, `status`…). Function declarations make the cycles
  between modules safe; top-level code only touches `core` and its own
  module. Shared JSDoc types live in `globals.d.ts`. Type-checked via JSDoc +
  `tsconfig.webview.json` (`module: ES2022`). `codicons/` = the vendored Codicons font
  (`scripts/sync-codicons.mjs`). CSS: `base.css` (tokens and controls, loaded
  by the editor and the panels), `styles.css` (the viewer), `panel.css`.
- `src/panels/` statistics, follow-stream, coloring-rules, export-objects,
  flow-graph, TCP-graph, VoIP, compare-packets, packet-bytes, packet window,
  replay, overview and HTTP exchange webview panels (`panelHtml.ts` builds
  their CSP'd HTML); their UIs are `src/webview/stats.js`, `follow.js`,
  `coloring.js`, `objects.js`, `flowgraph.js`, `tcpgraph.js`, `voip.js`,
  `compare.js`, `bytes.js`, `packet.js`, `replay.js`, `overview.js` and
  `http.js` with `panel.css`.
- `backend/pcap_backend/` Python package run as `python -m pcap_backend`
  with `PYTHONPATH=backend`. `server.py` (JSON-RPC), `pcap_service.py`
  (`PcapService`, assembled from the `service/` mixins, `rpc_methods`, and
  re-exports for tests), `service/` (the request handlers, one mixin per
  feature, each inheriting only the mixins it calls: `base.py`
  `ServiceBase` = all per-session state, lifecycle and the `_require_*`
  guards; `dissection`, `packet_comments`, `opening` (open, index pass,
  saved indexes) → `capturing` (live capture), `packets` (pages, columns,
  sorting, times) → `filtering` → `navigation`; `detail`, `streams`
  (follow, TCP graphs), `statistics` → `telephony` (VoIP), `colors`,
  `exporting`, `tools` (merge, hex import, probe, plugins, editing),
  `flow`, `exported_objects`, `filterhelp` (empty-filter hints, field
  values), `comparing` (capture profiles and their diff), `replaying` (Replay to
  Service); plus `state.py` (constants and the per-capture
  dataclasses `_Open`, `_View`…), `indexing.py` (the index pass's
  module-level helpers) and `helpers.py`), `tshark.py` (discovery/argv/process helpers), `taps.py` (several `-z`
  reports in one pass), `cache.py`
  (row store, frame index, LRU), `pdml.py` (PDML + hexdump parsing),
  `stats.py` (`-z` report and follow parsers), `fields.py` (field catalogue),
  `coloring.py` (coloring rules → `colorfilters`), `navigation.py` (find
  expressions, hex parsing, frame-set filters, time formatting), `export.py` (destination
  checks, atomic output, CSV/JSON writers), `objects.py` (export objects:
  linking files to packets, safe names), `comments.py` (pcapng packet
  comments, editcap options, packet counts), `capture.py` (live capture:
  dumpcap interfaces, filters, the pcapng tee, capturing to files; `LiveSource`),
  `follow.py` (following a growing capture file), `sessions.py` (HTTP request,
  DNS query and TLS server tables), `overview.py` (the capture overview's
  pass), `extcap.py`
  (extcap helpers: their folders, interfaces and options), `editing.py` (editcap options
  of capture editing), `hexdump.py` (text2pcap options of Import from Hex
  Dump), `ber.py` (counting back-to-back BER records), `codecs.py` (G.722,
  G.726-32 and L16 decoders), `triage.py` (the AI triage's checks),
  `compare.py` (capture profiles and diffs),
  `mcp.py` (the MCP server), `mcp_schemas.py` (its tools' output schemas) and
  `standins.py` (its address stand-ins),
  `replay.py` (Replay to Service: records, planner, socket engine),
  `replay_cli.py` (its command line, `pcap-lens-replay`; the launcher
  `backend/pcap-lens-replay.py`),
  `sequence.py` (the sequence check: gaps, duplicates, late, restarts),
  `filterhelp.py` (a filter's
  field names, case hints, value counts), `plugins.py` (`tshark -G
plugins` and the plugin folders), `decryption.py` (decryption keys and
  GeoIP folders as `-o` options), `protocols.py` (Enabled Protocols'
  listings and Wireshark's switch files), `geoip.py` (a stdlib MaxMind
  `.mmdb` reader), `wsprofile.py` (Wireshark profiles: where
  they are, their colorfilters/dfilter_buttons/dfilters/dfilter_macros/
  gui.column.format), `voip.py` (RTP
  stream report, SIP calls, RTP stream
  analysis, G.711 decoding and WAV), `voip_protocols.py` (H.323, MGCP and
  IAX2 calls, IAX2 voice streams), `protocol.py` (error codes,
  request context), `cancellation.py`, `index_cache.py` (saved indexes),
  `procs.py` (stopping children, also
  when the kill is refused), `sandbox.py` (AppArmor/Snap detection and hints).
- `agents/pcap-lens.agent.md` (the PCAP Lens custom agent, `chatAgents`) and
  `skills/analyze-capture/SKILL.md` (`chatSkills`); see _Language model tools_.
- `backend/dissectors/example.lua` sample dissector (UDP/9999).
- `media/` icon (`icon.svg` → `icon.png`), `sample.pcapng` (a copy of the
  `mixed.pcapng` fixture that `generate.py` writes), `walkthrough/*.md` (the
  walkthrough's pages) and `screenshots/` (README only, not packaged).
- `docs/` (not packaged): `replay-to-service.md` (the feature's tracking
  notes), `sharkd.md` (a design note: sharkd as an accelerator) and `wiki/`, the pages of the GitHub Wiki (`Home.md`, `_Sidebar.md`,
  one guide per area; links are Wiki page names like `MCP-Server`). Sessions
  can't push the Wiki (`pcap-lens.wiki.git` isn't a session repository), so
  the maintainer copies `docs/wiki/*.md` into a clone of it and pushes. Keep
  them in step with README when a feature changes.
- `scripts/` release helper (`release.mjs`, tests in `test/scripts`), the AI
  evals (`evals/grade.mjs` pure, `evals/run.mjs` by hand), icon and
  screenshot renderers, `themes.js` (VS Code's Dark Modern, Light Modern and
  Dark High Contrast as CSS variables, for screenshots). Not packaged.
- `test/backend` pytest; `test/backend/acceptance` pytest-bdd scenarios
  (`features/*.feature` = brief's acceptance criteria against the backend,
  steps in its `conftest.py`, feature tag `@tshark` → skip without tshark,
  `@lua` → skip as root), `test/extension/unit` mocha (Node), `test/extension/suite`
  VS Code smoke test, `test/webview` mocha (lib + Chromium e2e), `test/fixtures`
  scapy-generated captures (`generate.ether()`, never `Ether()`: scapy
  would look the address up, an ARP request per packet that waits out its
  timeout where the user may send raw packets; minutes on a Mac with
  Wireshark's ChmodBPF), `mmdb.py` (writes the GeoIP test databases in
  `geoip/`), `h323.py` (H.225.0/H.245 messages in aligned PER, by hand) and
  `fake_dumpcap.py` (a stand-in dumpcap for
  capture tests: `PCAP_VIEWER_DUMPCAP` = JSON argv), `test/perf/bench.py`,
  `test/realworld/run.py` (every feature over real captures, by hand).

## Rules (from the brief — do not break)

- Never build shell strings; always argv arrays (`subprocess.Popen([...])`,
  `spawn(cmd, args, {shell: false})`). Never `shell=True`.
- Never put packet data into `innerHTML` (ESLint forbids `innerHTML`/`outerHTML`/
  `insertAdjacentHTML` in webview code). Use `textContent`/`createElement`.
- Webview CSP: `default-src 'none'`, scripts only with the per-load nonce.
- Backend runtime must stay **stdlib-only** (dev tools live in the uv `dev` group).
- stdout of the backend is protocol only; log to stderr.
- Kill child processes on close: `BackendClient.stop()` closes stdin → backend
  cancels requests and kills tshark (`PROCESSES.kill_all`) → SIGTERM/SIGKILL
  (tree kill with `taskkill /T` on Windows) as fallbacks.
- Never call `proc.kill()`/`terminate()` directly: use `procs.kill_process`
  (never raises) and `procs.stop_process` (reaps, closes pipes), or
  `procs.interrupt_process` (SIGINT for a clean stop; a kill on Windows). A
  sandbox can refuse the signal (see _Sandboxed tshark_).

## Writing acceptance scenarios

Add scenarios to `test/backend/acceptance/features/*.feature` using existing
steps where possible (`uv run pytest --collect-only test/backend/acceptance`
lists them; step definitions are in `acceptance/conftest.py`). New steps go in
that conftest. Keep step patterns specific: `parsers.parse` patterns such as
`the filter is {result}` also match longer sentences, so prefer `parsers.re`
with alternatives. Lists are written `a, b and c` and parsed by `items()`.
UI behaviour stays in the Chromium test (`test/webview/e2e.test.js`).

## Design decisions (defaults chosen where the brief was open)

- **Name**: the extension is shown as **PCAP Lens** (the editor, settings
  category, walkthrough, chat participant, messages); the Marketplace title
  (`displayName`) adds the words people search for, "PCAP Lens: PCAP &
  PCAPNG Viewer (Packet Analyzer)", with matching keywords (2026-11, after
  a keyword-named competitor; no "Wireshark" in the title, a trademark). The
  Marketplace refused "PCAP Viewer" ("Similar extension display name:
  pcapviewer already exists"; it publishes nothing on that error), so 0.4.1
  renamed every user-visible string. The extension ID `denpaz.pcap-viewer`,
  the `pcapViewer.*` commands, settings and context keys and the
  `pcap-viewer-<version>.vsix` file keep the old name: changing the ID would
  make it a different extension, and changing the prefixes would drop users'
  settings. The repository was renamed from `DenPaz/vsc_pcap_viewer` to
  `DenPaz/pcap-lens` in 2026-10 (GitHub redirects the old URL); package.json's
  repository, bugs and homepage URLs name the new one, since vsce builds the
  Marketplace links and the README's image URLs from them. Capture fixtures
  still carry "PCAP Viewer" in their payloads (test data).
- **Packaging of the backend**: a package (`backend/pcap_backend/`) rather than
  loose `server.py`/`pcap_service.py` files, managed by `pyproject.toml` + uv
  (no `requirements.txt`: there are no runtime dependencies).
- **One backend per editor panel** (not per document): the backend holds the
  current filter/sort view, so two panels on one file must not share it.
- **Row store on disk**: the open pass writes tshark's `-T fields` output to a
  temp file and keeps an `array('Q')` of line offsets (8 B/frame). Filters keep
  an `array('I')` of matching frame numbers (4 B/match), cached in an LRU keyed
  by expression and bounded by `pcapViewer.maxCachedFrames`. Scrolling never
  runs tshark. `RowStore.publish()` flushes and makes appended rows visible
  (`len()` = published rows); the index pass publishes every progress tick.
- **Streaming open** (`open {stream: true}`, what the host sends): the index
  pass runs in the pool (`_run_index`); `open` returns once FIRST_BATCH (1000)
  rows are published or after FIRST_BATCH_S (0.5 s) with some (`indexing:
true`), else when done (a test that expects a small capture's pass to end
  first raises FIRST_BATCH_S with `patch_service`: Windows CI's tshark took
  over 0.5 s for `http.pcap`'s 11 packets). The pass then reports through backend notifications
  `index {event: progress|done|failed}` (`service.notify` = `server.notify`;
  `BackendClient.onNotification`). An `_Indexing` object is "attached" under
  `_lock` when `open` publishes the partial capture, so a pass ending at the
  same moment either completes `open` or finalises the attached capture, never
  neither. The host subscribes before sending `open` and buffers events until
  the webview has its `init` (a fast "done" can beat the response). While
  indexing, `_require_view` grows the unfiltered view to the published rows;
  everything that needs all rows raises `IndexingError` (-32012): sorting,
  find, conversation stepping, extra column passes (follow stream), CSV/JSON
  export, coloring (the host starts coloring after "done"), and non-streaming
  filters. A streaming filter works (see _Streaming filters_). Non-relative
  time formats show relative times until done. Index notifications carry
  `view {filterId, matchCount}` when a filter is applied. The webview refuses
  sorting with a notice, grows `total` on `indexProgress` (`growList`, which
  drops the cached short last page), and `refreshRows()` on done. Closing cancels the pass and waits
  for it (`_close_file` drops `_lock` meanwhile: the pass takes it to finish),
  and also for the last pass's index save (`_last_index`: it runs after
  "done", and the work dir must not be removed under it). Progress events
  carry `phase`: `"catching-up"` (a resumed open re-reading its saved rows,
  with `resumedAt` and `position`) or `"indexing"` (was `"index"`), plus
  `restarted` once when a resume fell back to a full pass (see _Saved
  indexes_). **A pass counts as finished only when it really ended**: not
  cancelled, tshark not killed (`ProcessRegistry.kill_all` remembers what it
  killed, `was_killed`; `stream_lines` then raises CancelledError, and a
  negative returncode is a ToolError), every line read (`_read_rows` stops
  per line on a cancel; `_stream_rows` re-raises it after closing the
  generator). The old bug: at shutdown the server kills every child before
  the pass's token is cancelled, tshark's output just ended, and the rows so
  far were saved as a finished index.
- **Overlapping opens** (`_supersede_open`, `_open_lock`): one open (or
  capture_start) at a time per backend. A newer open or a `close` cancels the
  open in progress (its request answers -32800) and waits for it; before, it
  removed that open's work folder, which then attached a capture whose rows
  file was gone. A store read after its capture closed raises
  `StoreClosedError` (a CancelledError), not FileNotFoundError, and a saved
  index whose rows vanish while opening (another window) means indexing
  again. Neither client overlaps opens today (the host starts a backend per
  load; the MCP server opens each service once), so this is the protocol's
  own safety; `test/perf/stress.py` (by hand) found it.
- **Progress bar** (webview): `div#busy-bar.progress-bar` (created by
  `main.js`, between the filter bar and `#main`: `role="progressbar"`,
  `aria-valuemin/max`, `aria-valuenow` only when determinate, `aria-label`)
  with a `.progress-fill` whose width is set through CSSOM (allowed by the
  CSP, unlike a `style` attribute). `renderProgress()` shows what
  `lib.progressView` picks: indexing first (class `secondary` while catching
  up), then a streaming filter, an export (`exportProgress` from the host's
  `runExport`), coloring, and any request that reported progress
  (`busyRequests`: rpc id → fraction). A null fraction is `indeterminate` (a
  sliding animation; a static stripe under prefers-reduced-motion). The
  status bar text comes from `lib.indexingLabel` ("Indexing… 42% · 420,000
  packets", "Resuming… re-reading packets 1–N (already shown)").
- **Saved indexes** (`index_cache.py`, `open {cache: {dir, maxBytes}}`; the
  host passes `globalStorageUri/index-cache`, `pcapViewer.indexCache.*`): an
  entry `<key>/` holds `rows.tsv`, `offsets.bin`, `meta.json` (info, fields,
  column names, kept columns) and up to 4 `colors-<rules>.bin/.json`. The key
  hashes the capture's resolved path, size, mtime_ns and inode; tshark path and
  version (`--version`, cached per path); Lua scripts by content; Decode As;
  prefs; requested columns; and a fingerprint (names, sizes, mtimes) of tshark's
  personal configuration and plugin folders (`tshark -G folders`), which change
  dissection too. Entries are written to `.key.pid.tmp` and renamed; a load
  touches `meta.json` (LRU) and the rows are hard-linked (else copied) into the
  work dir, so pruning never pulls the file from under an open capture.
  Saving runs after the pass, in the background, also hard-linking. Size cap:
  least recently used first. Coloring results are saved per rules digest and
  reused by `set_coloring` (`_coloring_pass` is skipped). Finished filter
  results are saved as `filter-<sha256(expr)[:24]>.bin` (array('I') bytes, the
  8 most recent per entry) and loaded by `set_filter` before running tshark.
  A preference whose value is an absolute file path (the TLS key log) adds the
  file's size and mtime to the key, so new keys mean a new index. _PCAP: Clear
  Index Cache_ deletes the folder from the host. Custom columns added later are extra
  passes and not saved (the next open with them is a new key).
  **Complete and incomplete entries** (`CACHE_FORMAT` 2): meta.json has
  `frames` (= offsets) and `complete`; `load` returns both kinds and callers
  check `.complete`, and colors and filter results are only saved to, and
  loaded from, complete entries (`_complete` reads meta.json; format-1
  entries or a missing flag count as incomplete). `_save_index` (after the
  pass): finished → complete entry plus colors; cancelled (closed) → an
  incomplete entry with the rows read, when there are more than the entry it
  resumed from holds; a tshark failure → nothing (resuming would fail the
  same way). **Resume**: a streaming open whose key has an incomplete entry
  (`_resume_from`) copies its rows (a real copy: the pass appends to it;
  `RowStore.resume` truncates after the last row and reopens for appending),
  publishes them at once (`open` returns `indexing: true, resumedAt: N`) and
  starts the usual pass with `_Resume`. tshark can't start mid-file
  (dissection state such as TCP reassembly needs every earlier packet, and
  there is no seek by frame), so the pass re-reads from the start: rows ≤ N
  are not stored but compared at `RESUME_SAMPLES` (16) evenly spread frames
  plus the first and row N (`_sample_frames`, raw bytes). A mismatch (or a
  column tshark now rejects, or a capture that ends before N) raises
  `_ResumeMismatchError`: stderr says why, the entry is discarded and a full
  pass replaces the base store (`_replace_base`: filter/sort caches cleared,
  a "progress" event with `restarted`). Everything that needs every row
  keeps raising IndexingError until "done"; streaming filters work over the
  published rows. Closing again saves the larger N; finishing saves
  `complete: true`. Live and unsaved captures never get an entry (no key);
  pruning treats incomplete entries like complete ones. Tests close mid-pass
  with the cancel-aware `slow_index` fixture (`test_resume_index.py`).
- **Streaming filters** (`set_filter {stream: true}`, what the webview sends):
  after validation, `_start_filter` installs a view with a `_Filtering`
  (`view.live`) and runs `_filter_pass` in the pool; `set_filter` returns after
  FIRST_BATCH matches or FIRST_BATCH_S with `filtering: true`. The pass appends
  to `live.frames`; every progress tick copies it into `live.snapshot` (readers
  never see the array grow) and sends `filter {event: progress, filterId,
matchCount, fraction}`; the end sends `done`, `stopped` (`stop_filter
{filterId}`) or `failed` (with `message`). Stopped/failed views keep their
  matches (`view.partial`, not cached; applying the same filter reruns it).
  `_require_view` shows the snapshot, and while a streaming open still indexes
  only the matches among the published rows (bisect), even after the pass is
  done; such results are cached only once indexing is done. `_install_view`
  cancels the pass of the view it replaces; cancelling the `set_filter`
  request during its first wait restores the previous view. Matches stay in
  capture order while `live` is set (`_apply_sort` returns them unsorted and
  keeps `view.sort` None), so the first request after `done` sorts.
  `_require_complete` (IndexingError with `filtering: true`) guards find,
  conversation stepping and CSV/JSON export; `find_frame`/`view_frames` work
  (positions are stable while matches are appended). `_run_filter` checks the
  token per line, since tshark's buffered output would otherwise still come.
  Webview: `filtering`/`filterFraction`/`filterPartial`; ■ (`#filter-cancel`)
  cancels the request, then stops the filter; a sort chosen meanwhile gets a
  notice and applies on `done` (`resetView`); events for a newer `filterId`
  than the webview knows wait in `earlyFilterEvents` (a fast pass can report
  before its `set_filter` result arrives); a selected frame not found yet is
  kept and looked up again on `done`. The host forwards `filter` notifications
  as `filterEvent`.
- **TLS key log** (`pcapViewer.tlsKeyLogFile`, resource-scoped): `readSettings`
  resolves it like the dissectors folder (`resolveSettingPath`) and adds it to
  `prefs` as `tls.keylog_file` (`withTlsKeyLog`; it overrides that pref). Any
  pref ending in `.keylog_file` naming a missing file is a warning
  (`check_scripts`). Changing the setting reloads the sessions whose
  `keyLogFile` differs, without asking (extension.ts). Each load watches the
  file (`watchKeyLog`, RelativePattern on its folder, debounced 1 s) and offers
  a reload when it changes, one question at a time. _PCAP: Set TLS Key Log
  File…_ (`commands/tls.ts`) checks the file with `looksLikeKeyLog` (empty is
  fine: a fresh SSLKEYLOGFILE) and can stop using the current one. Tests use
  `generate.tls_keylog_capture`: a TLS 1.2 PSK session (no certificate) run in
  memory with `ssl.MemoryBIO` and `keylog_filename`, generated per run (the
  randoms differ, so it isn't committed; `tls_keylog` fixture, skipped without
  PSK support).
- **Column field names**: tshark ≥ 4.2 uses `_ws.col.def_src/def_dst/protocol/info`;
  older versions `_ws.col.Source/…`. The index pass tries the new names and
  falls back automatically when tshark rejects them. Unknown custom column
  fields are dropped with a warning (tshark's "Some fields aren't valid" is parsed).
- **Never duplicate `-e` fields**: tshark blanks the first copy of a duplicated
  field (found the hard way with `frame.number`).
- **File types**: tshark detects the format from the content, so the file name
  only picks the editor. Two `customEditors` contributions share one provider:
  `pcapViewer.editor` (priority `default`) for unambiguous capture files
  (pcap/pcapng/cap/ntar, `.gz`/`.zst`/`.lz4` compressed pcap(ng), `*.pcap[0-9]*`
  tcpdump rotation, snoop, ERF, PacketLogger, btsnoop) and
  `pcapViewer.editorOptional` (priority `option`: _Reopen Editor With…_ only)
  for generic extensions (`*.[0-9]`, `.log`, `.dmp`, `.trc`, `.ber`). VS Code
  matches selectors against the basename, ignoring case
  (`globMatchesResource`); the patterns were checked with VS Code's own
  `glob.ts`, and the smoke test opens every `test/fixtures/formats/` file to
  check which editor VS Code picks. `when` clauses use
  `activeCustomEditorId =~ /^pcapViewer\.editor(Optional)?$/`. Every pattern
  has a fixture (`test_every_file_pattern_has_a_fixture`); fixtures in other
  formats are hand-written by `generate.py` (stdlib only: gzip, `compression.zstd`
  (imported lazily: Pythons built without libzstd lack `_zstd`, and `--large`
  must work there),
  an LZ4 frame with stored blocks, snoop, ERF, PacketLogger, btsnoop, raw BER).
  Open progress is estimated only for uncompressed pcap/pcapng recognised by
  magic number (`sniff_format`); otherwise it's indeterminate (null fraction)
  instead of stalling at 99%. "isn't a capture file in a format TShark
  understands" becomes `UnsupportedFormatError` (-32011), shown in the viewer
  with a _Reopen Editor With…_ button. `exportFileName` strips compression and
  format suffixes (`trace.pcap.gz` → `trace-filtered.pcapng`).
- **Detail**: `tshark -r f -c N -Y frame.number==N -T pdml` plus `-x` in
  parallel. `-c N` stops reading after frame N (it counts packets _read_), so
  cost is proportional to N, and earlier packets are still dissected (TCP
  reassembly etc. stay correct). Detail of frame ~1M therefore costs about one
  pass over the file (20 s on the benchmark capture). The PDML is read up to
  `MAX_DETAIL_BYTES` (64 MB, `_bounded_pdml`): a looping dissector fills
  tshark's tree with a million items (4 GB for one packet of Wireshark's
  dvb_s2_table_coverage, which was read whole and never answered); past it
  tshark is stopped and a ToolError quotes its "Dissector bug" warning.
  A large decoded body is one huge field line (its hex in `show` and
  `value`, 5 characters a byte, and again in `data` and `data.data`: a
  14 MiB gzip body made a 73 MB line, "too large to show"), so a line past
  `MAX_PDML_LINE` (4 MB) arrives as a `tshark.LongLine` (`stream_lines
max_line`: its first bytes, `length` and `tail`) and
  `pdml.shortened_field` keeps the field's attributes and the start of its
  `show` (whole hex bytes, no cut entity or UTF-8 character: Codex
  review of the 0.39.1 PR), no `value`, closed as it was;
  `_bounded_pdml(long_fields)` lets HTTP Exchange keep `http.file_data` up
  to its `MAX_BODY_BYTES` (and raises the total by twice that). `_lines`
  collects a line's pieces in a list: adding each chunk to the line so far
  took minutes over http_xpress_blocks' 168 MB line.
  **Text that isn't UTF-8**: tshark escapes markup but writes a string
  from the packet into `show` as it is, so 4.6.4's PDML for packet 12 of
  Wireshark's `mswsp_budget.pcap.gz` (an MS-WSP column name with the bytes
  `F0 63 63 90`) wasn't well-formed and the whole detail failed;
  `pdml.parse_xml` (behind `parse_pdml` and HTTP Exchange's
  `sessions.http_messages`) reads such a document again with bad UTF-8 and
  the control characters XML can't hold as U+FFFD, as Wireshark draws them,
  only after a parse error, so a big document isn't decoded twice.
  **Two-pass details**
  (`packet_detail {twoPass: true}`): the webview asks for them when the
  capture is complete (not indexing or capturing) and has at most
  `pcapViewer.twoPassDetail` packets (default 10,000; carried in the
  `quickDetail` message as `twoPass`); the backend then runs `-2 -Y
frame.number==N` (no `-c`, both the PDML and the `-x` run), so references
  to later packets (`http.response_in`, …) appear, at the cost of two passes
  over the file per packet. It ignores the flag while `_indexing` is set.
  `_details` is keyed by (frame, two-pass); a quick request may answer with
  either kind's cached exact detail; a two-pass result carries `twoPass`.
- **Quick detail** (`packet_detail {mode: "quick", window}`): for frames past
  `pcapViewer.quickDetail.after` (default 20k) the webview asks for the exact
  and the quick detail together and shows whichever comes first; the exact one
  replaces the quick one (same frame: `showDetail` keeps expansion, the
  selected field and the scroll position; the quick request is cancelled when
  the exact one lands). Quick = `editcap -F pcapng -r <capture> <tmp> first-N`
  (reads records without dissecting: 0.13 s at the end of 1M packets) then
  `_dissect` of the window's last frame, ~0.3 s in all. The window numbers
  its frames from 1, so `pdml.renumber_tree` adds `first - 1` to
  `frame.number`, the "Frame N:" header, `*.segments` `#N(len)` references
  and every FT_FRAMENUM field (field catalogue; while it is still loading, a
  name list `_FRAMENUM_HINT`, and the catalogue is warmed in the background,
  once), only for values inside the window, and puts the capture's
  `frame.time_relative` back (the window measures from its own start).
  Result: `approximate: true, window: [first, N]`; the webview shows a sticky
  note ("only packets X–N were dissected…"). References to packets before
  the window are simply absent (e.g. `http.request_in`). A quick request
  returns the exact detail when cached or when the window starts at frame 1,
  and `{unavailable}` without editcap (the webview then waits for the exact
  one). Quick results have their own LRU (16) keyed by (frame, window). Ask
  Copilot uses quick details for late packets too, and the prompt says which
  trees are approximate.
- **Detail tree expansion** (`viewer/detail.js`): a node's children's rows
  are built the first time it opens (`setExpanded`); what is open is
  `state.expanded`, `lib.nodeKey` paths (names, else labels with digits as
  `#`), so the same fields open in the next packet and when the exact detail
  replaces the quick view (persisted: the last 200). Nodes to open, remembered
  ones or under an Expand All (`all`), go through one queue (`pending`,
  breadth first) that `drainPending` opens `lib.TREE_EXPAND_SLICE` (2,000)
  built rows at a time, the first slice at once and the rest after
  `setTimeout(0)`, so a normal tree opens as before and a tree of a hundred
  thousand fields never blocks the webview (building every row at once
  did); an Expand All stops at `lib.TREE_EXPAND_MAX` (50,000) built rows,
  with a notice, and goes on in the exact view when one replaces the quick
  one mid-run. Re-opening built rows is free, so slices count built rows.
  A node's children are built within the budget too (`buildChildren`:
  `entry.next` of them so far, the rest queued as a `more` item), also when
  opened by a click: one field with sixty thousand children built them all
  in one slice, past both limits (Codex review of the 0.34.0 PR).
  A packet's previously selected field may come in a later slice
  (`selectWhenBuilt`). **Expand All / Collapse All** (Wireshark's): the
  `#tree-expand-all`/`#tree-collapse-all` icon buttons in `#detail-views`
  after Tree | Diagram (hidden in Diagram view, disabled without a detail:
  `applyDetailView`), `Ctrl+→`/`Ctrl+←` in the tree (`⌘` on macOS, where
  Ctrl+arrows switch desktops; checked before the plain arrows, which
  ignored modifiers; VS Code binds Ctrl+arrows only for text editors), and
  the tree menu's Expand All / Collapse All plus Expand Subtrees (`Shift+→`)
  / Collapse Subtrees of the clicked node (they replaced a synchronous
  recursion). `collapseSubtrees` forgets the keys (`lib.subtreeKeys`),
  folds the built rows, drops queued opens below, and moves a selection it
  hides to the folded node (Collapse All: the top-level protocol). The
  packet window panel shares `lib.parentNodes` and `lib.topLevelOf`. The
  keys are in `lib.VIEWER_KEYS` (the `?` dialog), not package.json.
- **Packet diagram** (`lib.packetDiagram`, `viewer/diagram.js`): the details
  pane's _Tree | Diagram_ switch (`#detail-views`, in the sticky
  `#detail-head` with the comment bar and the quick-view note;
  `state.detailView` and the _Values_ toggle `state.diagramValues` persist in
  the webview state). Like Wireshark's, it draws each protocol's top-level
  fields only (not `frame`, `_ws.*`), 32 bits a row (`DIAGRAM_BITS`). PDML
  has no bit offsets or masks, so `diagramBits` reads them from the labels:
  `bitPattern` parses tshark's "0100 .... = Version: 4" (groups of 4), placed
  at the end of the field's bytes, or of its parent's when the pattern is
  wider (TCP's flag bits: 12-bit patterns on 1-byte fields inside the 2-byte
  `tcp.flags`); a field without one whose patterned children tile one width
  gets that width (TCP's Flags, IPv4's DS field; children without a pattern,
  like `tcp.flags.str`, are ignored; Ethernet's LG/IG bits don't tile, so the
  address stays 48 bits); else whole bytes. Fields are sorted by start, and
  one overlapping a field already placed (`tcp.seq_raw`, the calculated
  window) or outside the protocol's bytes (the payload) is dropped; uncovered
  bits are hatched gap cells. A field or gap of more than `DIAGRAM_FULL_ROWS`
  full rows keeps one row standing for all (`rows`, dashed bottom, "…" on
  the offset); at most `DIAGRAM_MAX_ROWS` rows (`more`). Cells are buttons
  placed with CSSOM `gridRow`/`gridColumn` (allowed by the CSP) in a
  33-column grid (byte offsets, 32 bits); picking one calls
  `detail.revealPath([proto, field])`, so the tree, bytes and diagram stay in
  step (`selectNode` → `markDiagramSelection`: the cells of any node on the
  selected node's path, `aria-current`); one cell takes Tab, arrows move
  between fields; right-click is the tree's menu (`showTreeMenu`). The diagram
  is drawn when shown and redrawn per detail. The e2e test runs axe on it
  without the bytes pane (the harness has no theme, so the field highlight's
  fallback blue sits under the browser's black text). `scripts/screenshots.js`
  writes `diagram.png` (README).
- **Byte sources**: PDML does not say which data source (frame vs
  reassembled, decrypted, decompressed) a field's `pos` refers to. `pdml.py`
  checks fields' raw `value`s (or `unmaskedvalue`s) against the `-x` buffers,
  at three levels: each top-level item and each nested item with children
  goes to the source its fields match best (`_matching_source`: +1 per match,
  −1 per mismatch, the inherited source unless another scores higher; a
  `*.fragments`/`*.segments` list inside it doesn't vote (an IPv4 header
  holding 44 fragments went to "Reassembled IPv4"), and bit fields' values,
  which may be masked, only break a tie (H.265 parameter sets from SDP);
  without evidence a top-level item stays in the previous one's source,
  moving to the next after a `*.segments`/`*.fragments` node); an item's own
  range stays on the enclosing source when it doesn't fit the matched one
  (`_own_source`); a leaf whose value isn't at its position moves to a
  source where it is, else to one it fills whole at position 0
  (`_locate_field`). All found by test/realworld: 6LoWPAN's IPv6 header only
  in "Decompressed 6LoWPAN IPHC" with no reassembly item before it
  (`sixlowpan.pcap`), EAP reassembled from RADIUS attributes nested in
  RADIUS (`radius-eap.pcap`, the EAP item spanning past the frame's end), a
  decrypted (D)TLS alert's fields under a record in the frame, and "TLS
  segment data" given its record's frame offset though its bytes are a
  whole "Decrypted TLS" buffer (the key-log test).
  The first source is always named "Frame" (`pdml.FRAME_SOURCE`): tshark 4.6
  prints "Packet (N bytes):" where 4.2/4.4 print "Frame", and single-source
  packets print no header at all, so the byte tabs and _Export Packet Bytes_
  read the same across versions.
- **Filter validation**: compile against a shared 24-byte empty pcap
  (`tshark -Y expr -r empty.pcap`), with the same `-X/-d/-o` options so Lua
  fields validate. **Where the error is**: tshark (4.0+) echoes a refused
  filter indented four spaces and marks the part under it (`^~~~`, byte
  columns); `filterhelp.error_span` turns that into [start, end) in UTF-16
  code units (the webview's string indexes), "Unexpected end of filter
  expression" into an empty span at the end, an echo that isn't the filter (a
  macro) into none. `validate_filter` returns it as `span`, and `FilterError`
  computes it from its message and `data.expr` (so set_filter's error has
  `data.span`). **Painting** (`viewer/filterpaint.js`, `lib.filterSegments`):
  `#filter-paint` behind the input (in `#filter-text`, same font and
  padding; `aria-hidden`) holds the text as spans `tok-field/operator/
function/value/string` (the debugger's and outline's theme colours) and
  `tok-error` (wavy underline; an empty one is a zero-width mark, so nothing
  moves); the input's own text is transparent (caret, selection and
  placeholder aren't), and the copy follows its `scrollLeft` (CSSOM
  transform). The input's `value` setter is wrapped, so every code path that
  sets the text repaints; a changed text drops the span; a
  MutationObserver on the input's class gives `aria-invalid` and drops the
  span when it stops being `invalid`. Ask-AI mode shows the input's own
  text. `lib.filterSegments` is a display tokenizer, not a parser: a word
  after a comparison or in a set is a value, one before `(` a function.
  **Showing it** (`showFilterError`, `lib.filterErrorText`): the line under
  the bar has an error icon and tshark's sentence in the UI font, without
  its echo of the filter and the `^~~~` line (the box underlines that part;
  an echo of a macro's expansion stays); notices (`showNotice`,
  `data-info`) get an info icon and the input's info colours instead of the
  error's. Find's status shows the first line, the whole message as its
  tooltip. While the suggestions are open, a validation error's line waits
  (`held`, `releaseHeldError` from `hideSuggest`): the text is usually
  half-typed ("ip.sr"); the box's tint and underline show at once, and the
  line appears when the list closes on the same, still wrong text. The find
  bar is VS Code's find widget's shape: ↑/↓ (`#find-prev`/`#find-next`) and
  × are icon buttons after the status, the box takes the room and wraps
  under the menus on a narrow editor. The comment box's placeholder and
  label name the packet. The loading/error overlay is opaque (the empty panes behind it
  read as part of it), an error has an icon beside the message in the usual
  font, and Names/Time stay hidden in the status bar until a capture loads.
- **Sorting** is backend-side over the current filter's frames: one column is
  read from the row store (cached, 3 columns max), sorted in Python, and the
  resulting order is cached per (filter, column, direction). Source/Destination
  and custom columns of FT_IPv4/FT_IPv6/FT_ETHER fields (catalogue lookup) sort
  by `cache.address_key`: IPv4 < IPv6 < MAC < other text, numerically within
  each, as one fixed-width hex string per row (no tuples, so memory stays flat).
  The Time column sorts by the time format shown: the absolute formats (and a
  time reference) keep capture order, the two delta formats sort by the delta
  (internal sort keys `@delta_displayed`/`@delta_captured`, computed from
  `frame.time_epoch`). Every request that returns or takes row indexes
  (`list_packets`, `find_frame`, `view_frames`, `find_packet`,
  `neighbor_frame`) carries `sort`/`timeFormat` and applies it first
  (`_apply_sort`): an index request must not overtake the page request that
  changes the sort (found by the multi-select e2e test: the selection was
  relocated with the old order).
- **Load log and slow first start**: `PcapEditorSession.load(reason)` logs
  why it (re)loads ("open", "Reload", "settings changed", "Lua dissectors
  changed"…) and the time to a ready tshark, to the first rows (streaming)
  and to "done" (`onIndexEvent`), so a slow open shows whether the time went
  to tshark. `initialize` (find tshark, `tshark --version`) may take
  `INITIALIZE_TIMEOUT_MS` (2 min): a first run after installing or updating
  Wireshark took over 30 s on macOS (the system checks the app bundle), then
  60 ms. After `SLOW_START_MS` (5 s) the overlay says so; a backend whose
  `initialize` failed is stopped at once. **Request log**
  (`requestLogLine`, from `BackendClient.settle`): every request that took
  `SLOW_REQUEST_MS` (1 s) or more gets "request N method: ok in 2.3 s",
  every failure its error code's name, code and first line, as a warning;
  cancellations, IndexingError and requests lost with an exited backend
  stay out. Never the parameters or results (filters, packet numbers,
  packet data). Adapted from Crumbs (2026-12), whose log lists every
  request with its timing.
- **Basic view** (`src/basicCapture.ts`, pure Node; `PcapEditorSession.showBasic`):
  when Python or tshark is missing (`fail` with a setting), the host reads
  the capture itself instead of only showing the error: pcap (both byte
  orders, µs/ns) and pcapng (sections, if_tsresol/if_tsoffset, EPB, SPB,
  obsolete PB), gzip unpacked in memory up to `MAX_GUNZIP_BYTES` (512 MB;
  zstd, lz4 and other formats are refused with a reason), indexed in 4 MB
  reads that yield every 20,000 packets; damage stops the index with a
  warning naming where (`truncated.pcap`: 10 of 11). `dissect` decodes
  Ethernet/VLAN, SLL v1/v2, raw IP, loopback, 802.11 (+ radiotap; source and
  destination by the DS bits, as tshark), ARP, IPv4, IPv6 (extension
  headers), ICMP, ICMPv6, TCP, UDP and a first look at DNS, HTTP's first
  line and TLS records, with Wireshark's field names and byte positions; a
  header cut short is marked `_ws.malformed`. Source, destination, time and
  length match tshark -n on every pcap/pcapng fixture but GTP tunnels (outer
  addresses) and 802.15.4; TCP shows raw sequence numbers. `init` carries
  `basic {missing, reason}`; the webview shows `#basic-banner`
  (`lib.basicViewText`, Set Up… = `setUp` → the walkthrough, Reload),
  and sorting says it needs tshark. `forwardRpc` answers from
  `basicRequest` (`answerBasic`, async: a cancel sets the request's
  `BasicRequestContext.cancelled`, `progress` posts "progress"): list_packets
  with every `timeFormat` and `timeRef` as the backend formats them
  (`timeText`, `formatSeconds`, `formatAbsolute`; "since previous displayed"
  = since the view's previous packet), packet_detail with its `number`,
  find_frame, view_frames, empty packet_comments and view_overview; a filter
  left in the box by a full load is cleared and comments can't be edited (the
  webview says why; the host ignores `setComment`); a simple packet block's
  captured length is cut at its interface's snap length, not its padded block
  (Codex review); the rest (statistics, export…) is a `NeedsToolsError`
  ("Expert information needs tshark: …", code TsharkNotFound).
  **Basic filters** (`src/basicFilter.ts`, pure): Wireshark's filter
  language minus slices, functions, arithmetic and field references (each
  refused saying it needs tshark), over `BASIC_PROTOCOLS`/`BASIC_FIELDS`
  (tshark's names, types and descriptions of what the dissector reads, plus
  `ip.addr`, `tcp.port`, `tcp.flags.*`, `tcp.len`, `http.request.method`,
  `dns.qry.type`, `_ws.col.*`…). Tested against `tshark -Y` (4.2):
  `and` binds tighter than `or`; `!=` is all_ne (`!==` any_ne; 4.2 refuses
  `~=`, so it's not offered); a comparison with an absent field is false;
  any non-zero number is a true boolean; a protocol's bytes for `contains`
  run to the end of its data (`ip`, `tcp` include the payload: Layer's
  `extent`); strings order case-sensitively, as tshark (Codex review:
  they were lower-cased, so `<= "GET"` missed GET), and a quoted string's
  bytes (`Token.bytes`, for `contains` and byte fields) are its text in
  UTF-8 with `\xHH` escapes as single bytes, as tshark reads them (they
  were Latin-1); errors are tshark's words where it has them, with a [start,
  end) span. `dissect(…, fields)` fills a field → values map (`put`; tree
  fields typed by `fieldValue`, the rest put directly); `BasicCapture.values`
  dissects only for non-frame fields. `set_filter` walks every packet
  (yielding and checking for a cancel every `FILTER_YIELD`; a newer filter
  supersedes by `filterSeq`), keeps `MAX_CACHED_FILTERS` results and sets
  `view` (`filterId` + 1); validate_filter, field_index (prefix or words),
  field_types, field_values, filter_hints, find_packet (filter, string,
  regex, hex; in bytes, list or details; marked), mark/ignore_packets work
  too. Differences from tshark on the fixtures are reassembly only: an HTTP
  message over several segments is HTTP at its first (tshark: its last), a
  pipelined second response isn't read, and tshark's `data` and
  `_ws.malformed` cover protocols the basic view doesn't decode. Added after comparing with a pure-JavaScript viewer: the
  first run without the tools showed only an error. Tests:
  `basicCapture.test.ts`, `test/webview/basic.e2e.test.js` (no tshark
  needed), and the smoke test's missing `tsharkPath`, then Reload.
- **Progress** during open is estimated from summed frame lengths vs file size
  (no capinfos needed up front); capinfos runs in parallel for metadata.
- **Virtualized list**: fixed row height; above 10M px of content the scroll
  range is compressed (`lib.computeWindow`) so >1.6M rows still scroll.
- **Sandboxed tshark**: Ubuntu's apparmor package ships `/etc/apparmor.d/tshark`
  (upstream since 2025), which confines `/usr/bin/tshark` to `/tmp` and
  Wireshark's folders, so `-r ~/x.pcap` fails with "You don't have permission
  to read the file". The backend is unconfined: `open` first reads a byte
  itself (real permission problems get their own message), and every tshark
  failure goes through `Tshark.error()`, which appends `permission_hint()`
  (AppArmor profile loaded in enforce mode → local-rule instructions; Snap →
  use the distro package; else generic). Temp files (empty capture, coloring
  config) live in `/tmp`, which the profile allows.
  The profile also only lets tshark receive signals from itself, so killing a
  cancelled tshark raises `PermissionError` (kernel log: `operation="signal"
… peer="vscode"`, VS Code's own profile, or `peer="unconfined"` in the
  tests). Hints and detection live in `sandbox.py`: `APPARMOR_HINT` suggests
  `owner @{HOME}/** rw,`, `signal (receive) peer=unconfined,` and
  `signal (receive) peer=vscode,` plus `apparmor_parser -r`, both for tshark
  permission errors and (`kill_denied_hint`) for a refused kill, logged once
  to stderr. Cancellation never depends on the signal (`procs.py`): the thread
  that owns a process polls (`communicate(timeout)` in `run()`, a selector on
  stdout in `stream_lines` on POSIX; Windows reads blocking, its kill always
  works), and `stop_process` closes our end of stdout when the kill is refused,
  so tshark's next write fails (the kernel's SIGPIPE isn't mediated) and it
  exits. Anything still running after `STOP_TIMEOUT` goes to a reaper thread
  (it stays in `PROCESSES` until reaped), so no pipe or `Popen` is leaked
  (pytest turns ResourceWarning into errors). `test_procs.py` fakes the
  refusal with real children whose `kill` raises `PermissionError`.
- **Lua as root**: tshark refuses Lua when run as root; the backend warns. The
  Lua integration test skips as root (CI runs as a normal user).
- **Field catalogue** (`fields.py`): `tshark -G fields` must be tshark's
  _first_ option (anything after it is a name filter), so it can't take
  `-X lua_script:`. Lua fields are picked up by a second `-G fields` run with
  `WIRESHARK_PLUGIN_DIR` pointing at a temp folder holding numbered copies of
  the configured scripts; that run replaces the global plugin folder, so both
  outputs are merged (deduplicated). Prefix search bisects a sorted,
  lower-cased key list (~250k entries). The webview warms it after `init`.
- **Autocomplete UX**: nothing is preselected, so `Enter` always applies the
  filter unless a suggestion was picked with the arrows; `Tab` takes the
  first suggestion. Operators are only offered right after a space (or on
  `Ctrl+Space`). Context detection (`lib.completionContext`) is heuristic:
  field / comparison operator / logical operator / value / none.
  **Values** (adapted from Crumbs, 2026-12): after a field and a
  comparison (`VALUE_COMPARISONS`: not `matches`, `~` or `in`), unquoted
  (`VALUE_CHARS`: an address with colons is one value) or in the string
  after one (`quoted`: from its opening quote to its closing one, which a
  pick replaces), `autocomplete.js` asks `field_values {field, sample:
VALUE_SAMPLE}` (10,000) once per field and load (`fieldValues`, cleared
  on init; a failure other than "not a field" isn't kept, since the
  capture may not be open yet) and adds the values of packets shown
  (`lib.treeFieldValues` over each detail, `observeFieldValues`: 40 per
  field, 256 fields), "seen" after the capture's counted ones;
  `lib.valueSuggestions` writes them as `filterLiteral` does (strings
  quoted, booleans 1/0) and puts those starting with what is typed first.
  `sample` makes the pass `-c N`, unless the Filter Builder's whole count
  is cached (then `sampled: false`); a sampled pass reports no progress
  (no busy bar while typing); the basic view reads the first N packets the
  same way. Picking an operator or a value opens what comes next (its
  values, then `&&`/`||`), as Crumbs' completion does. `init` closes an
  open list (`resetValueSuggestions` → `hideSuggest`): it stayed until the
  focus left the box, so a value of the capture before could be picked
  (Codex review of the 0.40.0 PR).
- **Per-capture settings**: `luaScripts`, `dissectorsFolder`, `decodeAs` and
  `prefs` are `resource`-scoped and always read with the capture's URI
  (`readSettings(session.uri)`, `getSetting`), so multi-root folders can differ.
  Writes go through `updateSetting(key, value, scope)`, which targets the most
  specific level that already defines the key (`configTargetFor`).
- **Saved filters** are the `pcapViewer.savedFilters` setting (not
  `globalState`): user vs workspace scope gives "global or workspace"
  persistence, and they sync and can be edited in settings.json. Recent-filter
  history stays in `globalState` (50 entries).
- **Follow stream** uses tshark's `-z follow,<proto>,raw,<n>`: one hex line per
  segment, lines starting with a tab come from node 1. Exact bytes, so ASCII,
  hex dump and raw views plus raw save are all rendered client-side. The
  stream number for a packet comes from `tcp.stream`/`udp.stream`, extracted
  once through the row-store column machinery (first follow costs one pass).
  TLS/HTTP/WebSocket follow the TCP stream number. Payload is capped
  (`maxBytes`, 16 MB). **HTTP/2 and QUIC** multiplex streams in one
  connection: `follow,http2,raw,<tcp.stream>,<http2.streamid>` and
  `follow,quic,raw,<quic.connection.number>,<quic.stream.stream_id>`
  (`STREAM_FIELDS`/`SUBSTREAM_FIELDS` in `service/streams.py`). One `-Y`
  fields pass per connection (`_substreams_of`, LRU 8 in `_substreams`) lists
  each packet's sub-stream ids; the result carries `substreams` and the
  `substream` followed: the asked one, else the frame's first, else the
  lowest (HTTP/2 skips 0, the connection's own frames, when it can; QUIC's
  stream 0 is data). No sub-streams (TLS without keys, not HTTP/2) answers
  at once with a `hint` (key log, Decode As) instead of running follow.
  tshark 4.2's SIP follow refuses every argument form from the command
  line, and DCCP is rare, so neither is offered. The panel's _Sub-stream_
  select (`#follow-substream`, "0 (connection)" for HTTP/2) posts `stream
{stream, substream}`; filters come from `lib.streamFilter(proto, stream,
substream)` (`… and http2.streamid eq N`). Views: the text ones
  (`lib.decodeStream`: ascii, utf-8, utf-16 LE, latin1 by hand since the
  web's "iso-8859-1" is windows-1252, ebcdic = code page 037), all cleaned
  like ASCII (CR before LF dropped, C0/DEL/C1 as "."), each segment decoded
  on its own; `lib.cArray` (`char peer0_0[] = {`, 8 bytes a line); YAML
  (`lib.yamlPeers` as a part without a direction, then `lib.yamlSegment`
  with base64 data; no packet numbers or times, which raw follow output
  lacks). Saving text names the extension (`ext`: txt, c, yaml). The
  fixture `streams.pcapng` (generate.py `streams_packets`) holds a
  prior-knowledge HTTP/2 connection (streams 1 and 3; tcp.stream 0), a
  WebSocket conversation (tcp.stream 1) and a QUIC connection (streams 0
  and 4) encrypted by `test/fixtures/quic.py` (pure-Python AES-128-GCM and
  header protection, checked against the NIST and RFC 9001 vectors in
  `test_follow.py`): client and server Initials with ClientHello/
  ServerHello, then 1-RTT packets keyed by made-up traffic secrets stored
  in the pcapng's Decryption Secrets Block, so tshark decrypts it without a
  key log setting.
  The panel's search (`#follow-find`, `lib.findRanges`: case-insensitive,
  non-overlapping, at most 10,000 matches) works on the rendered text of the
  current direction and format, per segment (a match can't span two), and
  rebuilds the segments with `<mark class="find-match">` text nodes (never
  markup); Enter / Shift+Enter / the arrows move `current` (wrapping,
  scrolled into view), Esc clears, Ctrl/Cmd+F focuses it. With one direction
  shown, the status counts its segments ("3 of 9 segments (one direction)"),
  "No matches" adds how many the other direction holds (`noMatchText`), and
  a direction that sent nothing says so (`p.follow-empty`, "a → b sent no
  payload.") with _Show Entire Conversation_ (`#follow-show-both`, the focus
  then on the direction select) instead of a blank page. _Filter Out This
  Stream_ posts `filterOut {expr}` (`lib.streamFilter`); the host applies
  `settingsModel.filterOutExpr(currentFilter, expr)`: `(current) && !(…)`, or
  only `!(…)` when there is no filter or it is that stream's.
- **Statistics** parse tshark's human-readable `-z` reports into one generic
  table model (`stats.py`: columns, rows with optional `filter`/`frame`/`depth`),
  rendered by one panel (`src/webview/stats.js`). The title, toolbars and
  status stay in view (`#app.fixed-head`) and the chart, map and table
  scroll in `.results`, sideways too (a wide table such as TLS Servers
  scrolled the buttons away with the page); scrolled sideways
  (`.results.scrolled-x`, toggled on its scroll) the table's first column
  stays put (`position: sticky`, a divider), so a row is still known in a
  narrow panel: only then, since the pinned cell paints its row's
  background itself (`--row-bg` over an opaque `--pin-base`, with
  fallbacks: an undefined theme colour dropped the whole background) and
  redraws the row's selection ring, which it covers; Capture File
  Properties' values break anywhere (`td.break-anywhere`: a SHA256 or a
  long path ran off a 700 px panel); `.panel-busy` (base.css's
  `.progress-bar`, fixed along the top) slides while a query runs and fills
  when the pass reports progress (StatsPanel forwards `onProgress` as
  `progress {id, fraction}`; "Running tshark… 42%"). `#stats-stop` (beside
  the status in `.status-row`, shown while a query runs) posts `cancel`;
  the cancelled answer then says "Stopped." (the table before stays), and a
  focus on the button moves to the table when it hides. The table is a `grid`
  (`tabindex` 0, `aria-activedescendant` = the selected row's
  `stats-row-<index>` while it is drawn, rows `aria-selected`): ↑/↓,
  Home/End and the page keys move the selection (`tableKey`, through rows
  not drawn yet), Enter does a double-click's work (go to the packet, else
  apply the filter), → / ← open and close a pair of hosts and ← goes from a
  connection to its pair; sortable headers take Tab and Enter/Space and
  keep the focus. Unfocused, the selection is VS Code's inactive one with a
  `focusBorder` edge, as in the viewer. Action buttons keep one order, the
  primary one first (Expert put Go to Packet first). A table of more than
  `lib.VIRTUAL_TABLE_ROWS` (2,000) rows draws only the rows on screen
  (`drawWindow` on `.results`' scroll, `lib.tableWindow`; spacer rows stand
  for the rest; `aria-rowcount`/`aria-rowindex`; fixed column widths from
  `lib.columnChars`, the cells being monospaced, the widest text column
  taking what is left). _Filter rows_ (`#stats-search`, Ctrl/Cmd+F, Esc
  clears; not for io or properties) narrows the rows already loaded with
  `lib.searchRows` (every word in the cells as shown; in a tree a match
  keeps its parents and its children), debounced, after sorting; the status
  says how many are shown, Copy as CSV copies them, and a selection it hides
  is dropped; when no row is left, the table's `tr.no-match` says so with a
  _Clear Filter_ button (`#stats-search-clear`, the focus then on the table). Sizes like "12 kB" are
  converted with SI units. tshark 4.6 adds a top-level `frame` row to the
  protocol hierarchy (eth at depth 1, dns at 4; 4.2: 0 and 3), so tests check
  parent rows ("dns one level below udp") and totals, never absolute depths.
  Percentages divide by the depth-0 rows, which cover every packet either way;
  the table draws a bar before each (`td.pct`, as Wireshark does). Expert info joins `-z expert` (severity/group/
  protocol/count) with a `-T fields -e _ws.expert` pass (aggregator `\x1e`)
  to get frame numbers. The report always has a display filter (`frame` when
  there is none, `_expert_spec`): only a filter makes tshark build the
  protocol tree, which some dissectors need to raise a problem
  (network.pcap's SCTP is "Malformed" only then), so the unfiltered report
  left out errors the fields pass and Wireshark show. A multi-line message (a
  packet comment) continues on raw lines of its own in the report and is
  escaped (`\n`, `\t`) in the fields pass; the row joins and escapes it the
  same way to find its frames (tshark 4.6's fields output doubles the
  backslashes, so both sides go through `stats.expert_key`; found when CI's
  Linux runners moved to 4.6.4). Rows are matched by regex because multi-word groups
  ("Response code") overflow tshark's fixed-width column. The display-filter
  limit uses each tap's own filter argument (`conv,tcp,<filter>` etc.).
- **Shared tap passes** (`taps.py`, `TapBatcher` on the `_Open`, used by
  `StatisticsMixin._tap`, which `_io`, triage and VoIP's `rtp,streams` go
  through too): reports asked for within `WINDOW_S` (50 ms) of each other
  with the same `batch_key` run in one tshark pass (at most `MAX_BATCH` 8).
  Each report sits between sentinels, conversation taps of link types next
  to no capture has (`conv,fddi` first, `conv,tr` between, `conv,ipx`
  last; tshark 4.2 prints taps last first), and a pass whose output doesn't
  hold them all in order isn't split (`split_reports` None): each caller
  then runs its own, so a failing report gets its own error. A report alone
  gets its pass's `RunResult`, checked as before. The key keeps reports
  dissected alike together, since a report's result must not depend on
  which others were asked for at the same time: same tshark options, and
  both naming `frame` or neither (a filter naming it gives phs a "frame"
  row). Sentinels with a filter did the same, hence conversation taps. Each
  report of a shared pass equals its solo output byte for byte
  (`test_taps.py`, five fixtures). **Every `-z` pass builds the protocol
  tree** (`tshark.TREE_FILTER`, `-Y "_ws.malformed || !_ws.malformed"`:
  every packet, no protocol named, so phs gains no row; the shared runner,
  Follow Stream and `-z hosts`; as `-R` too in Export Objects' `-2` pass,
  whose first pass builds no tree without one): a dissector caught in a loop is stopped by
  the tree's 1,000,000-item cap with a "Dissector bug" warning, and without
  a tree nothing stops it. tshark 4.2 and 4.6's RDT on a PDU over 64 KiB,
  and 4.6's DLMS and OpenFlow v6 on Wireshark's `rdt`/`cosem`/`openflow_v6`
  coverage captures, ran conversations, endpoints, RTP streams and the AI
  features built on them until killed (2026-12; `dissector-loop.pcap.gz`,
  `generate.dissector_loop_pcap`: 140 bytes, an exported PDU for `rdt`
  then 65,544 zeros). Before, only some taps built a tree (`builds_tree`:
  phs, io,stat, filtered taps), and the key kept reports with and without
  one apart (network.pcap's SCTP is "Malformed" only with a tree); now all
  do, so they share. Cost, 200k packets with TCP analysis on: a report
  alone 10–40% slower (conversations 3.0 → 3.6 s); the summary's six
  statistics together 7.9–9.6 → 7.4–7.8 s (one pass fewer). The harness's
  last notes on `rdt_coverage` after that are tshark's own output: a JSON
  dissection export with bytes (`-x`) writes every field's raw bytes, 6.7 GB
  for packet 43's capped million items (Wireshark's would too), and the
  detail of that packet passes `MAX_DETAIL_BYTES`.
  200k packets, TCP analysis on, 4 CPUs: capture profile 19.1 → 13.5 s
  (tshark CPU 68 → 43 s), the summary's six statistics 14.6 → 15.2 s (CPU
  34 → 27 s: the server's 4 request threads start the last two too late to
  join). capture_profile's pool now runs all its parts at once.
- **Group by hosts** (TCP/UDP conversations, `#stats-group`;
  `lib.groupConversations`, `sortGrouped`, `endAddress`): the webview
  groups the rows it has by their two addresses (no query): a parent row per
  pair with summed cells (each connection's A → B counted in the pair's
  direction), the earliest start, the span to the last end, the summed
  activity when every child has a chart, `filter` the pair's addresses and
  the transport, `group`/`count`; its connections follow at depth 1 with
  `parent`. Memoized per table (`groupedCache`, so the selected row stays
  the same object; cleared when the charts arrive). Groups start closed
  (`state.expanded`); a parent's first cell starts with a toggle button
  (chevron, count, `aria-expanded`, a label naming the connections), and
  `renderTable` puts the focus back on it after any redraw (the charts
  arriving redrew it under a test). Searching shows every match with its
  pair; sorting sorts parents, then each group's children. The limit
  checkbox is `#stats-limit` (tests picked the first checkbox).
- **Activity charts** (`activity.py`, `stats_activity {kind, type,
filter}`; conversations and endpoints): each row's bytes over time as a
  small SVG bar chart in an _Activity_ column (`sparkCell`,
  `lib.activityBars`, `lib.activityLabel` as the chart's name: its busiest
  interval). A fields pass over every packet (`activity.FIELDS`: time,
  length, eth/ip/ipv6 addresses, tcp/udp ports, aggregator `\x1e`) costs
  several times the report (200k packets: 0.7 s → 5.6 s), so `stats` only
  answers the report and keeps its table on the `_Open` (`f.reports`, LRU 4,
  by kind, type and counted filter); StatsPanel then asks `stats_activity`
  (one at a time, cancelled by a newer query) and posts `activity {id,
activity, rows}`, which the webview merges row for row into the table of
  that query (`state.resultId`). `activity.Grid` keeps one interval for
  every key (`overview`'s steps, merging all keys' buckets when it grows),
  `packet_keys` maps a packet to rows (a sorted pair of ends, or each end;
  a tunnel's headers each count, UDP/TCP ports with the IP header carrying
  them, matched from the innermost), and `attach` charts the `MAX_ROWS`
  (2,000) busiest rows: rows sharing ends (a reused TCP port, RTP's
  directions, which tshark lists apart) take the buckets their own Rel
  Start…end overlaps, and every chart is scaled to its row's bytes (an
  ICMP error quoting a header counts in the pass, not in tshark's report).
  A failed pass only leaves the charts out.
- **Expert indicator** (`expert_summary`, `lib.expertStatus`,
  `status.js` `loadExpertSummary`): one `-q -z expert,comment,<filter>` pass
  (`_expert_spec`, as the table)
  (`stats.parse_expert_counts`: the section headers' totals per severity),
  cached on the `_Open` (`f.expert`); IndexingError while indexing, so the
  webview asks on init when not indexing and in `onIndexDone`. It reports
  no progress (a background pass mustn't show the busy bar; the progress-bar
  e2e test caught that). `#status-expert` shows the most severe of errors,
  warnings and notes ("No problems" else) with a Codicon in the editor's
  error/warning/info color, every count in the tooltip, and posts
  `runCommand` for _Expert Information_; `expertSeq` drops a stale answer.
- **Field info** (`lib.fieldStatus`, `detail.js` `showFieldStatus`):
  `#status-field` (after `#status-left`, hidden when no named field is
  selected) shows Wireshark's "Time to Live (ip.ttl), 1 byte": the
  description comes from the `field_types` lookup the frame links already
  make (`state.fieldTypes`), so `loadFieldTypes` refreshes it when it lands
  (until then only the name and size).
- **Overview strip** (`view_overview {buckets, find, sort…}`,
  `viewer/overview.js`, `lib.overviewBox`/`overviewIndexAt`): a 12 px
  `<canvas id="list-overview">` beside `#list-viewport` (both in
  `#list-body`), like Wireshark's intelligent scrollbar. The backend cuts
  the current view (filter and sort) into at most `MAX_OVERVIEW_BUCKETS`
  (4096) buckets, one per canvas pixel row: `colors` = each bucket's most
  common rule color (ignored packets don't count), `flags` = marked (1),
  commented (2: the file's comments with the unsaved edits applied), found
  (4: the last `find_packet` hit bitmap, `_find_hits`, only while the find
  bar is open). No colors, marks, comments or hits = `rows` with no buckets
  (hidden strip). 0.4 s for 1M colored rows. The webview fetches when its
  key (filterId, sort, time format, total, coloring id, mark/ignore counts,
  `rowsVersion`, `findVersion`, height) changes, debounced 200 ms (3 s while
  indexing or filtering), and drops answers for an old filterId. Lanes: the
  rule's stripe color (`lib.ruleStyle(…, "stripe")`), then three 3 px lanes
  (comment, mark, found: `--overview-*` CSS colors) and a box for the rows
  on screen. Click or drag (pointer capture) centres that row
  (`scrollTopForIndex {center: true}`). `aria-hidden`: the list itself is
  the accessible view.
- **Keyboard shortcuts** (`viewer/shortcuts.js`, `lib.shortcutSections`,
  `pcapViewer.showShortcuts`, a viewer command): `?` (not while typing, no
  modifiers) or the command opens `#shortcuts`, a modal `dialog`: the
  webview's own keys (`lib.VIEWER_KEYS`, kept by hand: they are handled in
  the webview, not package.json) and then every command with a keybinding
  from the ☰ list (`state.commands`, so it follows package.json), `⌘` for
  `Ctrl+` on macOS. Focus goes to the close button and comes back on close
  (Esc, the button, a click on the backdrop); Tab cycles button ↔ list.
  Adding it surfaced a real ARIA bug: `aria-expanded` sat on the tree's
  `.node-row` (no role) instead of its `treeitem`.
- **Empty list** (`viewer/empty.js`, `lib.emptyState`/`filterHintItems`,
  backend `filter_hints {expr}`): `#list-empty` (drawn by `renderEmpty()`
  from `updateSpacer` and `updateStatus`, redrawn only when its state key
  changes) says why there are no rows: a streaming filter still looking
  ("searching", with the fraction read), a filter that matched nothing
  ("no-match": stopped early, or packets still being read), a live capture
  waiting for packets, packets being read, an empty capture. For "no-match"
  it offers Clear Filter, Previous Filter (`state.previousFilter`, set by
  `applyFilter` when the expression changes), Edit Filter and Build Filter…,
  and asks `filter_hints` once the capture is indexed (cached per expression
  in the webview and the backend, `_filter_hints`; not cached while
  indexing). The backend names the filter's fields (`filterhelp.filter_fields`:
  names outside strings that the field catalogue knows, not functions or
  keywords, at most `MAX_HINT_FIELDS`), finds which occur in no packet with
  one `-Y "(a) || (b)" -T fields -E occurrence=f -e a -e b` pass that stops
  once each was seen (`frame`, `_ws`, `geninfo` count as present; a bare
  protocol field prints its label, so presence = a non-empty cell; this
  handles mDNS's `dns.*` fields, which a protocol hierarchy check would
  get wrong), and gives `caseHints` for `field == "Text"` on string fields
  that occur: `lower(field) == "text"` (a `matches "(?i)…"` hint would need
  `\.` escapes, which tshark refuses in strings). The webview shows missing
  fields (with Protocol Hierarchy), case hints with Apply, else "Every field
  occurs…" with _Values of <field>…_ buttons that open the builder.
  A button there that had the focus goes away when the panel hides or is
  redrawn, which left the focus on the page (Tab began at the top):
  `renderEmpty` puts it on the packet list, or on the button of the same
  name after a redraw (the hints arriving). **Announcements**: the status
  bar's counts aren't a live region, so `core.announce` says what an action
  did through `#announce` (polite): a filter's matches when it is done
  (`lib.filterAnnouncement`: "6 of 26 packets match the filter.", "Filter
  cleared…"; none for no match, which the empty list's own region says)
  and copies ("Copied").
- **Filter builder** (`viewer/builder.js`, `lib.builderOperators`,
  `filterLiteral`, `builderTerm`, backend `field_values {field, limit}` and
  `field_index {words}`; the `#filter-build` button, viewer command
  `buildFilter`, the details menu's _Build Filter from Field…_ with field and
  value, the empty list): a modal `#builder` dialog (shares `.dialog-box` and
  `.dialog-head` with the shortcuts list; Tab stays inside, Esc and the
  backdrop close it, focus goes back to `returnTo` or the element focused
  before, if still visible: a context-menu item is hidden by then). The field
  box is a combobox over `FieldCatalog.find` (every word in the name or
  description; exact name, name prefix, a dotted part equal to the query
  (`ip.ttl` for "ttl"), name substring, then descriptions; protocols as
  `type: "protocol"`; the lower-cased texts are built on first use).
  Relations follow the type (present/absent always; ordered types get < >;
  strings contains/matches; `in` takes a comma-separated list, since tshark
  4.2 rejects `{80 443}`). Values: booleans as 1/0 (tshark prints
  True/False), strings, absolute times and chars quoted. `field_values` is one
  `-Y field -T fields -E occurrence=a -e frame.number -e field` pass with
  progress (`phase: "values"`), a packet counting once per value, at most
  `filterhelp.MAX_DISTINCT` (10,000) distinct values counted (`more` for the
  rest), the `MAX_VALUES` (200) most frequent returned, cached per field (and
  `filter`, which narrows the pass to `(field) && (filter)`; validated) once
  indexed (`_field_values`). The value list is a listbox (arrows, Home/End);
  the preview combines the term with the bar's filter (`lib.combineFilter`:
  replace, and, or, and not; "and" by default when the bar has a filter) and
  is validated (debounced); Apply applies it, Put in Filter Bar only fills the
  box.
- **Recent Captures** (`src/recentCaptures.ts`, `src/commands/recent.ts`):
  a view container `pcapLens` in the activity bar (`media/activity.svg`,
  monochrome; `.vscodeignore` drops `media/*.svg` but keeps it) with the tree
  view `pcapViewer.recentCaptures`. Every load of a capture on disk (not unsaved ones) remembers it in `globalState`
  (`pcapViewer.recentCaptures`, `MAX_RECENT` 20, most recent first, one per
  path; `parseRecent` checks the stored data), again on "done" for the final
  count. Items: file name, "1,234 packets · 2.1 MB · 3 h ago", a tooltip with
  path, format, time span; a click runs `vscode.openWith(uri,
"pcapViewer.editor")` (any file name); a missing file shows a warning icon
  and no command. Inline ✕ and the context menu remove an entry; Reveal File
  (`revealFile`) and Copy Path; the title bar has Open File, Start Capture,
  Refresh, Clear and (overflow) Open Sample Capture. Ages refresh when the
  view becomes visible. `viewsWelcome` (shown while the list is empty) links
  Open File, Open Sample Capture, Start Capture and Get Started. The item
  commands are hidden from the palette and in `EXCLUDED_COMMANDS`; _Show
  Recent Captures_ (`<view>.focus`) and _Clear Recent Captures_ are in ☰
  Other. The extension's API exposes `recent` for the smoke test.
- **Service statistics** (`stats {kind: http | dns | plen | srt}`): HTTP
  (`type` packets/requests/load = `-z http,tree` / `http_req,tree` /
  `http_srv,tree`), DNS and packet lengths are tshark's stats_tree reports,
  parsed by one `parse_stats_tree`: the header is the line above the first
  rule of dashes (its first column is "Topic / Item", or since tshark 4.4 a name
  the tree sets: "Packet Type" for HTTP and DNS, found on macOS/Windows CI), the
  first value column starts at "Count" (a long first-column name may leave one
  space), the others are two or more spaces apart, and the header's column
  starts cut each row (topics hold spaces, empty cells are blank). A
  first-column name longer than every topic isn't cut and pushes the header's
  value columns right: the rule is as long as a row, so the header's extra
  length is the shift. One space of indentation per level; columns empty in
  every row are dropped. Rows whose path maps onto a filter carry it (`_TREE_FILTERS`:
  status classes/codes, methods, host + URI, address/host/OK-Error chains in the
  load tree, DNS rcode/opcode/type/class/name by value, by the row's parent only (4.2 nests them
  under Total Packets, 4.6 puts them on top and adds Query Name and Answer Type), length buckets); the
  acceptance tests count each filter's matches against the row. Service response
  time: `-z icmp,srt` / `icmpv6,srt` (own format, one row going to the slowest
  reply) and the generic SRT table of the taps that need no arguments
  (`SRT_PROTOCOLS`; DCE-RPC/ONC-RPC/SCSI need one and aren't offered), whose
  single table's `Filter:` field + Index give row filters (several tables, as
  SMB prints: a Table column, no filters). `type: "auto"` picks the first
  protocol the protocol hierarchy shows (`SRT_PHS_NAMES` for names that
  differ); results carry `type` and `available` (the webview marks those ●).
  Tree kinds (`TREES` in stats.js) keep their order and aren't sortable.
  `services.pcap` (generate.py) has HTTP with several codes/methods/hosts, DNS
  of several types, SNMP gets and ICMP echoes (one unanswered).
- **Filter buttons** (`pcapViewer.filterButtons`: `{label, filter, comment?}`,
  `normalizeFilterButtons`, at most 50; window scope like saved filters): the
  host posts `filterButtons` on "ready" and on setting changes; the webview's
  `#filter-buttons` toolbar (in `#toolbar` after `#nav-tools`, hidden when empty) applies a
  button's filter on click (it goes into the filter box first) and marks the
  applied one `aria-pressed` (`updateFilterButtons`, from `updateStatus`). **+**
  posts `addFilterButton {filter}`; `contextmenu` (right-click, Shift+F10, the
  menu key) posts `editFilterButton {index, filter}` and the host
  (`commands/filterButtons.ts`) offers edit label/filter/comment, move, remove
  in a QuickPick, locating the button by index if it still holds that filter
  (the setting may have changed). Filters are validated with the session's
  `validateFilter` before they're stored.
- **Import from Hex Dump** (`import_hexdump {text | input, dest, …}`,
  `hexdump.py`; `commands/importHexDump.ts`): text2pcap (found next to
  tshark) with `-F pcapng` and options checked in `text2pcap_options` (offsets,
  `-t` time format, `-D`, `-a`, `-l` or a dummy header `-e/-i/-u/-T/-s/-S/-P`
  with `-4/-6` addresses; a dummy header forces Ethernet), text written to a
  temp file, output through `atomic_output`; "wrote 0 packets" is an
  InvalidParamsError and writes nothing (`no_packets_message`: it names a
  hex stream when the text looks like one; checked before the exit code,
  since text2pcap fails with "result out of range" on a long stream read
  as offsets). **Hex streams** (`offsets: "stream"`): bytes written together
  (Copy as Hex Stream, `tshark -e data`) or colon-separated, one packet per
  line, which text2pcap reads in no mode (`-o none` makes every byte one
  packet), so `stream_as_dump` rewrites them as a dump (16 bytes a line,
  offsets from 0 per packet) and runs `-o hex`; no times or directions. Needs no open capture (`withBackend`).
  The host asks source (editor/selection, clipboard, file), offsets
  (`guessOffsets`: every line a stream line = stream (the sample's last line
  may be cut), spaced bytes only = none, else the base in which offsets
  advance by the previous line's byte count, hex on ties), what the bytes
  hold, and times; `hasAsciiColumn` adds `-a` for hexdump -C. Args
  `{text | input, options}` skip the questions (smoke test). The result opens
  as an unsaved capture named after the file. Fixtures: `hexdump/*.txt`
  (generate.py: http.pcap's frames as Wireshark copies them and as a hex
  stream, SIP payloads, timed IPv4).
- **C numbers for the tools** (`tshark.tool_env`, every `Popen`): tshark
  formats and reads numbers by the locale, so in pt_BR it refused
  `-z io,stat,0.5` and wrote "1.175 bytes" and "0,000000" into the
  conversation, endpoint and SRT tables (no rows; found on a Mac with
  `LC_TYPE=pt_BR`). Children get `LC_NUMERIC=C` (an `LC_ALL` becomes `LANG`,
  the other `LC_*` dropped), keeping the user's language and character set.
  **Windows** ignores these variables (tshark sets `.UTF-8`, the user's
  regional settings), so `Tshark.decimal_comma` asks tshark once (a comma
  locale refuses `-z io,stat,0.5`); then io,stat's interval is written
  `0,5` (`Tshark.decimal`) and the parsers read a decimal comma in number
  cells only (`stats._point` in `_number` and `_tree_value`, `[\d.,]` in the
  conversation, I/O graph and SRT patterns): names and messages keep theirs
  (Codex review: converting whole reports turned a comment's "1,5" into
  "1.5" in the expert summary, unlike the pass that links it to packets,
  and would change a DNS name's row filter). Windows prints no thousands
  separators (its printf lacks `%'`), and io,stat and rtp,streams write
  points anyway (seen in a CI probe). `test_locale.py` runs statistics under
  a comma locale (CI's Linux job generates pt_BR.UTF-8; macOS has it) and
  plays Windows' tshark with Linux's in pt_BR without tool_env; CI's
  Windows job ends by running the statistics tests again after
  `Set-Culture pt-BR`.
- **tshark's own diagnostics** (`tshark.clean_stderr`, which every
  collected stderr goes through): wslog lines about Wireshark's tables
  ("[WSUtil WARNING] … Extended value string 'mcc_mnc_codes' forced to
  fall back to linear search", tshark 4.6.8 on a 5G capture; `[Epan
WARNING]` before 4.6) and their indented continuation are logged once
  each and dropped, so they no longer show up as capture warnings. So are
  informational lines (`MESSAGE`, `INFO`, `DEBUG`, `NOISY`): tshark 5.0
  prints "[(none) MESSAGE] -- JSON Dictionary: No config.txt or
  jsonmain.xml in …/json (using generic mode)" on every run, which became
  a warning of every open, filter errors' text and a "refused field" in
  the VoIP pass (Homebrew moved macOS CI to 5.0.0 on 2026-12-10).
- **Never `str.splitlines()` on packet-derived text**: it also splits on
  `\x1c`–`\x1e`, `\x85`, `\u2028`… Stats parsers use `_lines()` (split on `\n`).
- **Panel placement** (`pcapViewer.panelPlacement`: beside, below;
  `panels/placement.ts`): every panel but the coloring rules editor opens in
  `panelColumn(session)` and calls `placePanel` after creating it. VS Code's
  `Panel` area (Terminal, Problems) only holds single-instance webview
  _views_, so "below" means an editor group under the capture's: there is
  no column for it, so the first panel opens in the capture's own group and
  `workbench.action.moveEditorToBelowGroup` moves it (the new panel is the
  active editor), making the group when there is none; the column it lands
  in is remembered per session (`onDidChangeViewState`, also after a drag)
  and the next panels open there while that group is open. A panel already
  open stays put when the setting changes. The smoke test checks the layout
  with `vscode.getEditorLayout` (orientation 1, two groups).
- **Panels** (`src/panels/`) are separate webview panels beside the editor. They
  share the editor's backend (`session.backend`), close with it
  (`session.onDidDispose`), and send filters/goto back to it. One stats panel
  per (editor, kind); follow panels are per invocation. The IO graph is an
  SVG chart (hover crosshair, keyboard arrows/Home/End, the table below is
  the accessible view) of up to `stats.MAX_IO_SERIES` (8) graphs (`stats
{kind: "io", series: [{metric, filter, field}]}`, `stats.IoSeries`): one
  `-z io,stat,<interval>,<scope>,<graph>…` run, packets/bytes/bits of the
  graph's filter (bits = bytes × 8) or tshark's SUM/COUNT/MAX/MIN/AVG/LOAD
  of a field, written `FUNC(field)field && (scope) && (filter)` (the field
  doubles as the filter: packets without it would count as 0). The scope is
  the "limit to display filter" plus the ignored packets' exclusion. io,stat
  splits its arguments on commas, so a graph's filter can't hold one
  (FilterError naming `data.series`, like an invalid filter or field), and
  tshark refuses an empty last argument, so "every packet" is `frame`; a
  field without numbers for SUM etc. makes tshark print an error and exit 0
  (no "Interval" in stdout → ToolError). The table gets a column `s<i>` per
  graph (the panel hides the every-packet columns then, they'd repeat graph
  1). Graphs share one axis (linear or `lib.logTicks` log scale), lines or
  bars (side by side per interval), colors `.s0`…`.s7` (the theme's chart
  colors), a legend and one tooltip line each. The panel posts `ioGraphs`
  and the host keeps them in globalState (`pcapViewer.ioGraphs`,
  `ioGraphsState`; `lib.ioSeries` checks them on the way back) for the next
  I/O graph.
- **Dissector check**: `check_dissectors` loads the Lua scripts against the
  empty capture (no packets read) and returns tshark's `Lua:` stderr blocks
  (exit code stays 0 on Lua errors). Lua shortens long chunk paths to
  `...tail`, so the script is found by suffix (`script_in_lua_message`).
  "Reload Dissectors" runs it first, then re-indexes every open capture.
- **Lua per capture** (`luaChoice.ts`, `pcapViewer.chooseLuaDissectors`):
  _PCAP: Lua Dissectors…_ (☰ Dissectors, the webview's `#status-lua` link =
  `luaLabel`, posted in `init` as `lua`) offers the configured scripts
  (`luaAvailable` = luaScripts + dissectorsFolder, so Restricted Mode's
  user-only values apply) as a multi-select QuickPick. The choice is stored
  per capture path in `workspaceState` (`pcapViewer.luaChoices`, 500 most
  recent; [] = none; all checked = no entry, so scripts added later load).
  `readSettings(uri)` applies it (`applyLuaChoice`), so every caller (load,
  Reload Dissectors, the reload offer on save) sees the capture's own set;
  chosen scripts no longer configured become `luaWarnings`. Choosing reloads
  the sessions of that file; the saved index key already covers the scripts,
  so switching back is instant. `session.lua` is the latest load's set
  (smoke test). Args `{scripts}` (paths or basenames) skip the picker.
- **Open any file** (`probe_file {path}`, `ber.py`, `commands/openFile.ts`,
  `pcapViewer.openFile`): VS Code chooses editors by file name, and a glob
  can't say "no extension", so files tshark reads under other names (a pcap
  without suffix, a raw BER value: tshark's BER file type, `wtap_encap` 90,
  one value per file) need an explicit open. The command takes the Explorer's
  selection (`explorer/context`) or a QuickPick of `workspace.findFiles`
  (20k, files.exclude) plus Browse…, runs `probe_file` (`_readable_capture`,
  empty check, `tshark -r -c 1 -T fields -e frame.number` without dissection
  options) through `withBackend`, and opens with `vscode.openWith(uri,
"pcapViewer.editor")` (an explicit editor id needn't match the selector).
  Unreadable: a warning with the reason; `ber.count_records` recognises
  several BER values back to back (definite lengths, high tag numbers,
  trailing 0x00/0xFF block padding; up to MAX_RECORDS) so the message says
  so (`berRecords`) and offers _Open Records as Packets…_ (below).
  `probe_file` and `open` also catch a tshark that reads such a file as
  one BER value and shows only the first record (a Mac's Homebrew tshark
  4.6.9; every other tshark refused it): `records_read_as_one` asks tshark
  for the first packet's `frame.encap_type` (90, WTAP_ENCAP_BER) when the
  file passes `ber_records(…, first_as_tshark=True)` (not pcap/pcapng by
  magic, a first value `ber.tshark_takes_first`, wiretap's ber_open rule,
  and more than one value). tshark decides, since other formats can parse
  as BER values too: an ERF capture has no magic, and two records whose
  timestamps start 30 46 read as two SEQUENCEs (Codex review of the 0.36.2
  PR); the rule keeps a PacketLogger log (zero bytes read as empty BER
  values) from costing a tshark run.
- **BER records as packets** (`split_ber {path, dest, dissector}`,
  `dissector_names`, `ber.write_pcapng`, `commands/openBerRecords.ts`,
  `pcapViewer.openBerRecords`): there is no pcap link type for BER (tshark's
  BER file type is `wtap_encap` 90, one value per file), so each record
  becomes a packet of link type 252 (Wireshark upper PDU export) starting with
  the exported-PDU tag 12 (dissector name, padded to 4 bytes, the padding
  counted in the tag's length: an unpadded length shifts the record by one
  byte) and an end tag; `exported_pdu` hands the rest to that dissector. Any
  name passing `_DISSECTOR_RE` is written (tshark looks it up only when
  reading; a Lua `Proto` registers its lower-cased name, and a short-lived
  backend may not have the Lua scripts loaded); an unknown one shows the
  record as data. `records()` walks the headers (`NotRecordsError` where they
  stop), every packet gets the file's mtime, and records longer than
  `MAX_PACKET` (262,144 = WTAP_MAX_PACKET_SIZE_STANDARD: tshark calls a
  longer pcapng packet corrupt) are cut there, keeping the original length
  (`truncated`). Written through `atomic_output`, cancellable, progress by
  offset. The host picks the file (`pickFile`), the dissector (QuickPick of
  `tshark -G dissectors` via `Tshark.glossary`, cached per tshark and Lua
  scripts; `ber` first, the last choice next, a typed name allowed) and
  opens an unsaved capture (`splitFileName`: `cdrs.dat` → `cdrs.pcapng`).
  Offered by _Open File_ and, through `UnsupportedFormatError`'s
  `data.berRecords` (`_index_error`), by the editor (`OPEN_AS_PACKETS`).
  `{uri, dissector}` skip the questions (smoke test).
- **TShark plugins** (`tshark_plugins`, `plugins.py`, `commands/plugins.ts`,
  `pcapViewer.showPlugins`): Wireshark plugins (C dissectors as `.so`/`.dll`
  built for one major.minor, Lua scripts in the plugin folders) need no
  support from the viewer: tshark loads them from the personal folder, `-G
fields` brings their fields to autocomplete, and the saved-index key
  fingerprints the plugin folders. The command only shows them: `tshark -G
plugins` (never cached, so a plugin just installed shows up) through
  `withBackend`, `personal` = inside `-G folders`' Personal (Lua) Plugins
  folder, listed first, `install` = `<Personal Plugins>/epan`. As root
  Wireshark ignores personal plugins and `WIRESHARK_PLUGIN_DIR`
  (`started_with_special_privs` counts uid 0), so the result carries a
  warning; `test_plugins.py` installs a personal Lua script under a temporary
  HOME/APPDATA (skipped as root). The QuickPick (`pluginRows`): open the
  install folder (created if missing, `revealFile`) or copy its path, then
  your plugins and Wireshark's; picking one reveals its file. `{quiet: true}`
  returns the result (smoke test). README: _Wireshark plugins_.
- **Wireshark profiles** (`wsprofile.py`, `wiresharkProfile.ts`,
  `commands/profiles.ts`): the Default profile is the personal
  configuration folder, the others `<personal>/profiles/<name>`, then
  Wireshark's global `profiles/` (a personal one of the same name hides it;
  tshark finds both). _PCAP: Use Wireshark Profile…_ writes
  `pcapViewer.wiresharkProfile` (resource scope; "" = Default;
  `normalizeProfileName`) and the captures it changes reload without
  asking (`session.wiresharkProfile`). `open {profile}` →
  `DissectionOptions.profile` → `-C <name>` first in every dissecting pass
  (checked like the rest: a missing profile is a ConfigError at open), so
  the profile's preferences, Decode As, disabled protocols and display
  filter macros apply (tshark expands `${name:args}` itself, also in filter
  validation). Coloring passes set `WIRESHARK_CONFIG_DIR` to a temporary
  folder: with a profile, its files and the generated colorfilters go into
  `profiles/<name>` there (`prepare_config_dir(…, profile)`), where tshark
  looks under `-C`. The saved-index key has the profile and fingerprints
  its folder (a global one is outside the personal folder). `-G` runs
  can't take `-C` (it must be first), so the field catalogue and Protocol
  Preferences still show the Default profile's. _PCAP: Import from
  Wireshark Profile…_ (`wireshark_profiles`, `read_wireshark_profile
{name}`) copies what PCAP Lens keeps as settings, chosen per kind
  (`importChoices`, `importSettings`): colorfilters (`@name@filter@[fg][bg]`,
  16-bit channels, `!` = disabled) replace `coloringRules`; dfilter_buttons
  (UAT: enabled, label, expression, comment; `uat_fields` decodes `\xHH`)
  add enabled buttons with a new filter; dfilters (`"name" filter`) add
  saved filters with a new name; `gui.column.format` (continuation lines
  indented) adds its custom columns (`%Cus:field:…`, one field only) and
  sets `columnLayout` to its order (every time format is the one Time
  column), hiding the rest. Preferences, Decode As and macros are counted
  and offered as _Use This Profile_.
- **Show Packet Bytes** (`panels/bytesPanel.ts`, `bytes.js`): the tree's
  menu posts `showPacketBytes {frame, field, label, hex}` (the field's bytes
  from the detail's own sources; `packetBytes` checks it, ≤ 16 MB) and one
  panel per editor shows it. Everything is decoded in the panel:
  `lib.decodeBytes` (base64 incl. URL-safe and unpadded, hex digits with
  separators, percent, quoted-printable with soft breaks, ROT13); the
  "Compressed" decode uses the browser's DecompressionStream with
  `lib.compressionFormat` (gzip magic, zlib header check, else raw
  deflate), capped at 64 MB, a truncated stream keeping what came before;
  `lib.bytesAs` views (ASCII, ASCII & control as Control Pictures, ISO
  8859-1, UTF-8, UTF-16, EBCDIC, hex dump, raw hex, C and Rust arrays
  named after the field, YAML `!!binary`). The image view takes
  `lib.imageMime` (PNG, JPEG, GIF, WebP, BMP, ICO, SVG by magic) as a data:
  URL in an <img> (the panels' CSP already allows `img-src data:`; an SVG
  can't run scripts there). Start/end bytes cut what is shown and saved
  (the boxes are rewritten with the range applied: an end past the last
  byte, a start past the end; the status names it, "5 of 13 bytes, from 7
  to 11", with _Show All Bytes_, `#bytes-show-all`, the focus then on Start);
  Save as… writes the text shown, Save Raw… the decoded bytes (base64 to
  the host), Copy the text.
- **Packet window and file format** (`panels/packetPanel.ts`, `packet.js`,
  `lib.hexRowParts`): one panel per (editor, packet) or (editor, "file"),
  a flat ARIA tree (levels, posinset/setsize, arrows, Home/End, Enter =
  Apply as Filter, Expand/Collapse all) over a hex dump of the sources (a
  tablist when there are several), the selected field's bytes in `<mark>`s;
  Apply/Prepare as Filter (`lib.buildFieldFilter`), Copy Value, Go to
  Packet. _Show Packet in New Window_ (row menu `packetWindow`, command
  with a frame) shows `packet_detail` with `session.detailParams` (two-pass
  for small captures). _Show File Format_ is `file_format` (`service/
detail.py`): `tshark -X "read_format:MIME Files Format" -r <capture> -T
pdml` (and `-x`) reads the whole file as one record whose tree is "PCAP
  File Format" (Header, Packet N) or "PCAPNG File Format" (one node per
  block with its options); the wrapper protocols (`geninfo`, `frame`,
  `mime_dlt`) are dropped. Files over `FILE_FORMAT_LIMIT` (256 KiB) show
  their start (a truncated copy in the work dir; `truncated` and a note),
  compressed ones that big are refused (a cut gzip isn't readable).
  Cached on the `_Open`. The file view opens only its first node.
  tshark 5.0 labels pcapng blocks "Block 1", "Block 0"… (the number after
  the type) unless `file-pcapng.additional_block_info` is on, which adds
  offsets and lengths too, so `_label_pcapng_blocks` puts 4.x's "Block 3:
  Enhanced Packet Block 1" back from each block's "Block Type" field.
- **Export PDUs** (`export_pdu_taps`, `export_pdus {tap, filter, dest}`,
  `commands/exportPdus.ts`): `tshark -U <tap>` (the taps: tshark lists
  them on stderr for an unknown name, `-U ""`, but only with `-r` and `-w`
  given (Windows CI's tshark refused `-U ?` alone: "PDUs export requires a
  capture file"); `parse_pdu_taps`, cached per tshark) `-F pcapng -w <tmp>` with
  `-P -T fields -e frame.number` for progress, `-Y` the scope (the view's
  filter by default, validated, minus the ignored packets) through
  `atomic_output`; zero PDUs is an InvalidParamsError with `data.empty` and
  no file. "OSI layer 4" = transport payloads with addresses and ports,
  "OSI layer 7" = what dissectors export (SIP…), "IP", "Ethernet"… The
  host asks the tap (last choice first) and Displayed/All when filtered,
  then opens the result as an unsaved capture (`<name>-pdus.pcapng`).
  `{tap, filter}` skip the questions (smoke test).
- **Wireshark's tools**: _Credentials_ (`stats {kind: "credentials"}`,
  `stats.parse_credentials`, the stats panel with Go to Packet): tshark's
  `-z credentials` report is fixed-width (the header's column starts cut
  each row; "HTTP basic auth" holds spaces) and lists usernames only;
  "Username in packet: N" gives `usernameFrame`. The tap takes no filter,
  so the limit and the ignored packets' exclusion are one `-Y` pass over
  the rows' frames (`_rows_matching`). `credentials.pcap` (generate.py)
  has HTTP Basic, FTP, POP and IMAP logins. _Export TLS Session Keys…_
  (`export_tls_keys {dest}`): `--export-tls-session-keys` over `-Y tls -T
fields -e frame.number` (with `-q` alone tshark decrypts nothing and
  writes an empty file) into an atomic output; no sessions (no key log) is
  an InvalidParamsError with `data.empty` and no file, and the host offers
  _Set TLS Key Log File…_. QUIC keys aren't exported (tshark's option is
  TLS over TCP). _Firewall ACL Rules…_ (`firewall.ts`): the selected
  packet's innermost eth/ip/ipv6/tcp/udp fields from its detail
  (`packetEndpoints`), rules per product (iptables/ip6tables, nftables,
  Cisco IOS standard and extended, IP Filter, ipfw, pf, netsh advfirewall)
  and kind (MAC source, IP source, IP destination, destination port,
  source + port), deny/allow and inbound/outbound toggled with the
  QuickPick's title buttons; picking one copies it, nothing runs.
- **Open in Wireshark** (`pcapViewer.openInWireshark`, adapted from
  Crumbs, 2026-12): the Wireshark app, started detached (`spawn`, `detached`,
  `unref`), on `session.uri` with `wiresharkArgs`: `-C` the session's
  profile first, `-r`, `-Y` the viewer's filter, `-g` the selected packet.
  The host finds it (the basic view has no backend): `pcapViewer.wiresharkPath`
  (`wiresharkFileFor`: quotes, `~`, an app bundle or a folder; machine-
  overridable and in `restrictedConfigurations`, like `tsharkPath`), else
  the first of `wiresharkCandidates` on disk: beside `session.tsharkPath`
  (the backend's `initialize` answer), PATH (`Wireshark`, `wireshark`), the
  install folders. Not found: _Locate Wireshark…_ (saved in user settings)
  or the download page. Remote windows other than WSL ask first (an SSH
  machine or a container has no screen). `{filter, frame, dryRun}` skip
  the viewer's state and the start (smoke test, with `wiresharkPath` set
  to VS Code's own executable). A capture not on disk (`vsls:`, an archive)
  is refused with _Open a Copy_ (`wiresharkCaptureProblem`: its `fsPath`
  names no file), and the log says Wireshark started, never its arguments
  (the path and filter; Codex review of the 0.40.0 PR).
- **Enabled Protocols** (`protocols.py`, `enabled_protocols`,
  `protocolsModel.ts`, `commands/protocols.ts`): `open {protocols,
heuristics}` (`pcapViewer.enabledProtocols` / `heuristicDissectors`,
  resource-scoped `{name: bool}`) → `DissectionOptions.protocols/heuristics`
  → `--enable-protocol`/`--disable-protocol`/`--enable-heuristic`/
  `--disable-heuristic` in every dissecting pass, and in the saved-index key
  (`switches`). tshark refuses to start for an unknown name ("No such
  protocol", exit 1), so `open` checks the names against the listings
  (`_known_switches`, only when there are switches) and drops unknown ones
  with a warning. Preferences and Decode As rules tshark doesn't know (a Lua
  protocol's, when the capture doesn't load its script; a hand edit) are
  dropped the same way: `Tshark.refused_option` runs the options against the
  empty capture (only when there are prefs or rules; 0.1 s) and names the
  one tshark refused (it stops at the first), until it starts. Listings: `-G protocols` (name, short, filter, enabled,
  enabled by default, can toggle) and `-G heuristic-decodes` (underlying,
  protocol, enabled, enabled by default, short name, description) through
  `Tshark.glossary` (Lua scripts' included), cached per tshark and scripts
  (`_protocol_lists`). `-G` shows built-in defaults only (it runs before the
  personal configuration is read), so Wireshark's own switches come from the
  profile folder's `disabled_protos`, `enabled_protos` and `heuristic_protos`
  (`short,0|1`), read every time (`wireshark_switches`). The QuickPick
  (multi-select, every toggleable protocol then the heuristics) checks the
  effective state (`effectiveSwitch`: here → Wireshark → default) and stores
  only what differs from Wireshark (`switchOverrides`; overrides of names not
  listed now, e.g. a Lua protocol, stay). extension.ts reloads the sessions
  whose switches differ (debounced: two keys). The tree menu's _Disable
  Protocol: <proto>_ posts `disableProtocol` → `pcapViewer.disableProtocol`
  (hidden; checks the protocol can be switched, offers Undo).
- **Decryption keys** (`decryption.py`, `decryptionKeys.ts`,
  `commands/decryption.ts`): `open {keys, geoip}` →
  `DissectionOptions.secrets` (`-o` items after the prefs, `repr=False`),
  `files` (fingerprinted in the index key: a key log that grows means a new
  index) and `geoip`. Types: `wep`/`wpa-pwd`/`wpa-psk` →
  `uat:80211_keys:"type","key"` (WPA passphrase and SSID percent-encoded,
  `pass:ssid`; plus `wlan.enable_decryption:TRUE`), `rsa` →
  `uat:rsa_keys:"file","password"`, `ssh`/`wireguard`/`kerberos` →
  `ssh.keylog_file`/`wg.keylog_file`/`kerberos.file` (+ `kerberos.decrypt`;
  one each: a preference holds one file), `esp` → `uat:esp_sa` with tshark
  4.2's 8 fields (protocol, src, dst, SPI, encryption name, key, auth name,
  key; the names are tshark's value strings, `ESP_ENCRYPTION`/
  `ESP_AUTHENTICATION`; plus `esp.enable_encryption_decode:TRUE`). Each
  `-o uat:` adds one record on top of the user's table files (two ESP SAs
  decrypt both directions). UAT fields escape `"`, `\` and control
  characters as `\xHH` (`uat_escape`). Every value is validated in the
  backend (ValueError → ConfigError naming the key). The host keeps the list
  in `context.secrets` (`pcapViewer.decryptionKeys`, one JSON list for every
  capture, like Wireshark's tables), loaded at activation (`keyStore.ready`,
  awaited by `load()`); a store failure (no keyring) keeps them in memory
  with a warning; a change here or in another window reloads the sessions
  whose `keysDigest` differs. Labels never show a secret (`keyLabel`).
  Fixtures: `wep.pcap` (802.11 + RC4/CRC-32 by hand) and `esp.pcap`
  (transport-mode ESP, AES-CTR with quic.py's AES, one SA per direction).
  _Embed Key Log in Capture_ (`edit_capture injectSecrets {kind:
tls|ssh|wg}`) offers the TLS setting and the SSH/WireGuard keys. README:
  tshark gets keys on its command line (visible in the process list).
- **GeoIP** (`geoip.py`, `pcapViewer.geoip.databaseFolders`,
  machine-overridable): the folders go to tshark as `uat:maxmind_db_paths`
  (so `ip.geoip.*` work; tshark looks them up through its `mmdbresolve`
  helper) and to `GeoDatabases` (folders plus `DEFAULT_FOLDERS`, at most 16
  `.mmdb`, memory-mapped, merged per address: country/city/location from
  City or Country, AS from ASN), which adds Country, City, AS Number and AS
  Organization columns to IPv4/IPv6 endpoints and `geo: {lat, lon}` to rows
  (`_add_geoip`; no database = unchanged table). `_geo_databases` keeps the
  readers open per folder set. The Endpoints panel draws a world map
  (`renderMap`, `lib.geoPoints`: one point per place to 0.1°, radius by
  √bytes, tooltip, click selects the row) on worldmap.js's land outline:
  `scripts/world-map.mjs` turns world-atlas's land-110m (Natural Earth,
  public domain; an ISC dev dependency) into one SVG path (x = lon + 180,
  y = 90 − lat, tenths of a degree, relative steps; rings crossing the
  antimeridian are unwrapped and drawn shifted by 360° too), checked like
  the Codicons (`test/scripts/worldmap.test.mjs`); `panelHtml(…, {scripts})`
  loads it for Endpoints only. libmaxminddb checks the metadata's types
  (uint16/uint32/uint64): `test/fixtures/mmdb.py` writes them typed
  (`Uint`), and tshark reads the fixtures (`geoip/PCAP-Lens-Test-City.mmdb`,
  `-ASN`) too. `-n`, and `-N` without `g` (tshark 4.2+'s geolocation
  letter), turn tshark's MaxMind lookups off, and the viewer always sends
  its name switches, so `ip.geoip.*` stayed empty until `_known_switches`
  added `g` when `geoip` is set (`Tshark.geolocates`: tshark reads the
  empty capture with `-N g`, once per tshark; the test opened without `names`, so
  only Linux CI's move to tshark 4.6 under AppArmor showed it). Ubuntu
  26.04's tshark profile doesn't let tshark run `mmdbresolve`: the hint's
  rules (and CI's) add `/usr/bin/mmdbresolve mrix,`. A tshark built without MaxMind support (a user's Mac) refuses
  `-o uat:maxmind_db_paths` ("Invalid -o flag …: Unknown preference", the
  form of an unknown UAT table) and wouldn't start, so the open failed;
  `refused_option` now names such a table (`("secret", key)`, any decryption
  table too) and `_known_switches` drops it with a warning, keeping
  `options.geoip` for the Endpoints' own reader.
- **Network statistics** (`stats {kind: ipv4 | ipv6 | multicast | hosts |
sctp}`): IPv4/IPv6 (`type` addresses, srcdst, ptype, dests) are the
  stats_tree reports `ip_hosts`/`ip_srcdst`/`ptype`/`dests` (and `ipv6_*`)
  through `parse_stats_tree`, with `_ip_filter` per row (the ptype tree
  counts port types: TCP, UDP, SCTP, DCCP, NONE = none of them); the tests
  check every row's filter matches its count. `multicast,stat` is a GUI tap
  tshark lacks: one `-Y MULTICAST_FILTER -T fields` pass and
  `multicast_streams` (per source/port/group/port: packets/s, average and
  max bandwidth, the largest burst in a sliding 100 ms window, bursts over
  50 = alarms, Wireshark's defaults). `hosts` is `-z hosts` with `-N d`
  (with `-n` it prints nothing); `sctp,stat` ignores a filter: both answer
  `unfiltered: true` when asked to limit, and the panel says so.
  `network.pcap` (generate.py `network_packets`) has two multicast streams
  (one bursting), an SCTP association, IPv6 TCP/UDP and a DNS answer.
- **Protocol preferences** (`protocol_prefs {protocol?}`, `prefs.py`,
  `prefsModel.ts` (pure), `commands/prefs.ts`, `pcapViewer.protocolPreferences`):
  `tshark -G defaultprefs` (cached per tshark and Lua scripts) and
  `-G currentprefs` (not cached: the user's Wireshark preferences) list each
  preference as description lines, a type line (`TRUE or FALSE`, `A decimal
number`, `One of: …` + `(case-insensitive).`, ranges, colors, paths,
  strings) and `name: value`, commented out while it is the default; only the
  "Protocols" section is kept. Enum choices are joined with ", ", which three
  choice names also contain: when the value isn't one of the pieces the
  preference becomes free text (`other`). tshark 4.6 (macOS/Windows CI)
  writes `true or false` (type lines match without case) and, for enums
  whose names differ from their descriptions, adds `Equivalently, one of:
<descriptions>`; the choices are the list that holds the value (4.6's
  defaults are descriptions, e.g. "0 (none)"). `Tshark.glossary` adds a run with
  the Lua scripts in `WIRESHARK_PLUGIN_DIR` (as for the field catalogue), so
  Lua preferences are included. No protocol: `protocols` with counts. The
  host's QuickPick shows each preference's effective value and source
  (`effectivePref`: `pcapViewer.prefs` "changed here", else the user's
  Wireshark value, else the default), asks booleans and enums with a pick and
  the rest in an input box checked by `validatePrefValue` (tshark silently
  ignores a bad enum value), stores `prefSettingValue` (booleans, numbers,
  tshark's spelling of a choice) with `updateSetting` for the capture's
  folder, and drops an override equal to Wireshark's value (`withPref`).
  `tls.keylog_file` opens _Set TLS Key Log File…_ (its setting wins).
  Writing sets a flag (`consumePrefsChange`) so extension.ts reloads the
  sessions whose `prefs` differ (`session.prefs`, `samePrefs`, debounced)
  instead of asking. The detail tree's menu offers _Protocol Preferences:
  <proto>…_ for the node's top-level protocol (`lib.prefsProtocol`; not
  geninfo or fake-field-wrapper), posting `protocolPrefs`. `{protocol,
quiet: true}` returns the list (smoke test).
- **NFLOG layout** (tshark 5.0, `tshark.NFLOG_LAYOUT_PREF`): 5.0's NFLOG
  dissector ("NFLOG: Enhance nflog dissect", 2025-11) adds the packet NFLOG
  carries under NFLOG's TLV subtree when `nflog.eth_ip_layout_inside` is on
  (its default), and that subtree only exists when the filter names
  `nflog`: `-Y "ip.addr == X"` matched no NFLOG packet, `nflog && ip.addr
== X` did (Wireshark's master still has it; found by the weekly run's
  overview rows). `_known_switches` adds `-o
nflog.eth_ip_layout_inside:FALSE` (4.x's layout: IP at the top level)
  when tshark takes the preference (`Tshark.knows_pref`, once per tshark)
  and neither `pcapViewer.prefs` (checked before the refused-option loop)
  nor Wireshark's preferences (`Tshark.wireshark_pref`: the profile's or
  personal `preferences`, then the global one) set it. It is in the
  options, so every pass and the saved-index key have it. `protocol_prefs`
  shows FALSE as its default and Wireshark's value only when set, so
  Protocol Preferences says what the viewer uses. `nflog.pcap`
  (`generate.nflog_pcap`, link type 239 by hand) has two UDP datagrams to
  10.1.0.2 and a TCP SYN; `test_nflog.py`.
- **Decode As choices** come from tshark itself: an invalid `-d` rule makes it
  print "Valid layer types are:" or "Valid protocols for layer type X are:"
  lists (parsed by `parse_decode_as_choices`, cached). An unknown layer gets
  the layer list back, which is detected and rejected.
- **Coloring rules** are evaluated by tshark (`--color`, field
  `frame.coloring_rule.name`, first match wins), which only reads them from
  `colorfilters` in the personal config folder. Each `set_coloring` pass sets
  `WIRESHARK_CONFIG_DIR` to a temp folder holding the generated file plus
  copies of the user's other personal config files (found via `tshark -G
folders`), so dissection matches the other passes. Rules are named by index
  (the file format can't quote names; filters with `@` are rejected), tshark's
  "Could not compile" stderr is mapped back to rule indexes. The result is one
  byte per frame (`array('B')`, max 255 rules); `list_packets` rows carry
  `color` plus the page's `coloringId`, and the webview only uses colors whose
  `coloringId` matches its palette (it's part of the page cache key).
  _At open_ the rules are evaluated by the index pass itself (`open {coloring:
{rules}}`, `_InlineColoring`): `--color` in the same `WIRESHARK_CONFIG_DIR`
  setup (`work_dir/colorfilters`) and `frame.coloring_rule.name` as the last
  `-e` field, split off each line before the row is stored (`_read_rows`,
  `_add_color`), so the row store is unchanged and every published row
  already has its color. Measured +2 s on 1M packets (34.6 → 36.7 s) instead
  of a separate ~30 s pass that had to wait for indexing. `open` returns
  `coloring: {coloringId}` (plus `colored`/`errors` when complete; else in
  "done"); compile-error stderr blocks are rules' errors, not warnings. If
  tshark rejects the field, the pass is retried without colors. The colors
  are saved with the index (`save_colors` after `save`, same rules digest as
  set_coloring), and a saved-index open loads them (else no `coloring` and
  the host runs set_coloring). _Rule changes_ still use `set_coloring`, a
  separate pass (never re-indexes): the host defers it while indexing
  (`coloringStale`, run on "done") and reports its progress to the webview
  (`coloringProgress`: "Coloring… 40%" in the status bar). The selected row
  keeps the theme's selection colors. Defaults in package.json
  are checked against tshark by `test_default_coloring_rules_compile`; note
  tshark 4.2 rejects space-separated sets (`{3 4}`), so they avoid sets.
  **Drawing for the theme** (`pcapViewer.coloringStyle`: auto/full/subtle/
  stripe, posted as `coloringStyle` on "ready" and on change): the rules are
  Wireshark's light pastels, which glare in a dark theme. `lib.ruleStyle(rule,
lib.themeKind(body.classList), style)` picks the mode and stripe color:
  auto = stripe in high contrast; in dark themes subtle when the rule's
  background is lighter than its text and has luminance > 0.25 (a dark "bad"
  rule stays full); else full. The stripe is the rule's background (deepened
  ×0.55 when pale in light themes; the foreground for a dark background in
  dark themes). main.js sets `--rule-bg/--rule-fg/--rule-stripe` and a
  `rule-<mode>` class; styles.css tints with `color-mix(… 22%,
editor-background)` and draws the 4 px stripe as `::after` (3 px right of
  a comment's stripe). VS Code swaps the body class on a theme change, so a
  MutationObserver re-renders.
- **Export**: captures via `tshark [-Y f] -F pcapng|pcap -w tmp` (`-P -T
fields -e frame.number` gives progress when filtering; without a filter
  nothing is dissected). Default filter = the current view's; `""` = all.
  CSV/JSON come from the row store in the view's current order (no tshark).
  Every export writes `.<name>.<pid>.part` and `replace()`s it at the end, and
  a destination that is the open capture is refused (tshark would truncate
  its input). CSV cells that look like formulas get a `'` prefix (packet text
  is untrusted); JSON is keyed by column id with numbers for numeric columns.
  _Dissections_ (`kind: "dissections"`, `format` text/pdml/json =
  `-V`/`-T pdml`/`-T json`, `-x` with `bytes`) stream tshark's stdout into the
  file. The scope is chosen like a capture export (`_export_scope`); a big
  frame set means several `-Y frame.number in {…}` passes, which
  `export.DissectionWriter` joins: text concatenated, PDML with one header and
  one `</pdml>`, JSON as one array (a held-back last line becomes `  },` when
  another pass's first object `  {` follows; what a dissector prints to
  stdout between packets, tshark 4.6's RDP's "(84) looks like we have…",
  is left out of JSON, where it followed a `  }` and broke the file, and of
  PDML between packets: Wireshark's own export writes to a file, where it
  can't go). Every export command takes
  `ExportArgs` (`{dest, scope, format, bytes, source}`; scopes and formats by
  id: displayed/all/selected/marked, pcapng/pcap, csv/json, text/pdml/json)
  that answer its questions, and then shows no notification (smoke test); so
  do Colorize with Filter (`{filter, color, name}`), Add Filter Button
  (`{filter, label, comment}`), Save Filter (`{filter,
name}`), Merge Captures (`files, {dest, append}`) and Set TLS Key Log File
  (`{file}` / `{clear: true}`).
- **Merging** (`merge {inputs, dest, format, append}`, no open capture needed):
  `mergecap` (found next to tshark) into an atomic output, `-a` for a rotated
  capture's pieces (given in order), by timestamp otherwise; `dest` may not be
  an input. `rotation.ts` recognises pieces: tcpdump `-C`/`-W`
  (`trace.pcap`, `trace.pcap1`…, `-W` numbers the first too) and dumpcap ring
  buffers / `editcap -c` splits (`name_00001_<14-digit time>.pcapng`, which the
  tests make with editcap). Opening a piece offers the merge once per editor
  (`offerMerge`; "Don't Ask Again" is a globalState flag). _PCAP: Merge
  Captures…_ uses the active capture's backend, else a short-lived one.
- **Conversation filter and colorization** (row menu, `lib.conversationFilters`):
  the packet's conversations come from its exact detail tree (the
  innermost `eth.src/dst`, `ip.*`, `ipv6.*`, `tcp.stream`, `udp.stream`;
  values that aren't addresses or numbers are dropped), shown as the
  _Conversation Filter ›_ / _Colorize Conversation ›_ submenus
  (`conversationItems`; `exactDetail` fetches the exact detail when the
  selected one is missing or a quick view, whose stream numbers are the
  window's). _Conversation Filter_ applies the filter.
  _Colorize Conversation_ posts `colorizeConversation`: the session keeps
  `temporaryRules` (`settingsModel.colorizeConversation`: newest first, the
  first `COLORIZE_PALETTE` color the others don't use, at most ten, i.e.
  Wireshark's temporary colors) ahead of the configured rules in
  `coloringRules()` (also with coloring toggled off: they were asked for),
  per editor and kept across reloads, and runs `applyColoring`. The
  `coloring` message carries `temporary` (their count, `state.colorized`),
  which enables _Reset Colorization_ (`pcapViewer.resetColorization`; the
  ☰ requirement `colorized`). No Ctrl+1…0 keys: VS Code binds them.
- **Coloring rules editor** (`ColoringPanel`, `coloring.js`; the
  `pcapViewer.manageColoringRules` command, titled _Edit Coloring Rules_): one
  panel per window, reading and writing `pcapViewer.coloringRules` for the
  capture that was active (`editableColoringRules` keeps disabled rules;
  `coloringRulesSetting` writes `enabled` only when false and fills empty
  names from the filter). Filters are checked with the active (else any open)
  session's `validateFilter`, debounced; empty filters and `@` block saving,
  tshark compile errors only mark the row (tshark skips such rules). "saved"
  carries the stored rules and the editor reloads them; a settings change
  while the editor has unsaved edits only says so (Revert loads it).
- **Name resolution** (`pcapViewer.nameResolution.{mac,network,capturedDns,
transport,external}`, `open {names}`): `DissectionOptions.names` holds the
  `-N` letters (`name_flags`: m, n, d, N, t; d and N only with n; none = `-n`;
  `names` absent = tshark's own preferences, as before) and goes into every
  dissecting pass, so the list, details, filters (`ip.src_host`) and coloring
  agree. The `-z` passes (statistics, follow) add `-n` after it: their rows
  become address filters (this also fixed MAC names like "Broadcast" from the
  user's Wireshark preferences breaking eth endpoint filters). `-H` can't add
  a hosts file (tshark only uses it when writing), so names come from the
  capture's DNS answers, the system hosts file (fingerprinted in the index key,
  `system_hosts_file`) and the personal `hosts` file (in the config
  fingerprint). When names can replace addresses (m or n), the index pass sets
  `gui.column.format` (titles = the legacy field names) so
  `_ws.col.unres_src/unres_dst` exist, stores them after the custom columns,
  blanked when equal to Source/Destination (`_blank_same_addresses`), and
  `list_packets` rows carry `addresses: [src, dst]` when a name is shown
  (`_add_addresses`); a tshark rejecting those fields just drops them. The
  webview's `lib.cellAddress` gives cell filters the address and shows it as
  the cell's tooltip. tshark leaves port names off the first packet of a pass
  (the services table loads lazily); Wireshark shows it after re-dissecting.
  The host sends the switches, reloads sessions whose `names` differ when the
  settings change (debounced: _PCAP: Name Resolution…_ writes several keys),
  and posts the status-bar label (`nameResolutionLabel`) in `init`.
  `external` is application-scoped (a workspace can't make you send lookups).
- **Export Objects** (`export_objects`, `save_objects`, `objects.py`,
  `ObjectsPanel`): one `tshark -2 --export-objects <p>,<dir>` pass for all six
  protocols into `work_dir/objects/<p>/` (`-2`: TFTP transfers are only
  written in two-pass mode), cached per open capture (`_objects`, keyed by
  the `_Open`), and it runs while a streaming open still indexes. tshark
  only writes files, so the same pass prints fields (`objects.FIELDS`,
  aggregator `\x1e` since URIs contain commas) that `Linker` uses to link each
  file to its packet: HTTP by sha256 of `http.file_data` (the decoded body
  tshark saves: dechunked, gunzipped), else by name (URI's last segment, IMF
  `subject.eml`, TFTP requested file's basename; `name(1).ext` duplicates
  consume hints in order), and `object<N>.ext` names by N. Progress comes
  from frame lengths in the second pass (the first prints nothing). Linking
  fields tshark rejects are dropped and the pass retried. Saving copies from
  the work dir through `atomic_output`: `dest` for one object (the host's
  save dialog suggests `safeFileName`), `dir` for many (`safe_name`,
  `unique_path` → `name (1).ext`, never overwriting); object bytes never pass
  through JSON-RPC or the webview. The panel filters by protocol and text
  (`lib.filterObjects`; `setFilter` drops a selection they hide, which Save
  and Go to Packet still acted on; Ctrl/Cmd+F focuses the text, Esc clears
  it; nothing left = a `tr.no-match` row with _Clear Filter_, `#objects-clear`),
  sorts, and goes to the packet on double-click/Enter.
  `objects.pcap` (generate.py) has HTTP (PNG, gzip+chunked text, a POST body,
  a body served twice), a two-block TFTP read and an SMTP mail.
- **Packet comments** (`comments.py`; `set_comments`, `packet_comments`,
  `save_comments`; `PcapDocument`): tshark's field output splits a
  multi-line comment into one occurrence per line plus the whole text, so
  comments are read from the pcapng itself (`read_comments`: `opt_comment` of
  EPB and obsolete PB, SPBs counted as frames, both byte orders, several
  sections; gzip/zstd through the stdlib; LZ4 raises `UnreadableError`, which
  `packet_comments` reports as `error` and `save_comments` refuses; pcap and
  other formats have none), in the pool after open (~1 s per million
  packets; a "comments" notification makes the viewer refresh). Rows carry
  `comment` (a packet's comments joined with "\n") and `commentEdited`.
  Writing uses editcap (`editcap_args`): `-a N:text` sets one comment per
  packet (a second `-a` for the same frame replaces the first) and there is
  no per-packet delete, so a deletion or an edit of a packet with several
  comments means `--discard-packet-comments` plus `-a` for every remaining
  comment (several joined into one); long option lists run in chained
  editcap passes (MAX_FILTER_ARG, only the first discards). `inPlace: true`
  writes a temp file next to the capture and replaces it under `_lock`
  (`_replace` retries: Windows refuses while a tshark reads it), then clears
  the detail/quick/filter caches; else `dest` via `atomic_output`. In place
  only for plain pcapng (`open` → `comments.inPlace`). The host keeps the
  unsaved edits in `PcapDocument` (frame → text, "" deletes):
  `PcapEditorProvider` is a `CustomEditorProvider`, so each edit is a
  `CustomDocumentEditEvent` (VS Code gives the dirty dot, undo/redo, save,
  save as, revert and hot-exit backups: `backupCustomDocument` writes the
  edits as JSON, `parseCommentBackup` restores them). Every session of the
  document pushes the whole set to its backend (`set_comments`) and posts
  `commentsChanged`; after an in-place save the other sessions send
  `reload: true` to re-read the file. Saving a non-pcapng capture asks to
  save a new `.pcapng` instead, opens it, and clears the edits here. The
  webview shows a stripe on commented rows (warning color while unsaved),
  the comment as the No. cell's tooltip, and a comment bar above the detail
  tree (textarea: Ctrl+Enter applies, Esc cancels); `setComment` goes to the
  host. `editPacketComment` (Ctrl+Alt+C) and `deletePacketComment` are
  viewer commands; _Delete All Packet Comments_ is one edit on the host.
  `comments.pcapng` (generate.py writes the pcapng by hand) has a comment, a
  multi-line comment and a packet with two.
- **Flow graph** (`flow_graph {offset, limit}`, `FlowGraphPanel`,
  `flowgraph.js`): the current view's matches in capture order (never the
  sort), nodes = Source/Destination values in order of first appearance
  (streamed with `RowStore.column` through the sort-column cache, cached per
  `filterId` in `_flow`), at most MAX_FLOW_NODES (200) columns, the rest
  share an "other" column (`from`/`to` = -1, `more` counts them). Needs a
  complete view (IndexingError while indexing or filtering). The panel
  draws only the rows on screen (SVG, `lib.computeWindow`, pages of 200),
  `lib.flowArrow` positions arrows, labels are centred when they fit, else
  run right from the arrow's start (`lib.truncate`) to the panel's edge, not
  the last column's (the drawing is as wide as the panel; the VoIP call flow
  too, measured with its drawing in it, since `.voip-flow:empty` is hidden),
  cut by the label font's measured character width (`panelkit.charWidth`;
  the guessed 7 px cut them too late). It follows the capture's
  filter: `PcapEditorSession.onDidChangeFilter` → "reset". `#app` is
  `fixed-head` (as the statistics panel) and `.flow-scroll` takes what the
  title and toolbar leave (`flex: 1 1 0`): with only `min-height` on
  `#app`, flex beat the scroller's `height`, it grew to every row, the page
  scrolled and `render` drew them all (the cap's ~384k SVG rows on a big
  capture). Keys: ↑/↓, Page Up/Down (a screenful less one), Home/End and
  Enter; ↑/↓ with nothing selected start at the first row drawn
  (`state.firstShown`; it was packet 1 wherever the view was). A move onto
  a row whose page hasn't come (`moveTo`) asks for it and keeps the index in
  `state.pending` (the selection cleared meanwhile; an Enter then sets
  `gotoPending`, and the arrival goes to the packet: it did nothing, Codex
  review), and the page's arrival selects it: ↓ at a page's end did
  nothing.
- **TCP stream graphs** (`tcp_graph {stream | frame}`, `TcpGraphPanel`,
  `tcpgraph.js`): one `-Y tcp.stream == N` pass (fields `_TCP_GRAPH_FIELDS`;
  FT_NONE flags like `tcp.analysis.retransmission` print 1 when set) parsed
  by `parse_tcp_graph` into compact points [frame, time, dir, seq, len, ack,
  win, rtt, retrans, syn] (dir 0 = the first packet's source → the other;
  tunnels: the innermost value), cached per stream (LRU 4). The webview
  computes the four graphs (`lib.tcpGraphSeries`: Stevens segments with
  retransmissions flagged; throughput as a moving average over a twentieth of
  the stream (1 ms–1 s); RTT from the receiver's `ack_rtt`; the receiver's
  window as a line plus bytes in flight), starts with the direction that
  sent more data, draws at most 6000 marks, and puts the time axis around the
  stream (`lib.niceRange`). One panel per editor; showing it again switches
  stream; a stream number can be typed (`#tcp-stream`). Stream numbers have
  no gaps, so the first one without packets (`state.end`) ends Next ("There
  is no TCP stream 1: stream 0 is the capture's last.", the focus moving to
  Previous), and a direction that sent no data hides the empty axes and says
  so, the focus on Switch Direction (the window graph still draws its line). Opened from the command or the row menu (`tcpGraph` message).
- **Compare packets** (`pcapViewer.comparePackets {frames}`,
  `ComparePanel`, `compare.js`, `lib.comparePackets`): one panel per editor
  (showing it again compares the new pair). The row menu posts `compare`
  with the two selected frames (_Compare 2 Selected Packets_) or the clicked
  one (_Compare with Packet…_: the command asks for the other's number;
  disabled for more than two); without args the command takes the
  selection. The host fetches both details with `session.detailParams`
  (two-pass for small captures, like the viewer) and posts `show {a, b}`;
  _Swap_ and _Go to Packet N_ go back to it. `lib.comparePackets` aligns
  the trees by the path of field names, repeated names and unnamed nodes
  by occurrence (unnamed ones keyed by label made two different DNS
  queries look like two one-sided subtrees), in A's order with B's extra
  fields after their predecessor; rows are same/changed/a/b with `differs`
  for the row or anything below. The table (`table.stats.compare`, fixed
  layout, labels wrap) marks rows with a diff Codicon plus visually hidden
  text, colors cells with the diff editor's removed/inserted backgrounds,
  and shows only differing rows (with their parents) by default, at most
  5000 rows. _Previous/Next Difference_ (`#cmp-prev`/`#cmp-next`, F7 /
  Shift+F7 anywhere in the panel, as VS Code's diff editor) step through
  the rows whose status isn't `same` (not their parents), wrapping
  around, through the rows drawn only (`drawn`: past `MAX_ROWS` a step
  announced a difference it couldn't mark or show; Codex review):
  `state.current` (a row object, so Only differences keeps it;
  a new pair starts over) is `tr.cmp-current` with `aria-current`,
  scrolled into view, `#cmp-position` says "2 of 14" and the step is
  announced ("Difference 2 of 14: Differs, …"). The table takes the focus
  when the pair arrives (`focusIfIdle`). Identical packets with Only
  differences on list nothing: `p.cmp-same` says why with _Show All
  Fields_ (`#cmp-show-all`, the focus then on the table). A pair that
  can't be read clears the table and the Go to buttons, the title naming
  the pair asked for (`state.loading`): the previous pair's table stayed
  under the error.
- **Live capture** (`capture.py`, `capture_start {dest, interfaces, filter,
limits: {packets, seconds, bytes}, promiscuous, snaplen}` + the open
  parameters minus `path`/`cache`, `capture_stop`, `list_interfaces` =
  `dumpcap -D -M`, `validate_capture_filter` = `dumpcap -i -f -d`, which exits
  0 either way: `filter_problem` reads stderr). `dumpcap -q … -w -` writes
  pcapng to its stdout (it flushes per packet on a pipe); `LiveCapture` cuts
  the stream into complete blocks (`_Blocks`, both byte orders) and writes
  them to `dest` and to an `os.pipe()` that the index pass reads as `tshark
-r - -l` (`stream_lines(stdin=fd)`), so rows appear as packets arrive and
  `dest` is a valid pcapng at every block boundary: detail, streaming filters
  and follow read it while it grows. Neither dumpcap nor tshark touch `dest`,
  so AppArmor's tshark profile doesn't matter. The pipe can be read once, so
  the index pass first runs its argv against the empty capture (tshark checks
  `-e` fields before reading) and does its rejected-field retries there
  (`_pass_lines`). `capture_start` = `_open(live=…)`: returns once dumpcap
  wrote its first bytes (interfaces open) or failed (`capture_error`: its
  message plus `permission_hint` per OS; `start_error` for a dumpcap that
  can't even start: Debian and Ubuntu install it root:wireshark 0754, so a
  user outside the group gets EACCES from `Popen` in `list_interfaces`,
  `validate_capture_filter` (`checked: false`), live capture and capture to
  files, and tshark's "Couldn't run dumpcap … Permission denied" for extcap;
  the hint's words match without case), with `indexing: true` and
  `capture` (`describe()`); `on_rows` is called at once (`_PassProgress.ready`:
  a quiet interface has no rows). "capture" notifications: `stats` (packets,
  bytes, seconds, about every second, POSIX only when idle) and `stopped`
  (`dropped` from dumpcap's "received/dropped" line, `error`); then the
  usual "index" `done`, after which the capture is a plain file (capinfos
  runs then; no saved index; no comments to read). Stop: SIGINT
  (`procs.interrupt_process`), a kill on Windows (only complete blocks are
  written, so the file stays readable); a refused signal makes the copy loop
  close dumpcap's stdout. `limits.bytes` is enforced by the copy loop (`-a
filesize` needs a file) block by block: one chunk can hold many blocks, so
  `_Blocks.feed(chunk, budget)` stops at the first block reaching the limit,
  and what dumpcap writes while it stops is dropped. Packets/seconds are
  dumpcap's (`-c`, `-a duration`).
  Closing cancels the index token, which aborts the capture. A streaming
  filter started while capturing only sees the packets captured so far: its
  view is `stale` (the same filter reruns) and never cached
  (`_Filtering.during_capture`); the webview reapplies the filter when a
  capture's index is done. Host: _PCAP: Start Capture…_ (`commands/capture.ts`:
  interface QuickPick with the last choice checked (Enter on an unchecked
  interface takes it: `checkedOrActive`; it used to end without a word), filter InputBox validated
  by the backend, debounced) creates an empty unsaved capture
  (`newTemporaryCapture`, named by `captureFileName`) and `queueCapture`s the
  request, so the document's first load sends `capture_start` (a failed start
  keeps the request: Reload retries). `session.capturing` →
  `pcapViewer.capturing` context key (Stop in the editor title) via
  `onDidChangeCapture`; `load()` while capturing only sets
  `reloadWhenCaptured` (restarting would end the capture). Webview:
  `state.capture`, `#status-capture` (red dot, "Capturing on eth0 · 0:12 ·
  1.2 KB", Stop; after it "Captured on eth0 in 0:12 · N dropped"), the list
  follows new rows while its end is in view (`atListEnd`), sorting says it
  waits for the capture. Tests use `fake_dumpcap.py` (replays a pcapng; knows
  `-D -M`, `-d`, `-c`, `-a duration:`, SIGINT; `FAKE_DUMPCAP_*` env), and a
  real loopback capture when allowed (CI sets dumpcap's capabilities on
  Linux).
- **Following a growing file** (`follow.py`, `open {follow: true}`,
  `pcapViewer.followFile` / `stopFollowing`, _Follow Growing File_): a
  capture another program is still writing (tcpdump `-w`, dumpcap, a
  collector) is read like a live capture: `FollowFile` (a `LiveSource`, as
  `LiveCapture`: start, take_reader, stop, describe…) polls the file's size
  (`POLL_INTERVAL_S`), cuts whole records (`_Records` for pcap: the three
  magics, both byte orders; `capture._Blocks` for pcapng) and writes them to
  the pipe the index pass reads (`tshark -r - -l`), so a half-written
  record waits. `follow_format`: only uncompressed pcap/pcapng
  ("pending" for an empty file, which gets `START_TIMEOUT_S` for its
  header). A file that gets shorter (truncated), whose path now names
  another file (`st_dev`/`st_ino` of the path vs the open handle: rotated by
  a rename, removed) or whose header changes stops following with a warning
  ("Following the file stopped: …"). Its packet comments are read at open
  and again when following ends (`_capture_ended`: packets written meanwhile
  can have some), and `save_comments` is refused while following (the
  writer still appends; Codex review: a save that deletes one comment
  rewrites them all, so unread ones were lost).
  `capture_stop` stops it; "capture" notifications (`stats`, `stopped`)
  carry `follow: true` and `file`, so the webview's `#status-capture` says
  "Following x.pcap · 0:12 · N packets" (`lib.captureStatusText`) and the
  empty list "Waiting for packets in x…". No saved index, no capinfos.
  Host: the command reloads the editor with `followNext`; a
  FileSystemWatcher (`watchGrowth`, at most one check a second, also while
  the writer keeps changing the file: a delay restarted on every change
  waited for writing to pause; Codex review) offers Follow / Reload once
  per editor when the file on disk grows, not within `SAVE_QUIET_MS` of our
  own in-place save (`document.savedAt`). `pcapViewer.following` puts Stop
  Following in the editor title (Start Capture is hidden meanwhile).
  **Publishing on a timer**: `_PassProgress` published rows only when the
  next row came, so a burst followed by silence (a quiet interface, a file
  written once) stayed unpublished; once `ready()`, a ticker thread
  publishes every `PROGRESS_INTERVAL_S` under `tracker.guard` (a lock that
  `_read_rows` takes around each row's append; a no-op before `ready`).
- **Capture overview** (`overview.py`, `overview {filter?, buckets?}`,
  `OverviewPanel`, `overview.js`; `pcapViewer.statistics.overview`, first in
  the statistics menu): one fields pass over every packet (`overview.FIELDS`,
  aggregator `\x1e`, `-Y` only for the "limit to display filter" scope and
  the ignored packets' exclusion; progress `phase: "overview"` by frame
  number), summed by `Overview`: packets, bytes, duration (the counted packets'
  own span: limited to a filter, the capture's start isn't counted; Codex
  review); a `Timeline` of packets and bytes per interval since the first packet
  (at most `buckets`, default 120: the interval steps through `INTERVALS`, each
  a multiple of the one before, so buckets merge exactly, then doubles; times
  are cut as integer nanoseconds (`nanoseconds` reads tshark's decimal string),
  since a float division put a packet at 0.043 s into the bucket before it,
  whose filter left it out: Codex review; negative relative times count in
  bucket 0); addresses (every header's `ip`/`ipv6` source and
  destination, tunnels' and quoted ones too, a packet counted once per address:
  what `ip.addr == …` matches; top `TOP` by bytes);
  protocols from the protocol hierarchy tap in the same pass (`-z io,phs`,
  its report after the rows on stdout; `Overview.hierarchy`: a name under
  several parents adds up, one nested in itself counts once, link layers and
  the `text` pseudo-field in `_PLUMBING` left out; the name is its filter).
  Not `frame.protocols`: it lists the layers dissectors registered, so the
  harness found protocols under `exported_pdu` missing from it and names
  (`atmarp`, `tecmp`) whose filters match nothing; the hierarchy walks the
  tree's protocol layers, as Wireshark's Protocol Hierarchy does. A filter can
  still match more (a UDP header an ICMP error quotes is inside the ICMP item,
  no layer: `udp` matched 452 packets of `afs.pcap`, the hierarchy 427), so the
  harness checks protocol rows as a lower bound. TCP services (SYN without
  ACK, by destination port: connections, filter `tcp.port == N`); HTTP
  methods/hosts per request message, status codes/content types per
  response (pipelined messages each count, so a filter can match fewer
  packets); DNS results per response frame (each distinct result once: a TCP
  frame can carry several messages, and the row's filter matches the frame for
  any of them; Codex review), query types and names per query; TLS
  server names per ClientHello and the version each ServerHello chose
  (supported_versions, else the hello's version; frames holding both hellos
  left out). Cards are `{total, items: [{label, count, bytes?, filter}],
more}`; rows that count packets (addresses, DNS results) match their filters
  exactly (tests and the harness check). Cached on the `_Open`
  (`overviews`, by scope and buckets) once indexed. The host waits for
  `whenIndexed()` ("Waiting for the packets…"), asks `overview` with
  progress plus `capture_info` and `expert_summary` (either may fail: their
  tiles are left out), and accepts `command` only from `OVERVIEW_COMMANDS`
  (each card's _Open …_). The panel: summary tiles (`lib.overviewTiles`:
  totals, average packets/s and `formatBitRate`, format, first packet) and
  expert counts (opens Expert Information); the timeline as SVG bars
  (`preserveAspectRatio="none"`, packets or bytes, a bar's click and the
  _Busiest_ button apply `lib.timelineFilter`, `timelinePeak`); then a card
  per breakdown, each row a button (label, a meter sized by CSSOM, count)
  that applies its filter (within the overview's scope when limited) with
  the stats panels' row menu (Apply/Prepare as Filter ›, Copy ›). HTTP, DNS
  and TLS cards only when the capture has them (the status says which it
  lacks). A changed capture filter re-counts when the overview was limited
  to it. 200k synthetic packets: 12–13 s, 11 of them tshark's pass.
- **Session tables** (`sessions.py`, `stats {kind: http_requests |
dns_queries | tls_servers}`, `http_body {frame}`): one row per HTTP
  request, DNS query or TLS server, each from one `-Y` fields pass
  (aggregator `\x1e`), in the statistics panel (`SESSION_KINDS`,
  `lib.sessionSummary` for the status line from the result's `summary`).
  The pass is streamed and at most `MAX_SESSION_ROWS` (50,000) rows are
  listed, in capture order (`more` counts the rest; the summary counts all):
  the 1M-packet benchmark capture holds 334k DNS queries (457 MB and a
  60 MB reply before; `dns_queries`/`http_requests(lines, limit)` keep
  details only for the listed ones: ~100 MB, an 8 MB reply).
  HTTP: a row per request message (pipelined ones share a packet), the
  responses paired per TCP stream in order (HTTP/1.1; tshark's
  `http.request_in` names only the first of pipelined responses; 1xx don't
  end a request; `request_in` only without a TCP stream), status, content
  type, size and the response time from the two frames' times; unanswered =
  "No response". DNS: ID, name,
  type, result (`DNS_RCODES`), answers ("A 192.0.2.80, CNAME …") and
  latency. TLS: grouped by server, port, transport (TCP or QUIC) and SNI:
  connections, handshakes without a ServerHello, versions and cipher suites
  the server chose (`TLS_VERSIONS`, `CIPHER_SUITES`; tshark prints numbers;
  GREASE ignored), the ALPN it chose (ServerHello, or TLS 1.3's
  EncryptedExtensions, type 8, when tshark decrypts the handshake; Codex
  review), clients. Row filters are `frame.number
in {…}` / `tcp.stream in {…}` / `quic.connection.number in {…}` with
  commas and ranges (`_set_filter`, `frame_ranges`: tshark 4.2 refuses
  spaces), else address and port past `MAX_SET_FILTER`. _Show Response Body_
  (button and row menu) asks `http_body` (`-c N -Y frame.number==N -e
http.file_data`: the decoded body, de-chunked and decompressed, at most
  `MAX_BODY_BYTES`) and shows it in Show Packet Bytes (text, image, hex…);
  the row menu also opens the request or response in a new window.
  **HTTP Exchange** (`panels/httpPanel.ts`, `http.js`; the rows' _Show
  Request and Response_ button and menu entry, and the registered, not
  contributed, `pcapViewer.httpExchange {request, requestIndex, response,
responseIndex, label}` the smoke test calls): rows carry `requestIndex`
  and `responseIndex` (which HTTP message of their packet: pipelining), and
  `http_exchange` runs one `-c max -Y "frame.number == a || … == b" -T
pdml` pass (`_bounded_pdml`) read by `sessions.http_messages`: each `http`
  proto is a message (its first unnamed field the first line, the hidden
  `http.request.line`/`http.response.line` fields the headers, which the
  detail tree drops; `http.file_data`'s colon-hex `show` the decoded body,
  at most `MAX_BODY_BYTES`; `decoded` when tshark de-chunked or
  decompressed it), picked by kind and index. The panel shows both sides
  (first line, a link to its packet, headers, Copy Headers) and each body
  as `lib.bodyKind` says (Content-Type, else its bytes: image, json, xml,
  html, form, text, binary) in `decodeBody`'s charset: Pretty
  (`lib.prettyBody`: `prettyJson` re-indents the text's own tokens after a
  JSON.parse check, so big numbers stay as written; `prettyMarkup` a
  forgiving one-pass scanner, HTML's void elements and script/style kept;
  `prettyForm`; all `indexOf` scans, no backtracking regexes, null past
  `PRETTY_MAX` 1 MB) as `[text, class]` segments appended as text spans,
  Text, Hex dump or Image (a data: URL), at most 2M characters drawn; Copy,
  Save… (the bytes) and Show Packet Bytes (`bytes` → BytesPanel). Token
  colours are the theme's debugger/outline ones with Light Modern
  fallbacks (axe checks the unthemed test page).
  **Certificates** (TLS Servers' Certificate, Issuer, Expires and
  Certificate Check columns): the TLS pass also reads Certificate messages
  (`tls.handshake.type == 11`, `tls.handshake.certificate` (the chain as
  hex, the server's own first) and `frame.time_epoch`), and `x509.py` (a
  stdlib DER reader; malformed input is None, never an exception) gives
  each connection's first leaf its subject and issuer CN/O, validity and
  SAN DNS names (tshark's fields can't keep subject and issuer apart, and
  PDML of every certificate packet would be huge). A row shows its first
  certificate ("+N more" when its connections sent others) and the
  problems of any: expired or not yet valid when sent, self-signed, not
  covering the SNI (`covers`: SAN, else CN, `*.` for one label); "Encrypted
  (TLS 1.3)" when no certificate was readable but a TLS 1.3 handshake was
  answered. The summary counts `certificateProblems`; the MCP server's and
  Copilot's `only_problems` keep those rows, and Copilot's stand-ins
  replace the certificate's name too.
  `sessions.pcap` (generate.py `sessions_packets`) has five HTTP requests
  (a PNG, a 500, a 404 on port 8080, one unanswered) and two pipelined
  ones at the end (frames 59 and 61), five DNS queries (an
  MX, an NXDOMAIN, one unanswered) and three TLS connections (TLS 1.2, with
  `SESSIONS_CERT`, a synthetic leaf from a test CA that expired in 2021, and
  1.3 to one SNI with ALPN h2, one without a ServerHello).
- **Sequence check** (`sequence.py`, `stats {kind: "sequences", key, seq,
wrap, reorder}`, `src/sequenceModel.ts`; `pcapViewer.statistics.sequences`,
  ☰ Statistics): per stream (the values of up to `MAX_SEQUENCE_KEYS` key
  fields), the numbers a sequence field gives its messages. One `-Y <seq>`
  fields pass (frame, time, keys, seq; aggregator `\x1e`, progress `phase:
"sequences"`, the scope and ignored packets as for statistics) feeds
  `Checker.add_packet`: a packet's occurrences pair one by one when a key
  field has as many as the sequence field, else its single one applies to
  all. Numbers are kept as sorted ranges (`Ranges`), so a mostly complete
  stream is a few ranges; `wrap` (`WRAPS`: none, 8/16/24/32-bit) unwraps a
  counter to the cycle nearest the last number. Each number is the next
  (fine), higher (a `gap` problem with the numbers skipped), more than
  `reorder` (default 1000) below the highest (a `restart`: a new run, checked
  before duplicates, since a restart repeats old numbers), already seen
  (`duplicate`) or else `late` (reordered). At the end a gap's
  `stillMissing` says how many never came ("Reordered: 8 arrived late" when
  none); `missing` counts the runs' holes. Hex values (`0x…`, BASE_HEX
  fields) are read; others count as `unreadable`. `sequence.table` builds
  the statistics panel's tree (`TREES` in stats.js): a row per stream
  (problems first; key values, messages, first/last number, counts, result;
  filter `key == value && … && seq`, string fields quoted by the catalogue's
  type, `!key` for none) and its problems under it (`depth` 1, `frame.number
== N`), at most `MAX_ROWS` streams and `MAX_PROBLEMS` per stream (counts
  always complete). StatisticsMixin now inherits DissectionMixin for the
  catalogue (fields are checked: an unknown one is an InvalidParamsError
  with `data.field`, which the panel marks `aria-invalid`). The panel's
  toolbar (`sequenceInputs`): Streams by (comma-separated), Sequence field,
  Counter wraps at, Restart after a drop of more than, Check (or Enter);
  nothing runs until the sequence field is named. The host keeps the last
  parameters (`SEQUENCE_KEY` in globalState, `normalizeSequenceParams`) for
  the next check, and the command with `{key, seq, wrap, reorder}` runs those
  at once (posted as `sequence` to an open panel). `sequences.pcap`
  (`generate.sequences_packets`, `SEQUENCE_TUNNELS`): four interleaved
  GTP-U tunnels (UDP 2152, decoded as GTP by default; `gtp.teid`,
  `gtp.seq_number`): complete, a gap with a late and a duplicate message, a
  16-bit wrap, a restart.
- **Extcap helpers** (`extcap.py`, `extcap_config {interface}`,
  `extcapModel.ts`, `commands/capture.ts`): dumpcap doesn't know extcap
  interfaces; tshark runs the helper (into a FIFO) and dumpcap together. So
  `list_interfaces` also asks every program in tshark's extcap folders (`-G
folders`, personal first, left out as root) for `--extcap-interfaces` (in
  parallel, `HELPER_TIMEOUT_S` each, failures ignored) and offers those that
  `tshark -D` lists too (`extcap.listed_names`: on macOS CI tshark didn't
  load a helper the scan found), `extcap: true` with the `helper`'s name.
  `extcap_config` runs `--extcap-interface X --extcap-config` and parses the
  `arg {number=…}{call=…}{type=…}…` / `value {arg=…}…` sentences
  (`parse_config`; a value may hold braces). A capture with an extcap
  interface (`CaptureOptions.extcap` = name → {call: value}) runs `tshark -i
<name> -o extcap.<name>.<call>:<value> … -q -w -` instead of dumpcap
  (`capture_command`); the key is Wireshark's `extcap_settings_key`
  (`settings_key`: the interface lower-cased with other characters as "_",
  the call without them), local interfaces in the same capture keep -f/-p/-s.
  tshark writes pcapng to stdout like dumpcap, so the tee is unchanged;
  SIGINT stops all three cleanly ("Interrupted system call" on stderr is
  ignored), and on Windows a kill doesn't reach tshark's children, which
  hold our pipe, so stopping it is `procs.kill_tree` (`taskkill /T /F`).
  The host asks each picked extcap interface's options in a QuickPick form
  (`optionsForm`: Start first, then the options in the helper's groups, each
  edited by type: booleans On/Off, selectors, multicheck, file pickers,
  passwords in a password box, numbers checked by `validateValue`, required
  ones block Start) and remembers them per interface in globalState
  (`pcapViewer.capture.extcap`), never passwords (kept in memory for the
  session). Every option is passed, empty and "false" ones too
  (`captureOptions`): one left out would take the user's saved Wireshark
  preference instead of what the form showed. Tests: a fake helper
  (`test/fixtures/fake_extcap.py`, installed with a shebang into the
  personal extcap folder by the `fake_extcap` fixture as a shell script that
  answers `--extcap-interfaces` and runs the Python for the rest; skipped as
  root, on Windows, where this user can't run dumpcap (tshark captures
  through it) and where `tshark -D` doesn't list it: macOS CI's
  Homebrew tshark loads no extcap helper at all, not even an instant shell
  one), randpkt where installed (Linux CI), and `{interfaces, extcap}`
  arguments in the smoke test.
- **Capture to Files** (`capture_to_files`, `capture_files_stop`,
  `FileCapture`, `FileOptions`; `pcapViewer.captureToFiles`): no live view;
  dumpcap (tshark for extcap, which always writes pcapng) writes
  `folder/name.pcapng` itself, with `-b filesize:kB|duration:|packets:` a
  new `name_00001_<time>.ext` file each time, `-b files:N` a ring buffer,
  `-a files:N` stop after N, `-P` pcap. A ring buffer or a file count needs a
  switch condition (InvalidParamsError). The request runs until dumpcap ends
  and reports progress every second (packets from dumpcap's `\rPackets: N`
  stderr counts, read even before the line ends; files and bytes from the
  folder, files that were there before excluded); `capture_files_stop`
  SIGINTs it (the request then returns `{files, packets, seconds, dropped,
stopped}`), cancelling kills it. The host runs it on its own short-lived
  backend (`withBackend(…, {own: true})`: closing an editor mustn't end it),
  in a cancellable progress notification whose Cancel stops it, asks the
  folder, the name and the options form (`captureModel.FILE_ARGS`,
  `fileParams`, `fileCheck`; remembered in globalState), and then offers
  Open (Latest), Merge and Open (`pcapViewer.mergeCaptures` with the files)
  and Show Files. The fake dumpcap writes files too (`_Files`: -w, -b
  packets/files, -a files, -P).
- **Saved capture filters** (`pcapViewer.capture.savedFilters`, `{name,
filter}` like saved display filters; defaults: a few of Wireshark's
  cfilters): Start Capture's filter box is a `createInputBox` with a bookmark
  button (pick one) and a save button (name it); validation as before.
  _Import from Wireshark Profile_ adds a profile's `cfilters` (same format
  as dfilters; `captureFilters` in `read_wireshark_profile`).
- **Capture report** (`captureReport.ts`, `commands/report.ts`,
  `pcapViewer.captureReport`): `capture_info` and the `stats` phs, TCP/UDP
  conversations, IPv4 endpoints and expert tables (a failed one is listed as
  not available), plus `list_packets` of the view (at most
  `REPORT_LIMITS.packets`) when asked, rendered as blocks (heading,
  paragraph, table, note) into Markdown (`markdownEscape` on every cell,
  numeric columns right-aligned) or one HTML page (`htmlEscape`, inline
  styles with a dark scheme, `<meta>` CSP `default-src 'none';
style-src 'unsafe-inline'`: it holds untrusted packet text). Top 20 rows by
  bytes (`topRows`), expert counts and the top messages (`expertCounts`),
  protocol rows indented with non-breaking spaces. Written with
  `workspace.fs`; Markdown opens in the preview, HTML in the browser.
  `{format, packets, dest}` skip the questions.
- **Unsaved captures** (`tempCaptures.ts`; live captures and editing results):
  files in `globalStorageUri/captures/<random>/<name>.pcapng`
  (`isTemporaryCapture` by path). `PcapDocument.temporary`; the provider fires
  a `CustomDocumentContentChangeEvent` when the first editor resolves, so the
  tab is dirty: `Ctrl+S` (`saveTemporary`) asks where, writes through
  `save_comments {dest}` (comment edits included), opens the saved file and
  closes the unsaved one; Save As works as usual; either stops a running
  capture first (modal). Revert drops the edits and leaves it clean (closing
  then discards it). Disposing the document deletes its folder 5 s later
  (`discardTemporaryCapture`): at shutdown the extension host is gone by then,
  so a hot-exit backup still finds its file. Activation prunes folders older
  than 7 days. No saved index for them; no merge offer.
- **VoIP** (`voip.py`, `voip_calls {heuristic}`, `rtp_stream {stream}`,
  `rtp_audio {stream, dest, format}`; `VoipPanel`, `voip.js`): RTP streams
  come from tshark's `-z rtp,streams` report (`parse_rtp_streams`: the
  columns after "Lost" are found by name, since "Min Jitter(ms) Mean
  Jitter(ms)" are one space apart, and their set varies by version; payload
  names may hold spaces). tshark has no call list, so SIP calls are built
  from one `-Y sip` fields pass (`SIP_FIELDS`, aggregator `\x1e`: Call-IDs may
  hold commas), run in parallel with the report: a call is a Call-ID with an
  INVITE (REGISTER, OPTIONS… are skipped); state from INVITE responses, BYE
  and CANCEL; SDP `c=`/`m=` endpoints link streams (by either end). A
  stream's key (5-tuple + SSRC, `StreamKey`, checked: it becomes a display
  filter) comes back from the client with `heuristic`, and every per-stream
  pass is `-Y <stream filter>` (plus `-o rtp.heuristic_rtp:TRUE` for
  heuristic streams), streamed line by line. `analyse_stream` follows
  Wireshark's tap-rtp-analysis: extended (unwrapped) sequence numbers and
  timestamps, RFC 3550 jitter with the payload type's clock (static types;
  8000 for dynamic ones), delta, skew, and a status per packet (gap with the
  number missing, late/duplicate, payload type change); the jitter matches
  the report's (tests compare them). Audio: G.711 only (PT 0/8, 256-entry
  tables), packets placed by timestamp in sequence order, silence for gaps up
  to `MAX_GAP_S`, duplicates dropped, other payload types (DTMF events)
  skipped; stdlib `wave` writes it through `atomic_output`. Other codecs:
  `InvalidParamsError` with `data.unsupported`, and the host offers the raw
  payload (`format: "raw"`). Results are cached (`_voip`, `_rtp_streams`)
  only once the capture is completely indexed. Play: the host has the
  backend write `stream-N.wav` into the panel's own folder under
  `globalStorageUri/audio/<random>` (a `localResourceRoot`, removed with the
  panel) and posts its `asWebviewUri`; `panelHtml(…, {media: true})` adds
  `media-src cspSource`, so audio never goes through postMessage. The panel:
  calls table (`#voip-stop` beside the status while the calls are read
  posts `stopList`, which cancels `voip_calls`; a list replaced by a newer
  one posts no error, so its cancel doesn't end the newer one's reading),
  call flow (`lib.callFlow`: SIP rows plus one dashed row per
  linked stream; SIP rows go to their packet, RTP rows select the stream),
  streams table (a call's streams highlighted), analysis (summary, jitter
  chart with flagged packets, `lib.rtpProblems` as links). `voip.pcap`
  (`generate.voip_packets`, a µ-law encoder in the generator) has a call with
  440/880 Hz tones, one lost packet and jitter, and a 486-rejected call.
  **Call details** (0.13.0): `voip_calls` runs a third pass in parallel, the
  media pass (`-Y rtp`, `MEDIA_FIELDS`, streamed: it can be most of the
  capture; `parse_media`) giving each stream (`stream_media`) its audio
  `payloadTypes`, RFC 4733 events as `dtmf` (one per event and RTP
  timestamp, the end packet comes three times; `rtpevent.*` decode through
  the SDP's rtpmap), `gaps` ≥ `SILENCE_GAP_S` (1 s), `firstFrame` and
  `quality` = `emodel(loss %, mean jitter, payload type)`: ITU-T G.107 with
  defaults and random loss, R = 93.2 − Id − Ie,eff, Ie/Bpl from G.113
  (`EMODEL_CODECS`: G.711 0/25.1 with PLC, G.729, G.723.1; others rated as
  G.711 with `assumed`), delay = 2 × mean jitter + `CODEC_DELAY_MS` (the
  network delay can't be measured at one point), G.109's ratings. The SIP
  pass appends `SIP_EXTRA_FIELDS` (Reason, Content-Type, msg_body, sdp.media,
  sdp.media_attr; bodies are blanked except for INFO, so INVITEs' SDP hex
  doesn't pile up) and calls gain `ringing` (INVITE → first 18x), `final`,
  `endedBy` (BYE sender's side, CANCEL = caller, a failure = callee),
  `reasons` (`describe_reasons`, `Q850_CAUSES` for causes without text),
  `dtmf` (SIP INFO `application/dtmf-relay`/`dtmf` bodies plus the linked
  streams' events), `quality` (worst linked stream) and `problems`
  (`_problems`: no-rtp, one-way (sides from who sent each SDP), codec
  (payload types outside the answer's m= line, else the offer's), ssrc (two
  linked streams on one path), gap; one entry per text). The call filter
  also takes the streams' RTCP (source port + 1). The panel shows
  `#voip-call-details` (`lib.callFacts`, `callQualityText`, `dtmfLabel`;
  lists whose items link to packets), MOS and problem counts in the calls
  table, MOS and DTMF in the streams table, and _Save Call…_ (`saveCall` →
  `exportFilterAs`, a pcapng export of the call filter). `voip-calls.pcap`
  (`generate.voip_calls_packets`, `_CallScript`) has five calls to erin:
  DTMF both ways with a Q.850 BYE, one-way audio with a codec mismatch, a
  1.5 s pause and an SSRC change, an answered call without RTP, a cancelled
  one and a 480 with a bare Q.850 cause, then (after them, so their frame
  numbers stay) three REGISTER transactions to 10.0.1.100.
  **Codecs, whole calls, RTCP, registrations** (after 0.13.0): `codecs.py`
  decodes G.722 (64 kbit/s, the ITU reference's integer arithmetic: equal
  to ffmpeg's output sample for sample), G.726-32 (the Sun/ITU reference
  `g72x` code; RFC 3551 packing, low nibble first; ffmpeg's own G.726 differs
  by a 14-bit LSB now and then, so tests compare by SNR > 35 dB) and L16
  (big-endian, channels averaged); `test/fixtures/codecs/` holds the
  ffmpeg-made vectors (commands in `test_codecs.py`; ffmpeg isn't needed to
  run the tests). `voip.codec_for(pt, rtpmap)` picks a `Codec` (name, decoded
  `rate`, RTP `clock`: G.722 is 16 kHz audio on an 8 kHz clock) from the
  static types or the SDP's rtpmap: `voip_calls` puts each call's rtpmap on
  its linked streams (`rtpmap` {"96": "G726-32/8000"}) and `rtp_audio` /
  `call_audio` read it back through `rtpmap_param` (only well-formed entries:
  it only picks a decoder). `decode_audio` always decodes every packet in
  order (ADPCM state) and places it by timestamp × rate / clock.
  `call_audio {streams: [{…stream, channel, start}], dest, buckets}`
  (`MAX_CALL_STREAMS` 16) decodes each stream (undecodable ones are
  `skipped`), `mix_call` resamples to the highest rate (linear interpolation),
  places each by its report `start`, adds streams sharing a channel, and
  interleaves stereo (caller left: `sides` on each call, from `_from_caller`);
  `peaks` gives `buckets` (≤ `MAX_PEAKS` 2000) per channel, 0–1000. The panel's
  _Play Call_ writes `call-N.wav` in its audio folder and draws the waveform
  as SVG (`lib.waveformPath`, filled envelope, `preserveAspectRatio="none"`),
  with a playhead moved on timeupdate and requestAnimationFrame while
  playing, and a click to seek (the harness's server now answers HTTP
  ranges, as VS Code's does: Chromium can't seek without them); _Save Call
  Audio…_ asks where. The media pass reads `-Y "rtp || rtcp"` with
  `MEDIA_OPTIONS` (`rtcp.show_roundtrip_calculation:TRUE`) and the RTCP
  fields: report blocks are keyed by the SSRC they report on (`_Rtcp`), so a
  stream's `rtcp` is what its receiver said: fraction lost (last/max, %),
  cumulative lost, max jitter (ms by the stream's clock), the last round
  trip tshark computed (SR time → a later block's LSR/DLSR), `from`, `frame`;
  the panel shows it under the streams table (`lib.rtcpLabel`) and an RTT
  column. `parse_registrations` (same SIP lines; `sip.Expires` added) keys
  REGISTER transactions by Call-ID: Registered / Unregistered (Expires 0) /
  Challenged (401/407 last) / Failed / No response, with challenges and the
  2xx's Expires. _SIP Statistics_ (`stats {kind: "sip"}`,
  `pcapViewer.statistics.sip`, a tree kind in stats.js) parses `-z sip,stat`
  (`parse_sip_stat`: messages and `sip.resend == 1` (tshark puts the field, False, on
  every SIP message), responses by code, requests
  by method, each a filter row; setup average/min/max in a "Time (ms)"
  column). _Ask Copilot…_ in the panel (shown when `ai` is in its init)
  posts `askCopilot {call}` (an index): the host takes the call from its own
  last list, `aiAnomaly.callSummary` (≤ `maxCallMessages` 60 SIP message
  names, ≤ `maxCallStreams` 8 streams, DTMF only as a count) and runs
  `pcapViewer.askAboutAnomaly {kind: "call"}`; the summary is kept host-side
  (`callSelections`) and referenced as `@pcap /anomaly call #N`;
  `buildCallPrompt` needs no backend request. `voip-media.pcap`
  (`generate.voip_media_packets`) has judy → erin with G.722 one way and
  G.726-32 (type 96) back, from the vectors, plus an RTCP SR each way
  (judy's reports 26/256 lost and a ~40 ms round trip), and ken → erin with
  L16/8000 (type 97), a 1 kHz tone one way.
  **H.323, MGCP and IAX2** (`voip_protocols.py`, 0.19.0): the SIP pass became
  one signalling pass (`_signalling_lines`, `-Y SIGNALLING_FILTER` = `sip ||
h225 || h245 || mgcp || iax2`, `SIP_FIELDS` then `OTHER_FIELDS`; a field
  tshark refuses is dropped from `OTHER_FIELDS` and the pass rerun, and the
  parsers look columns up by name, `Columns`), so it still reads the file
  once. Every call is a `voip._Call` with `protocol` (and `signalling`, the
  display filter of its messages: SIP's Call-ID, else `frame.number in {…}`,
  IAX2's `iax2.call == N`), so JSON, stream linking, timings, quality and
  problems are shared; `voip_calls` sorts all calls by start and renumbers
  `id`. H.323: Q.931 messages (`q931.message_type`) grouped by `h225.guid`,
  messages without one by TCP connection (+ call reference), a Connect's
  `h225.h245Ip/h245IpPort` names the separate H.245 connection; H.245
  message names from `h245.pdu_type` and its alternative (several when
  tunnelled), media from every `h245.ip4_network`/`tsapIdentifier` pair (an
  OpenLogicalChannel's and its Ack's addresses are the sender's own:
  side = sender, first announcement wins), codecs (`h245.audioData` → `offer`),
  DTMF from UserInputIndication; Release Complete's Q.850 cause and
  `h225.reason` (tshark 4.6: `h225.releaseCompleteReason`; both are asked
  for, the refused one is remembered in `f.rejected`: tshark checks fields
  before reading, so the retry is cheap) are the `reasons`. MGCP (`_MgcpCalls`): a call is a CallId
  (`C:`); an endpoint's commands from its off-hook NTFY (`L/hd`) are kept
  (with their responses, by `mgcp.reqframe`) and join the call its first CRCX
  names; caller = the first endpoint, ringing = `S: rg` to the callee or `rt`
  to the caller, answer = the callee's off-hook, `S: bz` = busy, on-hook =
  hang up, an error response to a CRCX rejects; only responses' SDP (the
  gateway's own) name media; `dialed` = the caller's NTFY digits before the
  call. IAX2: a call is tshark's `iax2.call` (stable: every pass dissects the
  whole file in order); ACK, PING, PONG, LAGRQ/LAGRP aren't listed; cause IE +
  causecode are the reasons. IAX2 voice isn't RTP, so `iax2_streams` makes a
  stream per call and direction (SSRC 0, `iax2`, `payloadTypes` from the
  codec bits, `IAX2_CODECS`; jitter from the frames' ms timestamps, no loss:
  mini frames have no sequence number); `StreamKey` carries `iax2`/`codec`,
  its filter is `iax2.call == N && ip.src … && (iax2.packet_type == 0 ||
iax2.type == 2)`, and `_rtp_pass` feeds `iax2_as_rtp` lines (counted
  sequence numbers, timestamps × 8, the stream's payload type) to the stream
  analysis and the audio decoders unchanged; `_linked` links an IAX2 call by
  `iax2`, never by endpoints. The panel has a Protocol column, "IAX2" in the
  SSRC cell, "IAX2 voice" flow rows, "Dialled …" in the facts; the AI call
  prompt names the protocol. `voip-other.pcap`
  (`generate.voip_other_packets`): H.323 alan → betty with H.245 tunnelled
  in Facility messages (OLC + Ack each way, a UserInputIndication "5"), carl
  → betty with a fast start proposal, then a separate H.245 connection (only
  carl sends RTP), and a busy release (cause 17, inConf); IAX2 mike → 4001
  (µ-law both ways, DTMF "7", the PBX hangs up) and nina → 9999 (REJECT);
  MGCP aaln/1@gw1 → gw2 (dialled 2002, A-law both ways) and gw2 → gw1
  refused (401 Phone off hook), after an AUEP that belongs to no call.
  **tshark 4.2.2's H.245 bug**: `dissect_h245_DataType` restores its
  recursion counter as `depth - 5` (unsigned), so a second DataType in one
  packet fails the `recursion_depth <= 100` assertion: a fast start proposal
  with a reverse channel, or two OLCs in one message, can't be read there.
  The fixture keeps one DataType per packet; real captures lose those
  messages' later fields on 4.2.2. H.323 client ports avoid 40000+ (tshark's
  SAP dissector claims them before port 1720's H.225).
  **tshark 5.0's Q.931 bug**: `is_tpkt()` became a bool but
  `dissect_q931_tpkt_heur` still rejects a packet when it says "TPKT", and
  that heuristic is the only way to TCP port 1720 (Decode As offers no
  Q.931 or H.225 for `tcp.port`), so 5.0.x lists no H.323 call (Wireshark
  5.0 itself neither); master fixed it on 2026-11-05 ("Q.931, T.38: Fix the
  inverted is_tpkt() checks"), not 5.0.0 or 5.0.1rc0. Tests that need
  H.323 carry the `h323` marker (`@h323` in Gherkin), which
  `test/backend/conftest.py` skips when `tshark_reads_h225()` (one `-Y
h225` pass over voip-other.pcap) finds none; the others take
  `h323_decoded` or find calls by protocol (`I list the IAX2 calls`), so
  IAX2 and MGCP stay checked on 5.0. The Node tests ask tshark the same
  way: `tsharkMatches(fixture, filter)` (`test/webview/harness.js` and
  `test/extension/unit/backendTesting.ts`, cached; 0 for a filter tshark
  refuses), `h225` for the VoIP panel's and the AI tools' call numbers.
- **Capture editing** (`editing.py`, `edit_capture {operation, …, dest | dir}`;
  `commands/editCapture.ts`): one editcap run over the whole file (not the
  view; comment edits not included) into `dest` via `atomic_output`, `-F
pcapng` always: `timeShift` `-t` (offset as an exact decimal string; the
  host parses durations and date-times to bigint ns: `captureModel.ts`),
  `dedup` `-D N`/`-w S` (editcap reports "N packets seen, M skipped" on
  stderr), `keep` `-r` + ranges after the file names and/or `-A`/`-B` (epoch
  seconds; `-B` is exclusive), `truncate` `-s`, `injectSecrets`
  `--inject-secrets tls,<keylog>` (a Decryption Secrets Block), `split` `-c
N`/`-i S` into a scratch folder inside `dir`, then each piece moved out
  under a free name (`objects.unique_path`); editcap's
  `<name>_NNNNN_<time>.pcapng` names are what `rotation.ts` recognises.
  Refused while indexing or capturing. The operation commands take the
  request's parameters as an argument and skip the questions (smoke test).
  Results report `packets`
  (`comments.packet_count`) and `removed`. The host writes into a new unsaved
  capture and opens it.
- **AI filter help** (`src/aiFilter.ts` pure, `src/ai.ts` host, `src/commands/ai.ts`):
  Copilot's inline completions can't reach the webview, so the host uses
  `vscode.lm.selectChatModels({ vendor: "copilot" })` (stable in 1.90 = our
  `engines.vscode`; 1.90 has no system role, so the instructions are the first
  user turn). The prompt holds only the request, the current filter, protocol
  names (`stats phs` column 0, cached per backend) and field names/types/
  descriptions (`field_index` prefix search on the request's keywords).
  **Never packet data.** The model answers JSON `[{filter, explanation}]` (the
  parser tolerates fences, prose and `{suggestions: [...]}`, max 3). Every filter
  goes through the backend's `validate_filter`; if none is valid, there is one
  retry that includes tshark's errors. Webview: ✨ puts the filter bar in "ask
  mode" (the input holds a description: no validation or completions; Enter
  asks, Esc cancels with `aiCancel`), and results reuse the suggestion dropdown
  (mode `ai`). Picking one fills the bar without applying it. The host posts
  `aiAvailable` after init and on `lm.onDidChangeChatModels` or setting changes.
  No model, consent denied (`LanguageModelError` NoPermissions/Blocked) or
  `pcapViewer.ai.enabled: false` hide the action. A failed or cancelled request
  only shows a short message; the action stays, since those are usually
  transient. `@pcap` (package.json `chatParticipants`) is registered only if
  `vscode.chat.createChatParticipant` exists, and answers with validated filters
  plus `pcapViewer.applyFilter` buttons.
- **Explaining packets** (`src/aiExplain.ts` pure, `FilterAssistant.explain` in
  `src/ai.ts`, `src/commands/ai.ts`): the one AI feature that **sends packet
  data**, so it is gated by `pcapViewer.ai.allowPacketData` (default false,
  `scope: application` so a workspace can't enable it) with a one-time modal
  consent (`PACKET_DATA_CONSENT`, which states the limits and is unit-tested
  against them) that saves the setting. The row menu's _Ask Copilot About This
  Packet…_ / _…About N Selected Packets…_ (shown only when `aiAvailable`) posts
  `askAboutPackets`; the host runs `workbench.action.chat.open` with
  `{query: "@pcap /explain 1-3 7"}` (`explainQuery`), falling back to a direct
  `vscode.lm` request streamed into an untitled Markdown editor when the chat
  API or command is missing or refuses. `/explain` (a `chatParticipants`
  command) parses leading frames/ranges then a question (`parseExplainArgs`);
  no frames = the selection. The backend supplies rows (`list_packets
{frames, inView: false}`: displayed or not) and `packet_detail` trees. The
  prompt (`buildExplainPrompt`) holds the question, current filter, the row
  (column titles) and each tree as indented labels, capped by `EXPLAIN_LIMITS`
  (8 packets, 250 lines, depth 10, 160 chars/line, 48k chars overall: the tree
  budget halves until it fits). **No raw bytes by default**: field `value`s are
  never used, the hex dump only with `pcapViewer.ai.allowPacketBytes` (256
  bytes/packet), and byte dumps in labels (`isByteDump`: hex strings of ≥ 8
  bytes, payload fields) become "[N bytes not sent]". The prompt says the
  data is untrusted. The answer streams as Markdown; ```filter blocks
  (`extractFilters`) are validated with tshark and become _Apply filter_
  buttons, plus _Go to packet N_ for each packet explained.
- **Capture summary** (`src/aiSummary.ts` pure, `FilterAssistant.summarize`,
  `@pcap /summary`, _PCAP: Summarize Capture with Copilot_): seven backend
  requests in parallel (`capture_info`, `stats` phs, conv tcp/udp, endpoints
  ip, expert, io; a failed one is listed as "not available") feed
  `buildSummaryPrompt`, capped by `SUMMARY_LIMITS` (top 15 rows by bytes, 40
  protocol rows, 20 expert groups, IO merged into 12 buckets, 80 chars per
  cell, 24k chars: row counts halve until it fits, then a hard cut). **Never
  packet contents**, but conversations/endpoints hold addresses and names, so
  it is gated by `pcapViewer.ai.allowCaptureStatistics` (application scope,
  default false; `allowPacketData` implies it) with a one-time modal
  (`STATISTICS_CONSENT` in `aiConsent.ts`, unit-tested against
  `SUMMARY_LIMITS`, `ANOMALY_LIMITS` and `TOOL_LIMITS`). The prompt says the
  data is untrusted, to answer only from it and to say what can't be
  determined. Refused while indexing or capturing. The answer streams
  (`streamAnswer`); ```filter blocks go through `validate_filter`
  (`validFilters`) and become _Apply filter_ buttons. The command opens the
  chat with `summaryQuery()`, else streams into a Markdown editor
  (`answerInEditor`). A refused consent answers in chat with an _Open Setting_ button.
- **Anomaly explanations** (`src/aiAnomaly.ts` pure, `explainAnomaly`,
  `@pcap /anomaly`): panels never call the model; they post `askCopilot` to
  their panel host, which runs `pcapViewer.askAboutAnomaly {kind, rows |
stream, sessionId}`. The query stays short: expert rows (sanitized by
  `statsPanel.expertRows`) are kept host-side in `expertSelections` (20) and
  referenced as `expert #N`; streams go by number (`stream N`), and the
  participant fetches `tcp_graph` itself (`parseAnomalyArgs`; plain text =
  overview of the errors and warnings, `notableExpertRows`). Expert: up to 10
  rows with 5 frames each, plus conversation rows (type from the rows'
  protocols; a `frame.number in {…}` pass (`framesFilter`) finds the
  conversations, whose own filters, OR'd, give their whole rows). TCP:
  `tcpFacts` over every point (bytes/data packets/retransmission rate/zero
  windows (not SYNs)/window range per direction, RTT ms min/median/max) plus
  `downsamplePoints` (≤ 200: notable points first, both ends, evenly spread,
  capture order) as CSV. Same consent, streaming, filters and editor fallback
  as the summary. The panels show the button only when `ai` is in their init
  (`aiAvailable()`).
- **Language model tools** (`src/aiTools.ts` pure, `src/lmTools.ts`,
  package.json `languageModelTools` generated from `PCAP_TOOLS`, checked by a
  unit test): `pcap_count`, `pcap_stats` (phs/conv/endpoints/expert/io, 25
  rows), `pcap_capture_info`, `pcap_field_search` (20 fields, no consent) and
  `pcap_list_packets` (≤ 20 rows, `allowPacketData`); the others need
  `allowCaptureStatistics`, else they answer `notAllowed(need)` ("Not allowed:
  ask the user to enable …"). Every filter is validated first; counting uses
  backend `count_matches {filter, limit}` (filter LRU and saved index, never
  `_install_view`), so tools never change the view; rows come from
  `list_packets {frames, inView: false}`. `engines.vscode` stays 1.90:
  `toolsRuntime()` detects `lm.registerTool` and the part classes and declares
  their types locally; without them `@pcap` suggests filters as before.
  `runToolLoop` (fake-model unit tests) sends messages as parts, runs each
  call, stops at `TOOL_LIMITS.maxCalls` (8) or `timeLimitMs` (90 s) with a
  final round without tools, and is cancellable (the host adds a hard
  deadline 30 s later). Cited filters (validated, ≤ 5) become buttons. The
  default `@pcap` route uses the loop when tools exist and statistics are
  allowed (asking once); tools invoked by other participants use the active
  capture's backend.
  **Copilot harness** (2026-11): VS Code's new Copilot chat engine runs no
  chat participants ("Replace Chat Participant" warning; the Local harness
  that runs `@pcap` goes in 2027-02), so the tools carry what `@pcap`'s
  commands did, as data for the calling model (`aiToolReports.ts`, which
  reuses the prompts' helpers, so the numbers are the same): `pcap_triage`
  (checks that found packets, then refused/skipped/empty, scans with
  filters, expert counts), `pcap_overview` (the Capture Overview pass, top
  `maxOverviewRows` per breakdown; HTTP hosts, DNS and TLS names go to the
  stand-ins as names), `pcap_tcp_stream` (`tcpFacts` plus the first
  retransmissions and zero windows) and `pcap_compare` (statistics);
  `pcap_sessions` (`only_problems` = the MCP server's `_session_problem`:
  paths and DNS answers are packet contents) and `pcap_packet_details`
  (`treeLines` without bytes, ≤ 4 packets, `session.detailParams`) need
  `allowPacketData`. The MCP server's analyses came next, ported
  with its privacy rules, under `allowCaptureStatistics` with contents only
  under `allowPacketData` (`consent.packetData`): `pcap_voip_calls`
  (`voipCallsReport`: the calls, streams without a call and registrations,
  or with `call` one call's flow, streams, problems and DTMF; digits, the
  MGCP dialled number, a destination that is that number (an MGCP callee
  endpoint not seen: `shownCallee`) and the digits in IAX2/MGCP message
  names (`withoutDigits`, both in aiAnomaly.ts, so `@pcap`'s `callSummary`
  hides them too, as the MCP server's `_call_row` does) hidden; the parties and registrations' AORs are
  `names` for the stand-ins), `pcap_rtp_stream` (voip_calls' stream by
  number → `rtp_stream`, `rtpPoints` = the MCP server's `_rtp_points`),
  `pcap_sequence_check` (`sequenceStreams`; a non-numeric sequence field
  is refused and text key values numbered, as the MCP server does after
  the 0.34.0 review), `pcap_export_objects` (file names only with packet
  data; hosts are names) and `pcap_credentials` (user names only with
  packet data, passwords never); `maxReportRows` (25). The VoIP panel's
  _Ask Copilot_ now goes to the agent too (`AgentAsk` `call` with
  voip_calls' `id` and the list's `heuristic`). `ToolHost` gives runTool what isn't the backend's:
  `detailParams`, `compare` (`resolveToolCapture`, the session's profile or
  `capture_profile`, `compare_profiles`; `baseline` "other" (default) or
  "open") and `open`. **Attached captures**: every tool but field search
  takes `capture` (`CAPTURE_PROPERTY`), the path of a file the user
  attached (`#file:`, `@file:`) or named; the agent and skill say to pass
  it (else the model read the attachment's bytes itself: a user's test).
  runTool checks consent first, then `host.open(capture)` gives that
  capture's backend and host. `resolveToolCapture` (`aiCapturePath.ts`
  pure: a `file:` URI, quotes, absolute or relative to the active capture's
  folder and the workspace folders; then by file name among open and recent
  captures, then `findFiles` (one match)) only allows a file in a workspace
  folder, open in the viewer, in Recent Captures or picked for a comparison
  (`toolsMayRead`, `letToolsRead`): a tool call mustn't read any file on the
  machine. An open viewer's backend is
  used (`viewerOf`); else `ToolCaptures` opens one as the viewer would
  (`openCaptureBackend`, also behind `captureProfile`: settings of the
  capture's folder, saved indexes), at most 2 idle ones, closed after 5 min
  unused or when the file or its dissection settings change (`stampOf`: size,
  mtime and a hash of `dissectionOptions`, keys included, and the Lua
  scripts' mtimes). A call holds its backends (`acquire` → `release`, the
  `leases` runTool's caller gives back), so eviction and the idle timer
  never close one in use (Codex review of the 0.33.0 PR: a third capture
  closed the first mid-request); a comparison's other capture is looked
  for next to the capture compared first (`resolveToolCapture(…, near)`). Registered tools share one masker for the window
  (not per backend), so stand-ins agree across captures. The viewer tools
  open the named capture in the viewer first (`vscode.openWith`, waiting
  up to 120 s for it to load). Results over
  `maxReportChars` (12k) are cut. `VIEWER_TOOLS` (`pcap_apply_filter`,
  `pcap_go_to_packet`) act on the active viewer after a confirmation
  (`prepareInvocation` → `confirmationMessages`, declared in lmTools.ts; the
  filter is restored from stand-ins and validated first); they aren't in
  `@pcap`'s loop, which offers buttons. Every tool's `prepareInvocation`
  gives `describeToolCall` as its progress line. package.json's
  `languageModelTools` are `ALL_TOOLS` (unit test). `contributes.chatAgents`
  (`agents/pcap-lens.agent.md`: name, description, argument-hint; no
  `tools` list, since the documented form for an extension's tool there
  isn't settled and a wrong name leaves the agent without them, so the body
  says to use only these tools and never a terminal; it and the skill say
  which tools need which `allow*` setting and the tools' row caps, so a
  model without packet data picks the statistics tools) and
  `contributes.chatSkills` (`skills/analyze-capture/SKILL.md`, its `name` =
  its folder); a unit test checks both are packaged, have plain
  `key: value` front matter, name only real tools and every one of them,
  and say the data is untrusted and which setting a refusal names. The
  smoke test checks every declared tool is registered and runs triage and
  the overview with statistics allowed, a named fixture read with no
  editor and a copy outside the workspace refused. `@pcap` stays for the Local
  harness; the viewer's AI commands open it by default (else the editor
  fallback). **`pcapViewer.ai.askIn`** (`agent`, the default since 0.37.0
  (`askInSetting`: only an explicit `pcap` keeps `@pcap`), or `pcap`;
  `src/aiAgentQuery.ts` pure): with `agent` and the tools API, summary,
  triage, compare, explain packets and the expert, TCP stream and VoIP
  panels' _Ask Copilot_ ask the consent first, then open
  `workbench.action.chat.open {query, mode: AGENT_MODE}` (VS Code looks
  `mode` up by name and ignores an unknown one) with a plain request
  (`agentQuery`) naming the capture (`captureLabel`: workspace path, else
  file name; never the home folder) and the `#pcap…` tools to use; an
  expert row goes as severity, group, protocol and packet numbers, never
  its message (packet text), and only the user's own question (Codex
  review: `defaultExpertQuestion` quotes the message); a VoIP call goes by
  its number (`#pcapVoipCalls with call N`). **Leaving `@pcap`** (2026-12,
  before the Local harness goes): `askRoutes` (aiAgentQuery.ts, pure) says
  where a button asks, in turn: the agent then the editor, or `@pcap` then
  the editor only when `askIn` is `pcap` (deprecated in its description) or
  VS Code lacks the tools API (whose chat still runs participants). Nothing
  falls back to `@pcap` any more: a failed open, or a request the tools
  can't take (a call without its voip_calls number, a compared capture not
  on disk), goes to the editor. The other capture of _Compare Captures with
  AI…_ goes to the agent wherever it is: the user picked it, so
  `letToolsRead` (toolCaptures.ts) adds it to the readable places (with the
  open captures, until VS Code restarts); it went to `@pcap` when outside
  the workspace (the smoke test compares with a copy in the temp folder and
  runs `pcap_compare` on it). The request names it `picked:N/<file name>`
  (`pickedName`, the number `letToolsRead` gives it), which
  `resolveToolCapture` takes to that very file before anything else: its
  file name alone also named a file of that name beside the open capture,
  which the tools look in first, and that one was compared instead (Codex
  review of the 0.40.2 PR; the smoke test puts such a decoy there). `@pcap` answers once per window with
  `PCAP_RETIREMENT_NOTE` where the tools API exists. Under tests
  (`ExtensionMode.Test` only: a query can hold the user's question, and the
  extension's API is open to every extension; Codex review of the 0.37.0
  PR) every chat request a button makes is kept in `chatRequests` (the last
  20, `{query, mode}`, on the extension's API), and the smoke test presses all seven buttons
  under the default and checks each request (the agent's mode, the capture,
  the tools, no expert message); Compare takes `{other, baseline}` to skip
  its questions.
- **Language model choice** (`src/aiModel.ts` pure, `pcapViewer.ai.model`,
  application scope; _PCAP: Choose Language Model…_): `modelSelector("")` =
  `{vendor: "copilot"}` (as before), an id = `{id}` only. No fallback to
  another model when the chosen one is missing (someone who picked a local
  model must not have captures sent to a cloud one): `unavailableMessage`
  says so. The picker (`modelItems`): Automatic, then `lm.selectChatModels()`
  by vendor (Copilot first), the one in use marked, a missing chosen id kept
  under "Not available now". The setting change re-checks availability.
  **Models that can't serve extensions**: `selectChatModels` also lists
  models VS Code keeps for its own chat (a request fails with "Model … is
  only available to VS Code core") and entries that answer with nothing
  (Copilot CLI's "Auto (copilotcli)", in a manual test of `/compare`).
  `answerFrom` (around every `sendRequest` in `askFor` and `streamAnswer`)
  turns both into `UnusableModelError` (`unusableReason`); `failure()` says
  so (`unusableMessage`) and, in automatic mode, adds the model to `skipped`,
  so the next request takes the next Copilot model (`automaticModel`; a model
  chosen by id is never swapped). The picker sends a picked model one short
  request (`checkModel`, "Reply with the single word OK.") and saves it only
  when it answers; `{id}` arguments skip the check (smoke test).
- **Address stand-ins** (`src/aiPrivacy.ts` pure,
  `pcapViewer.ai.pseudonymizeAddresses`, application scope, on):
  `AddressMasker` replaces IPv4 (`IP_PRIVATE_n` for 10/8, 172.16/12,
  192.168/16, 100.64/10, 169.254/16; `IP_PUBLIC_n`), IPv6 (`IP6_LOCAL_n` for
  fe80::/10 and fc00::/7, `IP6_PUBLIC_n`) and unicast MAC addresses
  (`MAC_n`, colon or dash form; `Vendor_12:34:56` too) in everything sent;
  IPv4-mapped IPv6 (`::ffff:192.168.1.2`) keeps its prefix and takes the
  IPv4's token (the IPv6 pattern tries the dotted form first and never stops
  before `.<digit>`: `IP6_PUBLIC_1.168.1.2` leaked three octets; Codex
  review; `standins.py` the same);
  reverse lookup names take their address's token (`d.c.b.a.in-addr.arpa`,
  and a whole 32-nibble `ip6.arpa` name, which spelled out the IPv6 address:
  found in an evaluation), and IPv6 tokens are keyed by the canonical form
  (`2001:0db8::1` is `2001:db8::1`; `standins.py` the same);
  0/8, 127/8, ≥ 224, `::`, `::1`, ff00::/8, group and all-zero MACs stay
  (they say something and identify no one). Host names come from
  `namesInRows` (cells vs `addresses`) and `namesInTree` (`*.src_host`… with
  their address), plus a call's parties: a name with a known address takes
  its token, else `HOST_n`. Regexes split on separators and test each part
  (CodeQL's ReDoS alert). One masker per backend (`FilterAssistant.maskerFor`,
  a WeakMap; renewed when the setting flips), so a capture keeps its
  stand-ins across requests. The first user turn gets `STAND_IN_NOTE`
  (`withStandInNote`); answers are restored (`restore`, and `restorer()` for
  streams: it holds back a possible token prefix between chunks); the tool
  loop goes through `maskedLoopModel` (messages masked, tool inputs restored
  before running, results masked); LM tools invoked by other participants do
  the same with `session.aiMasker()`. Explaining packets sends no bytes
  while it is on (bytes can't be masked).
- **Capture filter help** (`src/aiCaptureFilter.ts` pure,
  `FilterAssistant.suggestCaptureFilters`): ✨ in `askFilter`'s input box
  (Start Capture and Capture to Files; shown once `isAvailable()`) asks a
  description, then a QuickPick of the suggestions dumpcap compiled
  (`validate_capture_filter` for the first chosen interface; `checked:
false` counts as accepted, like the box). The display-filter loop is shared
  (`aiFilter.suggestWith(deps, prompt, retryPrompt)`: one retry with the
  errors when none is valid). Sends the description, the current capture
  filter and interface names (with stand-ins).
- **Lua dissector assistant** (`src/aiDissector.ts` pure,
  `FilterAssistant.generateDissector`, `describeLuaDissector` in
  `commands/dissectors.ts`): the New Lua Dissector questions (`askSpec`) plus
  a description; the prompt holds `luaDissectorTemplate(spec)`. Each answer's
  ```lua block (`extractLua`) is screened first (`luaProblems` over
  `luaCode`, the source without comments and with strings emptied): it must
  hold `Proto("<name>"` and `DissectorTable.get(`, no `string.dump`, and every
  name used as a value (not after `.`/`:`, not an assignment target or table
  key) must be a keyword, `LUA_GLOBALS` (Lua's pure libraries and the
  dissection API), an `ENC_`/`PI_` constant, or declared by the script before
  that point (`declaredNames`: a `local` counts from the end of its line, so
  `local Dumper = Dumper` reads the global; declaring an `ESCAPES` name is
  refused too). An allowlist since the Codex review of the 0.22.0 PR showed
  the first denylist missed `Dumper.new`, which writes a file: loading runs
  a script's top-level code, so only a screened one is loaded, with
  `check_dissectors {lua: [tmp]}` from a `mkdtemp` copy (AppArmor lets
  tshark read /tmp). Problems or tshark's Lua errors (temp path replaced by
  the file name) go back, `DISSECTOR_LIMITS.rounds` (3) answers at most. A
  script that loads is saved (`wx`) and opened with the Reload offer; one
  that doesn't opens unsaved. As root tshark skips Lua: `unchecked`, saved
  with a note to review it.
- **Scans in one capture** (`scans {}`, `ComparingMixin`: TCP and UDP
  conversations plus the reset pass, `compare.scans`; `src/aiScans.ts`
  pure): triage and the summary ask for it (`scansOrNothing`: an older
  backend or a failure only adds "scan detection" to `missing`), their
  prompts carry `scanSection` (each scan as a sentence, `scanSentence`,
  under "## Scans tshark's numbers show" with what to call them), triage
  asks for one finding per scan, and the chat (or editor) shows
  `scanNote` ("Found by tshark", escaped) above the summary or findings
  with an Apply filter each (`scanFilter`, validated with tshark, as in a
  comparison). The MCP server's `triage` returns them as `scans`. No other
  fixture shows a scan (checked over every capture in `test/fixtures`).
- **Triage** (`backend/pcap_backend/triage.py`, `triage {checks?}`;
  `src/aiTriage.ts` pure; `FilterAssistant.triage`; `@pcap /triage`,
  _PCAP: Triage Capture with AI_): `triage.CHECKS` (33 display filters, no
  commas) counted in one `-z io,stat,0,<scope>,…` pass: per check a packets
  graph plus `MIN(frame.number)` and `MAX(frame.number)` of it (first and
  last packet; 0 = none), scope = without the ignored packets. Filters are
  validated as one OR, then one by one only if that fails; refused ones (a
  field this tshark lacks) come back with `error`. Needs a complete index.
  Checks with `two_pass` (ICMP echoes, DNS queries and HTTP requests without
  a response: `icmp.no_resp`, `!dns.response_in`, `!http.response_in` are
  only set when tshark reads the capture twice) make the pass `-2` up to
  `TWO_PASS_LIMIT` (200,000) packets (result `twoPass`); above it they come
  back with `skipped` instead of a count, and the prompt lists them as not
  checked (`aiTriage.ts` `counted`: neither refused nor skipped). Tests
  compare those counts with a `tshark -2 -Y` run, the rest with
  `count_matches`.
  The host adds capture_info, expert, phs and TCP/UDP conversations (top 10)
  and asks for JSON `{summary, findings: [{severity, title, detail, check,
filter, frames}]}` (one retry when unreadable). `parseTriage`: unknown
  severities → info, a known `check` replaces the finding's filter with the
  check's own and adds its first packet, frames only those the data named
  (`knownFrames`: checks' first/last, expert rows), at most 8 findings;
  other filters are validated (invalid ones dropped from their finding).
  Chat shows each finding (`MarkdownString.appendText` for model text) with
  "tshark counted N packets", Apply filter and Go to packet buttons; the
  editor fallback writes `findingsBlocks` as Markdown. The capture report
  asks "With AI findings" only when a model is available (`findings` arg),
  under the statistics consent; `findingsBlocks` adds a Findings section
  after Properties, naming the model.
- **Comparing captures** (`compare.py`, `service/comparing.py`,
  `src/aiCompare.ts` pure, `FilterAssistant.compare`, `commands/compare.ts`;
  `@pcap /compare`, _PCAP: Compare Captures with AI…_, MCP
  `compare_captures`): `capture_profile` computes one capture's profile
  (`PROFILE_VERSION`; seven parts in a pool of 4: capture_info, phs, TCP/UDP
  conversations, IPv4/IPv6 endpoints, triage, expert; a part tshark refuses
  is listed in `missing`), so the other capture needs no editor: its own
  session's profile when loaded, else a short-lived backend opened with its
  settings (`dissectionOptions`) and the saved-index cache. Flows are keyed
  client → server:port (`flow_key`: the server is the end with the lower
  port; IPv6 servers bracketed), with connections summed; at most
  `MAX_PROFILE_ITEMS` (500) flows and endpoints by bytes, the rest summed and
  known by `member_id` (12 hex of sha256; `otherFlowIds`/`otherEndpointIds`,
  at most `MAX_MEMBER_IDS` 100k, `complete`), so an item kept on one side and
  only an id on the other is neither new nor gone, and one missing beside
  incomplete ids is counted as `unsure` with a note (Codex review: a flow
  ranked 501st on one side read as new or gone; `PROFILE_VERSION` 3). The
  profile's `scans` come from every flow before that cut, with the resets
  of a `RESET_FIELDS` pass (`_reset_counts`: `-Y "tcp.flags.reset == 1"`,
  `-E occurrence=l`, the innermost addresses; `reset_counts` → per flow):
  each scan has `targets` (listing at most `MAX_SCAN_TARGETS` 50),
  `packets` and, for TCP, `reset` (targets that answered with a reset:
  only resets the server end sent count, since a SYN scan's scanner resets
  open ports itself; Codex review), at most `MAX_SCANS` 20 kept per profile
  plus every scan's `scan_key` in `scanKeys`, so a scan outside one side's
  top 20 is neither new nor gone (Codex review; `PROFILE_VERSION` 4). A model read the office scan's five resets as
  "server or network stability"; the sentences now say they are the scan's
  answers. `compare_profiles
{before, after, names}` (`compare.diff`) gives totals and rates, the checks
  whose counts or rates differ (per 1,000 packets, first packet in each;
  equal counts change when one rate is ≥ `RATE_CHANGE` 1.5× the other: Codex
  review), and per kind
  (protocols, flows, endpoints, expert) what is `new`, `gone` or `changed`
  by share (≥ `MIN_SHARE_CHANGE` 1 percentage point), `MAX_DIFF_ITEMS` (15)
  each (expert messages most severe first, then by count: tshark 4.6's extra
  chats pushed a new 503 out of the list on macOS CI; `more` counts the
  rest), `scans` (`compare.scans` over each profile's flows: a client
  reaching ≥ `MIN_SCAN_PORTS` (4) ports of one server, or one port of ≥
  `MIN_SWEEP_HOSTS` (8) servers, at most `SCAN_PACKETS` (4) packets per
  connection; `new`/`gone`/`both`: a Copilot answer called the office scan's
  five two-packet flows "new services being accessed", so the backend names
  the pattern, and the prompt lists the scans as sentences before the JSON
  (`scanLines`: a retest still said "new services") and says to call them scans,
  and the chat (or editor) shows them itself above the answer as "Found by
  tshark" (`scanNote`, escaped) with an Apply filter each (`scanFilter`:
  client → server and its ports, or client → port; validated): another
  retest still wrote "new connection attempts"; the office-compare eval
  no longer accepts plain "ports" and forbids "new services"), plus `notes`
  (two-pass checks on one side only, missing parts, different link
  types). The prompt (`buildComparePrompt`) says which
  capture is open (its filters and packet numbers apply) and halves the
  lists until it fits `COMPARE_LIMITS`; the open capture's backend checks
  the answer's filters and its stand-ins mask both captures' addresses.
  Chat: a path (quoted, or a word with a slash or an extension; relative to
  the open capture's folder, then the workspace folders) is the baseline;
  the command asks for the other file and which is the baseline, then opens
  `@pcap /compare #N` (`compareSelections`, kept like expert rows) or
  streams into an editor. Statistics consent. `office-before.pcap` and
  `office-after.pcap` (`generate.office_packets`) are one office network
  without and with problems: resets, refused connections, unanswered ICMP
  and DNS, DNS errors, HTTP 5xx, a retransmission and 10.0.0.66 scanning
  10.0.0.80's ports 22, 23, 445, 3389 and 5900.
- **Replay to Service** (`replay.py`, `service/replaying.py`; tracking and
  definitions in `docs/replay-to-service.md`, not packaged): the client side
  of a capture sent again to live services, e.g. an operator's lawful
  interception delivery (HI2/HI3 over TCP) to a collector in Docker Desktop.
  _Content_, not packets: a live TCP stack resets recorded segments (their
  sequence numbers), and raw injection needs admin rights and doesn't reach
  Docker Desktop's VM; so one new connection per recorded connection,
  carrying the bytes its client sent. One tshark fields pass (`FIELDS`,
  `-E occurrence=a`, `FILTER` = `tcp || udp`) → `parse_record` (booleans
  True/False or 1/0; each packet is its **outermost** TCP or UDP header,
  the first of tcp/udp/icmp/icmpv6 in `frame.protocols`, with the IP header
  right before it (`_carrier`: IP in IP's inner one): the connection on the
  wire, so a tunnel's datagrams go as they are and an ICMP error's quoted
  header is left out. It took each field's last occurrence until a user's
  HI3 delivery, whose records held IP packets a dissector decoded, replayed
  a tenth of its media: the records' addresses with the delivery's ports
  made most segments look like the server's; the test
  `test_a_delivery_whose_records_are_decoded_still_replays_whole` builds
  such a delivery with Wireshark's X2/X3 dissector, `5gli` in 4.2 and
  `li5g` in 4.6, whichever this tshark has: an unknown Decode As rule is
  dropped with a warning, which left 4.6 decoding nothing) → `Planner` (client = SYN
  sender, the SYN-ACK's receiver, else the higher port; UDP: the first
  sender; TCP data deduplicated by `tcp.seq_raw` in 32-bit space:
  retransmissions skipped, overlaps trimmed; a segment after a gap is held
  (`_hold`) until the missing bytes come (captured out of order: released
  in order, `_release`) or the gap is given up on (`_give_up`, counted):
  after `REORDER_WINDOW_S` (0.5 s) of capture time, `MAX_HELD` (4 MB), the
  flow's FIN/RST, or the end of the capture (`finish()`, which every caller
  runs after the last record); a SYN's own data (TCP Fast Open) starts at
  seq + 1 (the first SYN's: a retransmitted one's data is a retransmission;
  tcpdump's fuzzed BGP captures) (Codex review: out-of-order segments were dropped as
  retransmissions, a TFO SYN lost its first byte); FIN/RST close;
  server packets ignored) → `Replayer` (non-blocking sockets, one selector,
  each event at `(time - first) / speed` from the first event (not from
  tshark's start-up), `MAX_BUFFERED` back-pressure, the service's answers
  counted never awaited, a recorded RST = SO_LINGER 0, `DRAIN_S` then
  `ANSWER_GRACE_S` at the end: data a service didn't read by the drain
  deadline is counted `dropped` with an error, and the back-pressure wait
  checks for Stop (Codex review: it was cleared silently); `log()` lines:
  connections opened, closed by
  the service, the first `MAX_ERRORS` errors per target, loops). RPCs:
  `replay_targets {filter}` (recorded
  targets `"tcp 10.20.0.5:11001"` with counts and the packet list's Protocol
  of the first data packet; cached per scope, cleared on close; needs a
  complete index; ignored packets left out), `replay` (`filter`; `targets`
  = key → `{ip, port}`; `speed`, 0 = no pauses; `loops`; `allowPublic`;
  progress phase `"replay"` with every target's counts and the new `log`
  lines (`MAX_LOG` per report); a summary per target: connections, opened,
  refused, reset, closedByPeer, bytes, dropped, received, datagrams,
  errors; the log lines left) and
  `replay_stop` (`Replayer.pass_token`, so a pass still looking for records
  ends too). Destinations must resolve to loopback, private or link-local
  addresses unless `allowPublic` (`resolve_target`), IPv4 first; a TCP
  connection tries the next address when one fails, and the one that worked
  goes first (CI's `localhost` was `::1` first, the test server IPv4 only:
  nothing arrived). macOS's kqueue selector returns reading and writing as
  two entries of one `select()` (Linux's epoll merges them), so `_service`
  skips an entry whose socket is no longer the connection's: when a read
  entry's refusal moved to the next address, the write entry was the old
  socket's and made the new, still connecting one look open; its data was
  sent too early and lost (macOS CI on the 0.27.0 PR;
  `test_a_refused_address_falls_back_with_split_readiness_events` plays it).
  UDP sockets ask for a 256 KiB send buffer (`UDP_SEND_BUFFER`): macOS
  refuses a datagram larger than SO_SNDBUF, which starts at
  `net.inet.udp.maxdgram` (9216), so 60 KB datagrams failed with "Message
  too long" there (the first weekly real-capture run). A datagram larger
  than UDP carries (`MAX_DATAGRAM`: 65,507 over IPv4, 65,527 over IPv6; a
  recorded jumbogram or malformed length) isn't sent: `tooLarge` counts it,
  with an error saying why. `replay.pcap`
  (`generate.replay_packets`, synthetic: no real interception data or
  internal dissectors in the repository) has HI2/HI3-like connections that
  overlap, a retransmission, an overlap, a gap, a reset, one without a
  handshake and a UDP flow; `REPLAY_EXPECTED` is what each server must get.
  Tests replay into local TCP/UDP servers (`test_replay.py`).
  **Several captures** (0.25.2, after the user's "PCAP Player"):
  `replay_targets`/`replay` take `capture` (default true) and `files`
  (`MAX_FILES` 100, `_readable_capture`, read with the open capture's
  tshark options); `_Source` per capture, targets cached per source
  (`_replay_targets` keyed `("open", scope)` or `("file", path, size,
mtime_ns)`), merged by key, plus `sources` rows (`error` when tshark
  can't read one) and `span`; `openAt` (0…len(files), default 0) puts the
  open capture among the files (targets stay sorted by first data, so
  moving a capture doesn't change them; merged with the open capture's
  first, so a shared target keeps its `firstFrame` and dissected `protocol`
  wherever it plays: Codex review; a target only other captures record has
  `firstFrame: null` and `recordedIn`, so the panel's row offers no Go to
  Packet, whose frame would be another capture's, and names the capture). `replay`: `order` sequence (the generator
  yields a `start` event per capture; the timeline restarts its clock and
  logs "Playing x (i of n)", and `_offset` keeps the fraction across
  captures) or merged (`merge_by_time`, heapq over each capture's planner
  stream, closing them all; FIELDS reads `frame.time_epoch`, so captures
  line up); `Event.source` and `Planner(source)` keep flows apart
  (`_Conn.flow` = loop, capture, flow); `jitter` (±ms per paced event,
  `random.Random(seed)`, order kept since events run in sequence), `loss`
  (UDP only, `TargetStats.lost`), loops 0 = until stopped
  (`itertools.count`). `SourceStats` per capture: totals for the result and
  a per-pass line ("Finished x: N packets sent, M retransmissions skipped",
  `Replayer.planned` counts only the chosen targets); a capture's first
  event forces a progress report (`capture {index, count, name}`).
  **Panel** (`pcapViewer.replay`, _Replay to…_ (was "Replay to Service…"):
  ☰ Capture, the editor title's overflow; `ReplayPanel`, `replay.js`, one
  per editor): `details#replay-more` _More captures…_, folded by default
  (the open capture alone, as before 0.25.2; the summary's
  `#replay-more-count` says what was added and plays, or that the open
  capture is left out; a loaded setup with other captures opens it), holds
  _Add Captures…_ (`filesAdded`, checked), _Add Folder…_
  (`isCaptureFileName`, unchecked), the Captures list (`listed()`: the
  files with the open capture at `state.openAt`; ↑/↓ on every row,
  `moveCapture`, ✕ on the files; each row's targets/packets/time or error;
  `playedOpenAt()` = the backend's `openAt`, the played files before it)
  and _Play_ one after another / merged; then _Until stopped_, _Jitter
  (ms)_ (disabled at no pauses), _UDP loss (%)_, and setup files
  (`replayModel.setupToJson`/`parseSetup`: `format` `pcap-lens-replay`,
  paths relative to the file's folder, `openCapturePosition` (`openPosition`:
  missing or bad = first; counted in the file's list, so dropped entries
  before it keep it before the same capture); `missing` captures unchecked; loading
  clears the preset choice, else the preset overwrote the setup's
  destinations); then a
  table of the recorded targets (checkbox, the target, its destination IP
  and port inputs, then protocol, counts, Sent, Received and Result with
  retransmissions and gaps as notes: the inputs came after the counts and
  were off a 700 px panel's edge), filled from the
  destination used last for that key (globalState
  `pcapViewer.replay.destinations`, `rememberDestinations`, 200), else
  127.0.0.1 and the recorded port; _Same IP for All_; Packets (all, or the
  viewer's filter, which the panel follows); Speed (1×…100×, No pauses)
  and Loops, kept in globalState (`pcapViewer.replay.options`). Presets are
  the setting `pcapViewer.replay.presets` (`{name, targets: {key: {ip,
port}}}`, user scope, `normalizePresets`; _Save Preset…_ asks a name, the
  trash button deletes after a modal); `lib.presetDestinations` matches a
  key, else the one entry with the same protocol and port (another capture
  of the same delivery), and unchecks the rest. Start is disabled with the
  reason as its tooltip (`lib.replayDestinationProblem`: a bad IP or port
  marks the input `aria-invalid`); while it runs the inputs are disabled,
  progress updates a 2 px bar, the status (`lib.replayStatusText`), each
  row's Sent/Received/Result (`lib.replayOutcome`, error color when a
  target had errors) and the log (`#replay-log`, 2000 lines; the host
  keeps the whole log, `MAX_SAVED_LOG`, for _Save Results…_ beside the Log
  heading: `ReplayPanel.lastRun` → `replayModel.resultsToText`, or
  `resultsToJson` for a `.json` name; `saveResults(uri)` skips the dialog
  in the smoke test); Stop is
  `replay_stop`, so the summary (`lib.replaySummary`) still comes (while the
  request is still starting, `{stopped: false}`, the request is cancelled
  instead: Codex review); closing
  the panel cancels. `pcapViewer.replay.allowPublicTargets` (application
  scope: a workspace can't allow it) becomes `allowPublic`; the backend's
  refusal shows a notice with _Allow Public Destinations…_ (opens the
  setting). The host waits for `whenIndexed()` before `replay_targets`.
  `ReplayPanel.onDidChangeRunning` fires when a replay starts or ends. The
  viewer's status bar shows a running replay (`#status-replay`, after
  `#status-capture`: `lib.replayStatusLabel`, "Replaying to 2 targets · 0:12
  · 4.7 KB sent", its own clock between reports): the panel posts
  `session.showReplay(ReplayStatus | null)` → `replay`; the item posts
  `showReplay` / `stopReplay`, which the session passes to
  `session.replayControl` (set by the panel while it is open). Tests:
  the panels e2e test (presets, a bad port, a refused port, a public
  destination, Stop at real time, scope) into Node servers, and the smoke
  test replays http.pcap's GET into one through `ReplayPanel.start`.
  **Command line** (`replay_cli.py`, 0.30.0; `pcap-lens-replay` in
  pyproject's scripts): the service in-process (as the MCP server) with no
  capture open: `replay_targets`/`replay` with `capture: false` read
  `files` with the tshark `configure` set up (`_replay_tshark`: the open
  capture's when there is one), and a `files` entry may be `{path,
filter}` (validated; part of the targets cache key). Captures on the
  command line (`--filter` for each) or `--setup` (`read_setup`, as
  `parseSetup`: the setup's captures with its `openCapture` at
  `openCapturePosition`; a capture named on the command line replaces
  `openCapture`; the setup's `filter` applies to the open capture only, as
  in the panel). `--map PATTERN=DEST` (`parse_rule`: `[tcp|udp/]host:port`
  or a key as `--list` writes it, `*` for any host or port, IPv6 in
  brackets; DEST `host[:port]`, no port = the recorded one) and `--to HOST`
  (`choose_destinations`: the setup's targets first, its unchecked ones
  stay out unless a rule names them; exact rules, then wildcards in order;
  `--to` for the rest; rules matching nothing are a warning). Dissection:
  `--options` (the MCP server's options file, `read_dissection().for_path`
  of the first capture), `--lua`, `--decode-as`, `--pref`, `--profile`,
  `--tshark`. `run_replay` runs `service.replay` in a thread: SIGINT/
  SIGTERM/SIGBREAK set a flag the main thread turns into `replay_stop`
  (`stopped: false`, still starting: the token is cancelled), a second one
  cancels; `--duration` counts from the first "replay" progress. stderr has
  the log and a status line (`\r` on a terminal, every `STATUS_EVERY_S`
  otherwise), `--json` JSON lines on stdout (`targets`, `progress`,
  `result`, `warning`), `--results` the panel's text (`results_text`,
  checked line for line against replayModel.test.ts's run) or JSON. Exit:
  0, 1 (`has_problems`: errors, refused, reset, dropped, too large), 2
  (usage, a missing file, FilterError, InvalidParamsError, ConfigError), 3
  (tshark missing, a capture tshark can't read), 130 (stopped before
  sending). `backend/pcap-lens-replay.py` is the launcher (a script's
  folder is first on `sys.path`, so no PYTHONPATH; it refuses Pythons
  before 3.12 by name), copied by `stableBackend` with the MCP server's
  backend (`REPLAY_LAUNCHER`). Setup files gain `openCapture` (relative)
  and `filter` (`writeSetup` adds the session's path and `replay_scope
{filter}`: the scope's filter without the viewer's ignored packets, which
  only its backend knows; always written with `openCapture`, so "" is an
  empty scope and a missing key a pre-0.30.0 setup; the command line
  applies it to the open capture whatever `scope` says; older versions
  ignore both). The command line reads every capture with the open
  capture's folder's dissection options (as the panel); with `capture:
false` the open capture's slot is free, so `files` holds up to 101. The
  panel's _Copy Command Line…_ (`copyCommandLine`: findPython, the backend
  copy, `writeDissection`, a save dialog for the setup, `replayCommandLine`:
  single quotes, POSIX's or PowerShell's literal strings (doubled quotes,
  no `$` expansion), `& '…'` before a quoted program, `--allow-public`
  when the setting allows it) copies it; the smoke test runs `replayArgv`
  with execFile into a Node server (Codex review of the 0.30.0 PR).
  Tests: `test_replay_cli.py` (imports test_replay's servers). Found by
  the first CI run: a setup's paths are joined lexically (`_joined`, as
  Node's `path.resolve`: through macOS's `/var` → `/private/var` symlink a
  resolved folder put every relative path a level off), and Windows writes
  a pipe in the ANSI code page (cp1252 has no "→": `_arrow` gives "->"
  where the stream can't write it, and stdout/stderr replace what they
  can't encode; `--results` files are UTF-8 and keep the arrow).
- **Real-capture testing** (`test/realworld/run.py`, `make realworld`, and
  weekly in `realworld.yml`): `--fetch wireshark` (Wireshark's `test/captures` through GitLab's API,
  one file at a time: parallel raw requests get an HTML page; its synthetic
  `tns_*`/`nvme-mi-*` series skipped) and `--fetch tcpdump` (the captures its
  `tests/TESTLIST` names, many fuzzed) into `~/.cache/pcap-lens-realworld`,
  never the repository. One `python -m pcap_backend` per capture with an
  empty home, a streaming open with the default coloring rules and name
  resolution, then every feature (`--quick`: a page, a sort, first and last
  details, a filter, the main statistics, follow, VoIP, triage, profile,
  comments, a pcapng export). Steps are ok, expected (the error codes the
  viewer shows as a message), note (a field whose bytes fit no byte source:
  tshark's own position, e.g. its Babel dissector's offsets past the packet,
  HPACK's made-up name lengths) or problem (internal error, tshark failure,
  timeout, slow > 30 s, stderr traceback, non-JSON stdout, a broken check:
  record count = tshark's (capinfos counts Sysdig events as 0), list total,
  exports read back, each field's raw bytes at its position in its own
  source). Its first runs (Wireshark 188, tcpdump 612 captures) found: PDML
  export with hex dumps (tshark refuses `-x`), pcap/pcapng exports and
  editing of captures Wireshark can't write (`unwritable_error`), byte
  sources (see _Byte sources_), an IO interval cap below a decades-long
  capture (`MAX_IO_INTERVAL_S`), Follow › TLS on QUIC, and link types tshark
  can't read (`_unsupported_data`). Each fix has a generated fixture or a
  capture the test writes itself.
  0.25.0 added a replay step (`_replay`: the first `REPLAY_STREAMS` TCP and
  UDP streams at no pauses into a local `Sink`, each connection compared
  with Follow TCP Stream's directions, else with the segments' payloads in
  sequence order (a "note": DTN's TCPCLv4 hands Follow other bytes), each
  datagram with `udp.payload`). Its run over Wireshark's captures (now
  290, with ~100 `*_coverage` ones) found: tshark 4.2.2 segfaulting on
  several (`tshark.crash`: the message says tshark crashed; the harness
  counts it as a note), passes failing on exit code 2 after a capture cut
  short (`tshark.failed`: an exit whose only complaint is the capture
  ending early is not a failure; used wherever a pass may find nothing),
  pcap's 2038 limit and Show File Format's unknown formats. tcpdump's
  612 (`--quick`) found the retransmitted SYN's data sent twice.
  `_replay_several` (after a clean single replay, which returns a
  `Baseline`): `scope_copy` writes `REPLAY_SCOPE`'s packets with `tshark
-w`, then the open capture plus that copy are replayed one after another
  (`openAt` 1: the copy first) and merged by time (identical times: every
  flow twice at once). Each must send exactly twice the baseline's bytes
  and deliver twice its connections' contents and datagrams (a multiset;
  datagrams a loopback buffer drops are a note), and the merged targets
  must be twice the baseline's with the open capture's `firstFrame`. When
  tshark itself reads fewer replayable packets in the copy (`replayable`: a
  pcapng lost an ATM Sniffer file's LANE details), that is a note, not a
  check. Wireshark's 290: 212 captures replayed twice; tcpdump's 612
  (`--quick`): 246; no problems.
  `_sessions` checks the session tables against tshark's own filters (one
  row per HTTP request message and per DNS query frame, TLS connections =
  the TCP streams and QUIC connections with a ClientHello, each row's
  filter matching its packets, three response bodies), and `_follow`
  follows a copy of every uncompressed pcap/pcapng written in four pieces
  cut anywhere (`FOLLOW_PIECES`): tshark's packet count, no warning, the
  plain open's first and last rows. Their first run found a file holding
  more than the pipe's 64 KiB never opening when followed (`started` was
  set after the first write, which nobody read yet). Wireshark's 290: 278
  with session tables, 146 followed; tcpdump's 612 (`--quick`): 602 each;
  no problems.
  The first weekly run (Wireshark's set had grown to 484 with its
  compressed `*_coverage` captures) found: tshark 4.2.2 crashing while a
  streaming open indexed (a note now, as a crashed request already was),
  datagrams over macOS's default UDP send limit and over UDP's own (see
  _Replay to Service_; too-large ones are a note), and BMC's bit fields in
  "Bit-reversed Data" with frame offsets (a bit field's masked value can't
  be compared, so fitting another source by length alone is a note).
  `realworld.yml` restores and saves the captures as separate steps
  (`actions/cache/save` with `if: always()`): `actions/cache` saves only
  when the job succeeds, and a run with problems fails. tshark 4.6.9 on
  macOS timed out (120 s) on `cosem_coverage.pcap.gz`'s conversations,
  expert, VoIP, triage and profile passes: its DLMS dissector loops on
  packet 109 where no protocol tree is built (explained in 2026-12, see
  _Shared tap passes_).
  The second weekly run lost both runners mid-run (no report, no cache
  saved; macOS left no log at all): tshark 4.2.2 dissecting one SPOOLSS
  response of `dcerpc_spoolss_coverage.pcap.gz` takes 4–5 GB per pass (its
  expert pass over 10 GB; `gui.max_tree_items` doesn't help), and a backend
  runs several passes at once. So the harness watches the Wireshark tools it
  starts (`MemoryWatch`: `ps` every 0.5 s over its descendants, never the
  backends; macOS enforces no memory rlimit; `ps` runs with `LC_ALL=C`,
  since macOS's writes the CPU share as "0,0" in pt_BR) and SIGKILLs one past the cap
  (the machine's memory / (jobs × `PROCESSES_PER_JOB` 6), at least 1 GB,
  `--memory MB`, 0 = none): "killed (signal 9)" is tshark's own failure, a
  note. The 20 largest captures run unchanged under CI's 1.3 GB;
  `test_realworld_watch.py` checks what it kills. The run on `dev` with it
  finished (Linux: Wireshark's set grown to 1,243 captures, 26 tools
  killed; tcpdump's 612 clean) with five problems, all tshark 4.2.2's:
  `kafka_coverage`/`mysql_coverage` time out because tshark loops at 100%
  CPU in the conversation, expert, VoIP, triage and profile passes (it
  ignores SIGTERM; the backend's SIGKILL stops it), `logcat_coverage` and
  `nfs_coverage_malformed` are slow the same way, and `dvb_s2_table_coverage`'s
  own tshark count was killed (an empty count read as 0 packets). So
  `Run.call` samples `busy_tools` (Wireshark tools under the backend that
  `ps` shows running or runnable, or at ≥ `BUSY_CPU` 50% CPU; the state
  matters: two captures at once gave each looping tshark half a CPU) at
  `SLOW_S` and at a timeout: a slow or timed-out request waiting on a busy
  tshark is a note naming it (the check is joined before the result is read:
  an answer just after `SLOW_S` read an empty list), and `record_count`
  gives None (a note) for a tshark that crashed or was killed. Since nearly
  every request waits on tshark, a slowdown of ours would be a note too, so
  the totals end with `busy_summary` ("N steps slow and M timed out while
  tshark was busy"): a jump there is the sign to look.
  The macOS job (one capture at a time) was still on Wireshark's set after
  4 h of the 5 h limit, so `realworld.yml` runs one job per system and
  source (matrix `os` × `source`; cache keys and artifacts per source, the
  old per-system cache key as a fallback). The harness lists every problem
  again after the totals (`problem_lines`), since only a log's last lines
  can be read from a session here. The first full macOS run (tshark 4.6.9,
  4 h 28; Linux and tcpdump's sets clean): 11 problems. Six were exports
  of EyeSDN and NetMon captures as pcapng, which 4.6 refuses with
  "An error occurred while writing to the file …: Undefined error: 0"
  (strerror(0); "Success" with glibc, "No error." on Windows) where 4.2 says
  the network type can't be saved: `unwritable_error(stderr, written)`
  takes such a zero-errno write error as the format's refusal (a real write
  failure keeps its errno). Left as they are (decided 2026-11; tshark
  4.2.2 passes them): overview protocol rows whose filter matches fewer
  packets than the card counts under 4.6 (`_ws.malformed` in
  `dpnss`/`epl`/`nfapi_coverage`: card 3/3/10, filter 2/0/4; `data` in
  `meta_coverage` passed on a Mac rerun); since that is tshark disagreeing
  with itself, the harness counts such a row as a note when tshark's own
  protocol hierarchy, run apart (`hierarchy_count`, `phs_count`: summed as
  the overview sums), counts what the card does (`overview_row_status`,
  `HIERARCHY_NOTE`; it was `_ws.malformed` only until `data` and
  `_ws.dissector_bug` showed up the same way), so a red weekly run means
  something new. Run on a Mac (tshark 4.6) later: `moldudp_coverage` only
  notes (killed tools, a busy tshark); `m3ua_coverage`'s first data segment
  reuses the SYN's sequence number, whose byte a receiver and the replay
  planner drop and 4.2's Follow dropped too, while 4.6's Follow keeps it,
  so `segment_payloads` now starts each direction at its first SYN + 1
  (a SYN's own data there too), like the planner.
  The run on `dev` after that (2026-11-11; Wireshark's set grown to 1,602)
  found tshark 4.6 crashing mid-output: `stream_lines` passed on the cut last
  line ("48" of "488\t…", `pfcp_coverage`), which the index pass read as
  packet 48; a last line without its line break now counts only when the
  child exits with 0 (`_exited_cleanly`). Cut PDML from a crash
  (`rtcp_coverage`) is the crash's ToolError, not a PdmlError (`_dissect`).
  `record_count` counts lines of packet numbers only (4.6 printed 14 more
  words for `drdynvc_coverage`'s 139 packets). Not yet explained then, 4.6
  only: `drdynvc_coverage`'s HTTP and TLS session tables empty where
  tshark finds 2 each (the harness's own count, see below), and
  `openflow_v6`/`rdt_coverage` passes not answering in 120 s (dissector
  loops without a tree, see _Shared tap passes_). The rerun's Linux job (4.2.2) timed out on
  `drdynvc_coverage`'s triage with no busy tshark, where 4.2.2's two-pass
  run segfaults in 0.15 s locally (60 of 60 runs, as root or not): most
  likely the runner's crash handler holding the crashed tshark while it
  reads the core. `busy_tools` now also counts a tool whose
  `/proc/<pid>/status` says `CoreDumping: 1` (`core_dumping`), so such a
  timeout is a note, and the workflow prints the runner's `core_pattern`.
  The rerun's macOS job reached 1,418 of the 1,602 captures in GitHub's
  6 hours, so Wireshark's set runs there in two jobs (`--part 1/2`, `2/2`:
  every other capture, `part_of`). It found tshark 4.6 crashing partway
  through `rtcp_coverage`'s replay pass while the replay sent what came
  before (half the bytes) with no error: most passes took output after a
  failure as complete (`failed(…) and not lines`). `tshark.broke(rc,
stderr, wrote)` is now that check everywhere, and a crash always breaks
  the pass; a replay logs "x was only partly replayed (N packets read)".
  Its `moldudp_coverage` expert pass and `nfs_coverage_malformed`'s VoIP
  calls timed out with no busy tshark (as `openflow_v6`/`rdt_coverage`
  before): a timeout now names what it waited on (`waiting_on`: each
  tool's `ps` state, CPU and memory, and a running crash reporter such as
  macOS's ReportCrash, which holds a crashed process while it writes the
  report). The run after that (two macOS parts, 2 h 58 for part 1; Linux
  clean with 1,652 captures, its `core_pattern` systemd-coredump) still
  timed out on `openflow_v6_coverage`'s expert pass with no process under
  the backend at all, so the wait is the backend's own: the harness now
  starts it with `faulthandler` on SIGUSR1 (`BACKEND_MAIN`) and a timeout
  without a busy tool adds the backend's stacks (`Server.stacks`,
  `summarize_stacks`: our frames only) and every process under it. Its
  `rtcp_coverage` replay listed 5,543 bytes and sent 70,955: a pass cut
  short by a kill (likely the memory watch) passed as complete, since
  `broke` took any signal for the backend's own stop; the backend's own
  kills raise CancelledError before any check, so `broke` now counts every
  signal death as broken. (Follow Stream stops reading past `maxBytes`,
  which kills tshark: a truncated follow skips `broke`; Codex review of the
  0.32.0 PR, which found the capped follow failing.)
  The next run's stacks named the rest: the backend itself at 2-5.6 GB
  in `run()` under `_expert`'s `_tap` (openflow_v5/v6_coverage under 4.6;
  only tshark's memory was watched), keeping a looping dissector's
  report whole. `run()` now reads stdout itself (`_chunks`, shared with
  `stream_lines`) up to `MAX_OUTPUT_BYTES` (256 MB), past which it stops
  the child and raises a ToolError, with stderr through the capped
  `_StderrCollector`. The same run's `rtcp_coverage` overview row matched
  0 of 186 packets: the filter pass (`_run_filter`, also behind
  `count_matches`) took a crashed tshark's matches as the result and
  cached them; it and the field passes of `filterhelp` use `broke` now.
  The weekly runs of 2026-11 (16, 23, 30) found `file_pcap_coverage`'s
  ninth packet, whose nanoseconds field holds 1.5 s: tshark prints it as
  it is (`13.(1499993000 nanoseconds)`, in `frame.time_epoch` cut short:
  `1700000013.(1500000000 nanosec`) and writes it as 1.5 s later when it
  saves the capture, so the replay (`float()`) dropped the packet its
  pcapng copy kept; `navigation.parse_ns` reads that form as tshark saves
  it, and the replay (`replay._seconds`) and `overview.nanoseconds` use it.
  The same runs: Linux's runners moved to Ubuntu 26.04 and tshark 4.6.4
  (a container of `ubuntu:resolute` reproduces them: Docker is on the
  session machine, started with `dockerd`). tshark 4.6's RDP dissector
  prints to stdout ("(84) looks like we have a non completed packet...",
  `drdynvc_coverage`), which the harness's own tshark counts took as 2 HTTP
  requests and 2 TLS connections (the backend's 0 were right): they count
  lines of fields only now (`http_request_messages` asks `frame.number`
  first, `tls_connections` and `replayable` want numbers). In a JSON
  dissection export that text followed a packet's `  }` and made the file
  unreadable; `DissectionWriter` leaves it out of JSON and PDML (see
  _Export_). `meta_coverage`'s `data` and `geonw_stale_sec_tvb`'s
  `_ws.dissector_bug` rows: see above. `rtcp_coverage`'s replay was cut
  short by MemoryWatch's kill, so it sent 4,923 of 70,955 bytes and the
  two-capture checks compared against that: the replay logs "x was only
  partly replayed (N packets read): tshark was killed…" in a progress
  report, which the harness now keeps (`Server.call` joins progress `log`
  lines into the result's), and `replay_cut_short` makes such a replay,
  and a two-capture one, a note with no baseline. The run of 2026-12-01
  on `dev` then found `http_xpress_blocks`' response body (32 MiB once
  tshark decompresses it) failing "http body shape": `http_body` cuts at
  `MAX_BODY_BYTES` (16 MiB) and says `truncated`, which the check ignored
  (`body_shape_ok`). Its Linux job (tshark 4.6.4) also timed out on that
  capture's packet 5 detail with the backend at 96% CPU: the 32 MiB body
  is one 168 MB PDML line, which `_lines` built quadratically (see
  _Detail_: now linear, and such lines are cut).
  The rerun (2026-12-02) was clean but for `rtcp_coverage`'s "replay udp =
  payloads": 25 datagrams "the capture doesn't hold", because MemoryWatch
  killed the harness's own `udp.payload` pass and its cut list was taken
  as the capture's. Every tshark run the harness makes for a check of its
  own now goes through `own_tshark` (None for a failed start, a timeout or
  a signal death), and `_compare_contents` makes the replay's comparisons
  a note when either pass says nothing reliable.
  The weekly run of 2026-12-14 (the first with Homebrew's tshark 5.0.0 on
  macOS) found: the PDML with text that isn't UTF-8 (see _Detail_), and
  Wireshark's new `netmon_comment.cap.gz`, which tshark 4.6 and 5.0 call
  "damaged or corrupt" because their NetMon reader checks its tables
  against the compressed file's size (fixed on Wireshark's master,
  "wiretap: netmon: Support compressed files again", not in 4.6 or 5.0;
  the unpacked file reads): `_unsupported_data(stderr, path)` makes that,
  for a compressed file (`state.COMPRESSED_MAGIC`), an
  UnsupportedFormatError saying to unpack it, in open and `probe_file`.
  The same run's overview rows of four NFLOG captures (`nflog`,
  `nflog_coverage`, `netlink_netfilter_coverage`, `eth_coverage`) matched
  nothing under 5.0: see _NFLOG layout_. The run after that fix (2026-12-19,
  on `dev`) found the harness's own passes still dissecting the old way:
  tcpdump's `nflog.pcap` replayed its 4 datagrams, which the harness's
  `udp.payload` pass and `scope_copy` didn't see. Every tshark the harness
  runs for a check of its own starts with `tshark_args()` (`-n`, plus
  `NFLOG_LAYOUT` when tshark takes it), so it dissects as the viewer does.
- **AI answer evals** (`test/evals/cases.json`, `scripts/evals/`): each case
  names a fixture with known problems, the feature (triage, summary,
  compare), `facts` tshark must compute for it (`test_evals.py`: triage
  counts, changed checks, new and gone endpoints; every `check` id must be
  in `triage.CHECKS`), `expect`ed findings (regexes, case-insensitive: all
  of `all` and one of `any` within one block, or one sentence with `within:
"sentence"` (the office cases' `resets-scan`: a conclusion naming resets
  and, a sentence later, the scan passed a paragraph match), a triage
  finding's own check id, an optional `severity`) and `forbid`den claims (a
  sentence that matches and holds no negation word, e.g. `pings`: "fewer
  pings" for unanswered ones; `maxSeverity` caps triage findings).
  `grade.mjs` (pure, in c8) splits an answer into blocks (`triageBlocks`:
  summary plus each finding; `textBlocks`: paragraphs, list items,
  headings) and scores found / expected against `minScore`.
  `test/evals/canned.json` holds a good and a bad answer per case:
  `test/scripts/evals.test.mjs` checks the good one passes and the bad one
  fails for exactly its `fails`, so every case can be passed and catches
  something. `run.mjs` (not CI) opens the fixtures through the harness's
  `startBackend` (isolated home, `names: {}`), builds the host's own prompts
  from `out/src` (`gatherTriage`/`gatherSummary`, moved out of `ai.ts` for
  this, `buildComparePrompt`), masks with `AddressMasker` like the host,
  asks Claude through `@anthropic-ai/sdk` (a dev dependency; default
  `claude-opus-5-5`, no refusal fallback, since another model answering
  would grade the wrong one), retries a triage once with `TRIAGE_RETRY`
  (shared with `ai.ts`), validates cited filters with tshark, and prints
  the table (`--out` JSON, `--save` prompts and answers, `--repeat`).
  `--prompts` writes the masked prompts for any other model, `--answers`
  grades saved ones.
- **MCP server** (`backend/pcap_backend/mcp.py`, `standins.py`;
  `src/mcpConfig.ts` pure, `src/commands/mcp.ts`): `python -m
pcap_backend.mcp` speaks MCP over stdio (newline-delimited JSON-RPC:
  `initialize` with version negotiation (`PROTOCOL_VERSIONS`, else
  `DEFAULT_PROTOCOL`), `tools/list`, `tools/call` in a pool with a
  `CancelToken` per call, `ping`, `notifications/cancelled`, and
  `notifications/progress` when the call has a `progressToken`). Tools read
  captures by path (argument `capture`; `path` and `file` too, which models
  sent: `_capture_arg`; a bare name not in the first root is the one file of
  that name under the roots, `_by_name` over list_captures' `_walk`, several
  are an error listing them; every result then starts with `capture`, its
  path from the root (`labelled`): an assistant running statistics on two
  captures at once swapped which result was which) (`Captures`: one
  `PcapService` per capture, opened
  non-streaming with `names: {}` (`-n`) and the saved-index cache in the
  user cache folder (`default_cache_dir`), `max_open` 3 LRU, reopened when
  size or mtime change; every tool call runs in `Captures.pinned()` (entries
  counted per call in a thread-local), so an entry evicted while another
  call uses it is `retired` and shut down by its last user, not under it
  (Codex review); one more service without a capture for
  `validate_filter` and `search_fields`). Paths must resolve (symlinks too)
  inside a `--root` (default the working folder): `ToolFailureError`, which
  like every tshark/RPC error becomes an `isError` result, while an unknown
  tool or bad params are JSON-RPC errors. Tools: list_captures (by
  extension, depth 8, hidden and venv folders skipped), capture_info,
  count_packets (`count_matches` got an `offset`), statistics (kinds mapped
  to `stats`, other spellings through `_stats_kind`: "Protocol Hierarchy",
  `phs`, `conversation`…, tables cut to their top rows by bytes, default 25;
  an expert row keeps `MAX_EXPERT_FRAMES` (20) of its up to 1,000 packets,
  `moreFrames` counting the rest; tree
  reports (`_TREE_KINDS`) in order, default 100: a cut DNS tree read as
  missing data),
  triage (found checks by count, each with a `next` hint from `_NEXT` by id
  prefix: which statistics kind or field_values to try; `notAvailable`
  `[{id, why}]` for refused and skipped checks), field_values (the service's
  `field_values` with an optional filter; numeric, boolean and frame-number
  fields (`_numeric`, from `field_types`) always, others are packet contents
  and need `--allow-packet-data`; the refusal and the instructions say the
  user chose this and not to read contents another way (`_CONTENTS_REFUSED`:
  in a test Claude Code ran tshark through Bash after a plain "this server
  doesn't return"), overview (the Capture Overview's `overview` pass,
  breakdowns cut to `limit` rows by `_cut_breakdowns`, the timeline's
  busiest interval; HTTP, DNS and TLS without a request, query or hello
  are left out and named in `absent`), sessions (`{kind: http|dns|tls}` →
  the session tables, `only_problems` (`_session_problem`: HTTP ≥ 400 or no
  response, DNS not NoError, TLS servers with unanswered handshakes),
  offset/limit in capture order, `notListed` past the backend's row cap),
  voip_calls (summary by state, calls with quality, problems, reasons and
  timings, streams without a call, registrations; `call` gives one call's
  messages (`MAX_CALL_MESSAGES`) and streams; DTMF events keep their
  digits only with `--allow-packet-data`: they can be PINs, and so do the
  messages' names (`_without_digits`: IAX2's "DTMF 7", MGCP's "NTFY
  D/2,D/0"; Codex review of the 0.32.0 PR), tcp_stream
  (`tcp_graph`'s points → `tcp_facts`, a port of aiAnomaly.ts' `tcpFacts`
  plus the first retransmission and zero-window packets), rtp_stream
  (`{stream}`: a voip_calls stream number → `rtp_stream`'s analysis: the
  summary, each lost/late/changed packet (`_RTP_PROBLEMS`, POINT_FIELDS'
  status) and a timeline of `buckets` intervals with packets, loss, max
  jitter and delta (`_rtp_points`; a gap's loss is the numbers that never
  came, 16-bit numbers unwrapped, so reordering isn't loss and the timeline
  adds up to the summary: `lostBefore`, `arrivedLater`; Codex review); the
  stream's call; IAX2 streams carry
  `iax2`, in voip_calls' rows too), sequence_check (`stats {kind:
"sequences"}`; `streams_by` (a list or comma-separated), `wrap_bits`,
  `restart_drop`; `_sequence_streams` turns the panel's table back into
  streams with their problems, cut per stream; key values only when every
  key field is numeric (`_numeric`) or packet data is allowed, else streams
  are numbered and lose their filter: a LIID is a text field; the sequence
  field itself must be numeric without packet data, since its values come
  back as numbers: ftp.request.arg would return a password; Codex review),
  export_objects (Export Objects' list: names, sizes, types, hosts and
  packets per protocol, never the files), credentials (`stats {kind:
"credentials"}`: protocol and packets; user names only with
  `--allow-packet-data`; triage's `cleartext_credentials` points to it), compare_captures (`{before, after, limit}`: both
  captures' `capture_profile`, then `compare.diff`; names relative to the
  root), validate_filter, search_fields, and with
  `--allow-packet-data`
  only (not even listed otherwise) list_packets (`count_matches` frames →
  `list_packets {frames, inView: false}`, so no view is touched),
  packet_details (labels as indented lines, `layers` = the top-level
  protocol names, `protocols` expands only those and leaves the other layers
  one summary line each, since Frame and Ethernet filled a short `max_lines`
  before the DNS part in a test; byte dumps "[N bytes not
  shown]" unless `--allow-packet-bytes`) and follow_stream (printable text
  per segment, `max_bytes`). All are `readOnlyHint`. From protocol
  2025-06-18 (`STRUCTURED_SINCE`; the negotiated version is kept) a result
  also comes as `structuredContent` (the same object, through
  `AddressMasker.mask_deep` with stand-ins), and tools/list gives each tool's
  `outputSchema` (`mcp_schemas.OUTPUT_SCHEMAS`; only to those clients: one
  that gets a schema must get structured results). The schemas type every
  key a result can hold, require only the keys a successful result always
  has and leave objects open, so a new key never makes a client reject a
  result; `voip_calls` is the list or one call (`anyOf` of two required
  sets). The test client (`test_mcp.py` `Client.request`) checks every
  structured result its tests get against its tool's schema with
  `jsonschema` (a dev dependency; the backend stays stdlib-only), and
  `test_every_tool_output_matches_its_schema` calls every tool, with and
  without stand-ins (it found DTMF durations, null for H.323, MGCP and
  IAX2 digits). `--stand-ins`:
  `standins.AddressMasker` (a port of aiPrivacy.ts without host names: the
  server runs `-n`) masks every result's text and restores tokens in the
  arguments. VS Code: `contributes.mcpServerDefinitionProviders`
  (`pcapViewer.mcp`) and, when `lm.registerMcpServerDefinitionProvider`
  exists (1.101+, types declared locally), a `McpStdioServerDefinition`
  over the workspace folders (else home), `cwd` the first, version =
  extension version + a hash of the command line (VS Code restarts it when
  the settings change: `mcp.*`, `ai.pseudonymizeAddresses` → `--stand-ins`,
  pythonPath, tsharkPath, workspace folders). It runs Python on
  `stableBackend()` with `-P` (`-m` would put the working folder, a
  workspace, first on sys.path, and its own `pcap_backend` would run;
  Codex review): `globalStorage/mcp/backend/pcap_backend`, copied (no
  `__pycache__`) when `.pcap-lens-version` differs (always while developing),
  at activation (`registerMcp`) and whenever VS Code starts a server, so a
  configuration pasted into another assistant survives updates (refreshing
  only when VS Code started a server left Claude Code on the old code after
  an update or an F5). **Dissection as in the viewer**: `--options`
  names `globalStorage/mcp/dissection-<workspace>.json` (`dissectionFileName`:
  a digest of the `.code-workspace` file or the folders, so each window's
  server reads its own workspace's settings; `dissection.json` without a
  workspace; Codex review: one shared file let the last window written
  decide) (`writeDissection`: `mcpConfig.dissectionFile`, format
  `pcap-lens-dissection`, the settings outside any folder as `default`, then
  each workspace folder whose options differ from what the server's lookup
  would find without it: its nearest kept outer folder's, else the default
  (Codex review: an inner folder with the default options took its outer
  folder's);
  `mcpDissection` takes Lua scripts, Decode As, prefs (with the TLS key log),
  profile, protocol and heuristic switches and GeoIP folders: never
  decryption keys, which stay in secret storage, nor name resolution: the
  server keeps `-n`), written at activation, when one of
  `DISSECTION_SETTINGS` or the workspace folders change, and on granted
  trust. The server (`read_dissection`, `Dissection.for_path`: the deepest
  folder holding the capture, else `default`; only `OPTION_KEYS`) reads it
  again when its size or mtime change, reopens a capture whose options
  changed (they are in `_Entry.stamp`), fails a call when the file is
  unreadable (results would be dissected differently from the viewer) and
  only warns when it is missing; capture_info gives `dissectedWith`. The
  capture-less service (validate_filter, search_fields) gets the default
  through `PcapService.configure` (open's dissection parameters without a
  capture, not an RPC), so Lua fields validate. Compiled plugins need
  nothing: the server runs the same tshark as the same user; but a folder
  given by `WIRESHARK_PLUGIN_DIR` (which replaces the global plugin folder:
  `<dir>/<major.minor>/` for compiled plugins, `<dir>` for Lua ones) or
  `WIRESHARK_CONFIG_DIR` in the shell VS Code started from is copied into
  the server's environment (`wiresharkEnv`), so a configuration pasted
  into another assistant keeps them. The `plugins` tool lists what tshark
  loads (`tshark_plugins`) plus the Lua scripts from the options; as root
  it warns that personal plugins are ignored. _PCAP:
  Copy MCP Server Configuration…_ (`MCP_TARGETS`: `claude mcp add pcap-lens
--scope user --env PYTHONPATH=… -- …` with `shellQuote`; the name first, as
  `--env` takes several values and swallowed it, an
  `mcpServers` entry, a VS Code `servers` entry) copies to the clipboard;
  Claude Code without workspace folders gets no `--root` (its working
  folder). `{target, quiet: true}` returns the text (smoke test).
- **Get Started walkthrough** (`contributes.walkthroughs` id `gettingStarted`,
  pages in `media/walkthrough/`): Python, TShark, open a capture, filter,
  analyze, AI. The setup steps complete on context keys
  `pcapViewer.pythonFound`/`tsharkFound`, set by _PCAP: Check Python and
  TShark_ (`pcapViewer.checkEnvironment`: `checkEnvironment` = `findPython`
  then a short-lived backend's `initialize`, which locates tshark; returns the
  status, `{quiet: true}` shows nothing) and by every capture load
  (`setEnvironmentContext`: a load proves both, a pythonPath/tsharkPath
  failure clears them). `pcapViewer.captureOpened` and
  `pcapViewer.filterApplied` complete the next two. A load that fails for a
  missing tool calls `offerSetupHelp` (_Setup Guide_ opens the walkthrough by
  `<publisher>.<name>#gettingStarted`, download page, settings; for tshark
  _Locate TShark…_ first instead of settings). **Locate TShark**
  (`pcapViewer.locateTshark`, `commands/setup.ts`; also the basic view's
  banner's first button, `#basic-locate`, and the walkthrough's link): the
  search already covers PATH and the usual install folders, so a missing
  tshark is somewhere else or a wrong `tsharkPath`. A QuickPick: Browse…
  (files only: Windows and Linux can't pick files and folders in one dialog,
  and macOS opens Wireshark.app as a file), Enter or Paste a Path… (checked
  for existence as typed), Search Automatically (only when a path is set:
  clears it), Download Wireshark. `tsharkFileFor` (environment.ts, pure)
  drops quotes (Windows' Copy as Path), expands `~` and takes a folder or
  Wireshark.app to the tshark inside. The choice runs the backend's
  `initialize` like a load, and `notTsharkReason` refuses a program whose
  `--version` isn't TShark's (Wireshark itself, dumpcap). Saved in the
  user's settings (a trusted workspace's if it sets the key: Restricted Mode
  ignores a workspace value) with `consumeTsharkChange` set, so extension.ts
  skips its "settings changed, reload?" question; the command reloads every
  capture when the path changed, else the basic-view ones. `{path |
automatic, quiet}` skip the questions and return `{ok, path, version,
error}` (smoke test: refused, then the folder, then automatic). _PCAP: Open
  Sample Capture_ copies `media/sample.pcapng` to
  `globalStorageUri/samples/` first, so a comment saved in place never writes
  into the installed extension. A unit test checks that every step's command
  links, setting links, media and completion events exist.
- **Releases** (`scripts/release.mjs`, `.github/workflows/release.yml`):
  `CHANGELOG.md` keeps `## Unreleased` on top, entries grouped under
  `### Added` / `### Changed` / `### Fixed`, one line or two each, ending in
  the PR link `[#N]` whose definition sits at the end of the same `##`
  section (the release notes are cut per section); `prepare <version>` moves it
  under `## <version> — <date>` and bumps `package.json` (a regex, keeping
  its formatting); versions are plain x.y.z (the Marketplace has no semver
  pre-releases). A `v*` tag (or a manual run on one) first looks for CI's
  push run of the tagged commit (main's merge commit; job `tested`, waiting
  while it runs) and calls `ci.yml` (`workflow_call`) only without a green
  one, then `check <tag>` (tag = package.json version,
  and CHANGELOG notes exist), `vsce package`, `gh release create` with the
  notes (or `upload --clobber` when the release exists), then
  `vsce publish --skip-duplicate` and `ovsx publish` (pinned, via npx: pnpm
  would refuse its install scripts), each skipped with a notice when its
  secret (`VSCE_PAT`, `OVSX_PAT`) is missing. CI uploads the `.vsix` as an
  artifact. Marketplace details: `icon` (PNG: vsce refuses SVG icons),
  `galleryBanner`, categories, keywords; README badges (vsce only accepts
  SVGs from trusted badge services): the Marketplace version and installs
  from vsmarketplacebadges.dev (shields.io retired its Visual Studio
  Marketplace badges in 2026: they read "retired badge"), Open VSX version
  and downloads from img.shields.io, and CI on `main` as GitHub's own
  workflow badge (`…/actions/workflows/ci.yml/badge.svg`, which vsce's
  `isGitHubBadge` allows: shields.io's GitHub badge depends on its pool of
  GitHub tokens and showed as a broken image on the Marketplace page after
  the 0.40.5 release, while loading fine minutes later); the README's
  hero is `demo.gif`, recorded by `scripts/screenshots.js` (`recordDemo`:
  PNG frames → `encodeGif` with the dev dependencies `pngjs` and `gifenc`,
  one palette, unchanged pixels transparent, ~350 KB); README images are relative (vsce
  rewrites them to `…/raw/HEAD/…`, i.e. the default branch, which must be
  `main`), so `media/screenshots/` is not packaged. **History**: 0.3.0 was
  never tagged; v0.4.0 made the GitHub release, but the Marketplace refused
  the display name (see _Name_), so 0.4.1 is the first Marketplace/Open VSX
  version. A tag that reached a store is never moved: the next patch version
  ships instead. A ruleset refuses deleting or moving any tag, so a tag is
  pushed only after the release PR is merged (0.25.3's went out before and
  named the previous release's code; `check` refused it, 0.25.4 shipped
  instead; 0.40.4's the same way, ten seconds before its merge, and 0.40.5
  shipped). So the tag is made by `pnpm run release:tag <version>`
  (`release.mjs tag`): it fetches `origin/main`, and `tagProblems` reads
  main's own package.json and CHANGELOG.md and refuses ("merge the release
  pull request first") until main holds that version; then it tags
  `origin/main` and prints the push. The maintainer pushes tags; a Claude Code session can push
  branches (`dev`, its `claude/…` branch) but not tags (the proxy refuses
  them and the API's ref writes), so it prepares the release PR and hands
  over the tag commands. A
  failed run is retried with _Re-run failed jobs_ (the Windows unit job once
  hit mocha's 2 s timeout on a 30 ms synchronous test; the re-run passed).
  **Branches**: `main` (default) holds released code only; work lands on
  `dev` (directly or through PRs into `dev`, Dependabot's too). A release is
  `release:prepare` on `dev`, a `dev` → `main` PR, then the tag on the merge
  commit. Claude Code sessions commit and push to `dev`; a CHANGELOG entry
  without a PR links its commit (`[abc1234]`), added in a follow-up commit.
- **Remote windows and trust** (`extensionKind: ["workspace"]`, `remote.ts`):
  the extension host, backend, tshark and dumpcap all run on the remote
  machine (WSL, SSH, containers), where workspace files are `file:` URIs, so
  paths work unchanged and live capture uses the remote's interfaces.
  `whereLabel(vscode.env.remoteName)` names the machine in setup messages
  (`environmentSummary(status, where)`, `offerSetupHelp`: "install it
  there"). `revealFile` replaces `revealFileInOS`, which can't open a remote
  folder: remotely the Explorer view for workspace files, else _Copy Path_
  (`revealHow`; `preferExplorer` keeps the dissectors folder in the Explorer
  locally too). A document whose scheme isn't `file:` (Live Share `vsls:`,
  zip or virtual file systems) never starts a backend: `load()` runs
  `notOnDisk`, which opens a copy (`openCopy`: read through `workspace.fs`
  into a new unsaved capture, in the original's column; while a copy made
  earlier is still open, `captureTabs` finds it and it is shown instead)
  and closes the original's tab, when `stat` says it is at most
  `pcapViewer.virtualFiles.autoCopyMB` (256; `copiesAutomatically`: 0 or an
  unknown size asks); else it shows a message with _Open a Copy_
  (`pcapViewer.openCopy`). Added after comparing with a pure-JavaScript
  viewer that reads such files itself. `capabilities.virtualWorkspaces`
  is `limited` for that reason. `capabilities.untrustedWorkspaces` is
  `limited` with `restrictedConfigurations` pythonPath, tsharkPath,
  luaScripts and dissectorsFolder: in Restricted Mode VS Code only returns
  their user values, so a repository can't choose the programs or Lua that
  run (a unit test keeps the list). The smoke test opens a capture from a
  read-only `pcaptest:` file system provider and its copy.
- **Navigation and customisation** (Wireshark-like; all over the _current view_,
  i.e. the filter and sort order, which only the backend knows in full):
  - _Find Packet_ is backend `find_packet`. It turns the search into a display
    filter (`navigation.find_expression`: string → `frame contains "…"`, or
    case-insensitive `frame matches "(?i)<re-escaped>"`; hex →
    `frame contains aa:bb:cc`, a single byte as `"\xaa"`). The filter is
    validated, run once and cached in the filter LRU. Matches go into a
    one-byte-per-frame bitmap, then view order is walked from the selection,
    wrapping around. The `marked` mode walks the marks instead. **Where
    text is looked for** (`in`, Wireshark's choice; `string` and `regex`
    modes only): `bytes` (default) is the display filter above (`regex` =
    `frame matches "…"`, tshark's PCRE2, `(?i)` unless case-sensitive);
    `list` tests the row store's Source…Info cells plus the custom `columns`
    the webview sends (as shown: resolved names; not No. or Time), joined by
    newlines, in chunks (`LIST_FIND_CHUNK`), no tshark; `details` runs one
    `tshark -V` pass with the usual dissection options and tests each
    packet's text (`navigation.details_blocks`: a packet starts at its
    `Frame N:` line; labels unindented, generated fields' brackets removed,
    since the PDML tree shows none). Both use `navigation.text_matcher`
    (substring with casefold, or a Python regex with `re.MULTILINE`) and
    cache a FrameIndex in the filter LRU under a key starting with NUL
    (`\0find\0in\0mode\0case\0value\0columns…`, never a filter
    expression; not saved with the index). Progress `phase: "find"`. The
    webview's `#find-in` select appears for string/regex; after a details
    hit `state.findMatch` makes `revealFindMatch` (from `showDetail`, or at
    once when that packet is already shown) select the first tree node
    whose label matches (`lib.findTreeMatch`, the browser's RegExp; a
    Python-only pattern simply selects nothing). No match says where it
    looked (`lib.findMissText`: "No match in the packet list (6 packets
    shown), with Match case on"), and closing the bar cancels a search still
    running (it jumped to its match after the bar closed).
  - _Conversation stepping_ is backend `neighbor_frame`: `tcp.stream`/
    `udp.stream` columns, extracted once into the row store, else the unordered
    Source/Destination pair. It reads cells in chunks along the view and
    doesn't wrap.
  - _Marks_ live in the backend (`mark_packets`/`unmark_all`, per session,
    not persisted). Rows carry `marked`; the webview patches its cached pages
    instead of refetching. _Export marked_ uses `export` with `marked: true`:
    `frame.number in {…}` with ranges compressed, split into chunks when the
    filter would exceed `MAX_FILTER_ARG` (16k characters, under Windows'
    32767-character command line), and the chunks joined with `mergecap -a`.
  - _Ignored packets_ (Ctrl+D, `ignore_packets`/`unignore_all`, toggled like
    marks; `_ignored`, per session) stay in every view: rows carry `ignored`
    (dimmed, no rule color, `aria-description` "Ignored"), filters and sorts
    are unchanged. tshark has no ignore option and re-dissecting without
    them would renumber frames, so it is not Wireshark's "not dissected":
    `_without_ignored(flt)` adds `navigation.exclusion_filter` (`!(frame.number
== 2 || (frame.number >= 4 && frame.number <= 6))`: no commas, which
    `-z io,stat` would split its filter list on) to every statistics tap,
    the expert summary (cached per exclusion) and filter-based exports;
    marked/selected exports and CSV/JSON drop them from their frame lists
    (`_chosen_frames`: "Every one of the … is ignored"). More than
    `MAX_FILTER_ARG` of exclusion is an InvalidParamsError ("unignore some").
    Follow, flow/TCP graphs, VoIP, Export Objects, find and AI tools still
    see them. The webview refreshes the expert indicator after each change.
  - _Times_ are formatted by the backend when `list_packets` gets `timeFormat`
    (and `timeRef`). Plain relative time uses the index pass's column; every
    other format uses `frame.time_epoch`, extracted once, parsed to integer ns.
    "Since previous displayed" is since the previous packet _of the filter_ in
    capture order (bisect in `view.matched`), like Wireshark's
    `frame.time_delta_displayed` but for our filter (tshark's field only knows
    the unfiltered pass). It is a property of the packet, whatever the sort,
    which is what lets the Time column sort by it. There is one time reference; its row shows `*REF*` in every format. The format
    and reference are part of the webview's page cache key.
  - _Multi-selection_ lives in the webview as a `Set` of frame numbers
    (`state.selection`, empty when one row is selected) plus the focused row
    (`selectedIndex`/`selectedFrame`, the detail pane). Click selects one row;
    Ctrl/Cmd+click toggles; Shift+click and Shift+arrows select from the
    anchor (the last plain or Ctrl click) and take frames for rows not loaded
    from `view_frames {offset, limit}`. Ctrl+A can't be a keybinding: VS Code's
    webview doesn't stop the key, so Chromium selects the page's text, and
    VS Code's Select All runs `execCommand("selectAll")` in the webview (found
    in real VS Code; a package.json binding didn't win). Both fire a cancelable
    `selectstart` on `<body>` (in an input the target is the input): the
    webview cancels it and selects the view via `view_frames` (deduplicated,
    since both can arrive). _PCAP: Select All Packets_ has no key. Limits:
    `MAX_SELECTION` (1M frames) and 100k rows per copy. A new filter drops the
    selection; a new sort keeps it (same frames). Right-click inside the
    selection keeps it and the menu acts on all of it: mark (Ctrl+M: mark all
    unless all are marked), copy rows (TSV of the visible columns in view
    order: cached pages, else `view_frames {frames}` for the order then
    `list_packets {frames}` in chunks), copy frame numbers, _Export Selected
    Packets…_ (`export` with `frames`, the same chunked `frame.number in {…}`
    path as marked packets; CSV/JSON can export the selected rows). Ctrl+C
    arrives as a `copy` event (VS Code runs `execCommand("copy")` in the
    webview). The host learns the selection from `selection {frame, frames}`.
    The status bar says "Selected packet: 16", or "Selected: 4 packets
    (showing 5)" ("Selected: 16" read as a count). Without focus (after a
    click in the detail pane) the selected row and tree node get a 1 px
    inset border of `focusBorder` in dark and light themes: the inactive
    selection's gray was no darker than a colored row's tint.
  - _Frame links_: after a detail loads, the webview asks `field_types` (exact
    catalogue lookups) for the tree's field names once, and `FT_FRAMENUM`
    fields become links. The back/forward history covers jumps (links, go to,
    find, marks, conversation, first/last), not arrow keys. A jump to a
    packet without a row says why (`lib.gotoMiss`): hidden by the filter
    (with _Clear filter and go_), past the last packet, or not read yet. The same lookup
    gives `state.related` (`lib.relatedFrames`: frame → kind by field name,
    `relatedKind`; a specific kind beats "related"): `list.js` draws a
    Codicon `span.related-mark` (absolutely positioned, after the cells, so
    `children[i]` stay cells) at the No. cell's left and an
    `aria-description` on those rows; `clearDetail` empties it. A one-pass
    detail dissects up to the packet only (`-c N`), so forward references
    (`http.response_in`) only appear with two-pass details (small captures,
    see _Detail_); otherwise only earlier packets get marks.
  - _Keys_: the webview handles keys VS Code leaves to a focused webview
    (Ctrl+F, F3, Ctrl+Home/End, Esc). Keys VS Code binds globally even then
    (Ctrl+M, Ctrl+T, Ctrl+,, Ctrl+Shift+N/B, and Alt+Left, which is Back on
    Windows) are package.json keybindings scoped to the viewer
    (`… && !sideBarFocus && !panelFocus && !inputFocus`). They send a
    `command` message and the webview ignores the raw key, so nothing runs
    twice.
  - _Columns_: `pcapViewer.columnLayout` holds `{order, hidden}` by column id
    (`number`…`info`, `custom:<field>`), and `lib.layoutColumns` maps visible
    columns to cell indexes. `pcapViewer.columns` is now resource-scoped, so
    _Apply as Column_, rename and remove write for the capture's folder.
    `lib.cellFilter` builds cell filters (ip/ipv6/eth by address form; none for
    Time or Info). `lib.formatBytesAs` has the bytes-pane copy formats.
    Widths (`state.widths`, kept in the webview state): a header cell's
    `.resize-handle` drags (`startColumnResize`) and, double-clicked, fits
    the column like a spreadsheet (`fitColumnToContents`: the title and the
    drawn rows' cells measured on a canvas, 40–800 px; also the header
    menu's _Resize to Contents_). Info has no handle: it takes the rest.
    **Narrow lists** (`lib.fitColumnWidths`, `applyColumnWidths`, rerun by a
    ResizeObserver on `#list-viewport` when its width changes): Info gets at
    least `INFO_WIDTH` (240 px); when the others leave less, the columns the
    user didn't size (no `state.widths` entry) give up their room above
    `COLUMN_MIN_WIDTHS` (custom: 60) in proportion, and Info gets what is
    left, at least 120. Every track is in px but Info's `minmax(N px, 1fr)`,
    so the header (10 px narrower, for the scrollbar) and the rows line up.
    Before (2026-12), the fixed widths pushed Info out of a 600 px editor:
    the list doesn't scroll sideways. With Info hidden nothing is kept for
    it (`fitColumnWidths(…, info)`): the columns shrink only when they don't
    fit (Codex review of the 0.41.0 PR: a hidden Info still took 240 px).
- **Commands menu** (☰ `#filter-menu` after `#filter-field`; `commandMenu.ts`,
  `main.js` `commandsMenu`): the list is built from package.json
  (`context.extension.packageJSON`: `contributes.commands` plus the first
  `contributes.keybindings` entry per command, `buildCommandMenu`), so a new
  command appears by itself; `GROUP_OF` gives its heading (Filters, Packets,
  Streams, Statistics, Network Statistics, Service Statistics, Telephony,
  Export, Capture, Editing, Dissectors, AI, Other; "Packets" was added for
  navigation, marks, time reference and comments, and 0.20.0 split the 30
  statistics by subject; a unit test fails when a command has no explicit
  heading, and category "PCAP Statistics" falls back to Statistics; each
  heading has a Codicon, `lib.COMMAND_GROUP_ICONS`) and `REQUIRES` what it needs (selection, marks,
  filter, capturing, ai). `EXCLUDED_COMMANDS` names what is left out and why
  (only `savedFilters`: the ★ button in the same bar). **Foldable groups**:
  `lib.commandMenuRows` turns the groups into rows (a heading per group,
  then the commands of open groups; while searching every matching group is
  open and its heading is a plain label, `foldable: false`). Headings are
  `menuitem`s with `aria-expanded` and `data-group` (commands keep
  `data-id`); groups start folded and the open ones persist in the webview
  state (`state.menuGroups`, `persist()`). Enter/click toggles a heading, →
  opens it (again: into it), ← on a command goes to its heading and on an
  open heading folds it; ←/→ move the caret instead while searching. The host posts
  `commands` on "ready", before the capture loads (Reload and Show Log help
  when it fails), and `runCommand {id}` is accepted only for an id in that
  list (`runMenuCommand`: anything else is logged and ignored); it calls
  `activate()` first, since commands act on `provider.activeSession`, then
  `executeCommand`. **Disabled, not hidden**: an entry whose requirement isn't
  met (`lib.commandUnavailable`, from webview state) stays listed, dimmed,
  `aria-disabled`, with the reason as its tooltip and in the hint line; click
  and Enter do nothing, so the menu always shows everything there is.
  Keyboard: the button opens on click, Enter or Space (native button) and ↓;
  focus goes to the filter box and stays there: typing filters
  (`lib.filterCommands`: every word in title, heading or category), ↑/↓ wrap,
  Home/End jump (`aria-activedescendant` on the box), Enter runs, Esc or Tab
  close and give the focus back to the button, as does running an entry; a
  click outside or the window losing focus closes it without moving focus.
  The box's keydown handler stops propagation, so the viewer's own keys
  (Ctrl+F, F3…) don't fire while typing. Key bindings are shown per platform
  (`lib.formatKeybinding`: "Ctrl+Shift+N", or the `mac` binding as "⌘⇧N";
  macOS is detected from the webview's navigator, which is the local machine
  even in a remote window). `.command-menu` reuses `.context-menu`; its
  colors fall back to system colors when a theme variable is missing.
  **Recently Used**: the last `MAX_RECENT_COMMANDS` (5) commands run from the
  menu (`lib.rememberCommand`, `state.recentCommands` in the webview state)
  come first under a label heading (not foldable, hidden while searching;
  ← on them has no heading to go to). The filter bar wraps (`flex-wrap`,
  `#filter-field` 14em minimum), so on a narrow editor ☰ goes to a second
  line instead of squeezing the field (e2e test at 320/480/800 px).
- **Context menus** (the engine is `menus.js`, `window.PcapMenus {show,
hide, isOpen}`, a classic script since 0.21.0 so the panels share it; its
  styles are in base.css; `viewer/menu.js` wraps it and adds `commandKeys`/
  `viewerKeys`; `contextmenu.js` builds the row and tree menus, `header.js`
  the header's, `detail.js` the bytes pane's; the root `#context-menu` is
  created when a page has none):
  `showMenu(x, y, entries)` with `MenuItem`s `{label, icon, hint, keys,
action (null = disabled), checked, children, title}` and `"-"`
  separators (the old `[label, action, checked]` tuples still work). The
  root is `#context-menu`; a submenu is a `div.context-menu.submenu#context-menu-N`
  appended to body beside its item (right, else left), its parent item
  `aria-haspopup`/`aria-expanded`/`aria-controls`. `children` may be an
  async function: "Loading…" meanwhile, a `generation` counter drops a
  late answer (Conversation Filter ›, Colorize Conversation ›, Follow ›
  read the exact detail). Hover opens a submenu after `OPEN_DELAY_MS`
  (150); keys (a capture-phase document listener while a menu is open):
  ↑/↓/Home/End over enabled items, → or Enter opens, ← or Esc closes one
  level, Esc on the root and Tab close all and give the focus back, a
  letter jumps (typeahead). An item's `keys` come from package.json
  (`commandKeys(id)`, the ☰ list) or `viewerKeys("ctrl+a")` for the
  webview's own keys. **Entries that can't apply are left out** (not
  greyed): Apply/Prepare as Filter ›, Reset Colorization, Delete Packet
  Comment, Build Filter, Protocol Preferences… only when they can act.
  _Apply/Prepare as Filter ›_ hold `lib.filterChoices` (Selected, Not
  Selected, and with a filter applied …and/…or (not) Selected), each with
  its expression as the dimmed `hint`. _Follow ›_ lists
  `lib.followOptions(detail.tree)` (the tree's protocols, nested ones too;
  TCP + UDP when the detail can't be read) plus TCP Stream Graph for TCP.
  Shift+F10 / the menu key fire `contextmenu` on the focused grid or tree
  (button 0): the selected row's or node's menu opens below it. The
  header menu sorts (`setSort`), and its columns are a _Columns ›_
  submenu of checkboxes. e2e helpers: `pickMenu(...labels)` and
  `menuLabels(level)` (the panel test has page-taking versions).
  **Panels** (`panelkit.js`): `withIcon(button, codicon)` (class `with-icon`;
  a label changed later must keep the icon: `replaceChildren(icon, text)`),
  `rowMenu(container, {rows, select, entries})`: right-click selects the row
  then opens `entries(row, cell)` (the row as drawn after selecting, since
  VoIP redraws its tables), Shift+F10 / the menu key open the selected row's
  (handled on keydown, the following native event ignored, as in the viewer).
  Statistics rows: Apply/Prepare as Filter › (`lib.filterChoices` with the
  panel's `state.filter`, the capture's filter when it opened), Go to Packet
  N, Ask Copilot for expert rows, Copy › value/row/filter/table as CSV;
  Export Objects: Go to Packet, Save…, Copy ›; VoIP calls and streams: their
  toolbar's enabled buttons (`b.click()`), Copy ›. Their hosts handle `copy`.
  `PCAP_SCREENSHOTS=<dir>` (and `PCAP_SCREENSHOTS_THEME`) makes the panel
  e2e test write every panel as its test left it, themed.
- **Editor title bar** (package.json `menus["editor/title"]`, `submenus`):
  Start Capture (Stop while `pcapViewer.capturing`), Find Packet, Follow
  Stream, the `pcapViewer.statisticsMenu` submenu (every PCAP Statistics
  command, grouped as in ☰), Toggle Packet Coloring in `navigation`; Reload,
  the exports, Capture Report and Show Log in the overflow. Navigation
  commands need an `icon` (a unit test checks, and that every statistic is
  in the submenu).
- **Filter field and toolbar** (`index.html`, `viewer/toolbar.js`):
  `#filter-field` is the rounded control (border, focus outline via
  `:has(#filter-input:focus-visible)`, validity tint and a 3 px left edge via
  `:has(#filter-input.valid/.invalid)`); ★, ×, ✨, build and → are icon
  buttons inside it (`#filter-apply`, `#filter-clear` keep their ids; × fades
  when the box is empty but always works). `#toolbar` holds `#nav-tools`
  (role toolbar, a roving tabindex: arrows/Home/End; `aria-disabled` rather
  than `disabled`, so focus stays) and `#filter-buttons` (pills). Its
  buttons run the webview's `runCommand` or post `runCommand` for host
  commands (Go to Packet, Toggle Packet Coloring, whose `aria-pressed`
  follows `state.coloring`); `updateToolbar()` runs from `updateStatus`.
- **Pane layout** (`pcapViewer.paneLayout`: below, stacked, beside;
  `pcapViewer.showBytesPane`; posted as `paneLayout {layout, bytes}` on
  "ready" and on change, like `listDensity`): `#main[data-layout]` and
  `.no-bytes` decide where `#list`, `#detail` and `#bytes` go (beside makes
  `#main` a row; stacked and beside make `#bottom` a column). Sizes are
  flex-bases (`--list-size`, `--detail-size`; the saved state keeps its old
  `listHeight`/`treeWidth` keys), so one percentage works along either axis.
  `lib.splitterOrientations` gives each splitter's `aria-orientation`, and
  `layout.js` takes a splitter's drag axis and arrow keys from it. The
  toolbar's last button (`#tool-layout`, `aria-haspopup`) opens a menu of
  `radio` items (`menuitemradio`, a menus.js option), Show Packet Bytes and
  Reset Pane Sizes; picking posts `setPaneLayout`, the host writes the
  settings (`updateSetting`) and every viewer gets them back. The webview
  state keeps the last layout, so a reload doesn't flash the default.
  **Bytes pane rows** (`pcapViewer.bytesPane.bytesPerRow` 4–64, or 0,
  the default since 2026-12: fitted,
  `groupSize` (0 = no gaps; a group as wide as the row is none),
  `wrapText`; `normalizeBytesLayout` / `lib.bytesLayout`, posted as
  `bytesLayout {layout}` like `listDensity`; adapted from Crumbs, 2026-12):
  `showSource` builds each `.hex-row` as `span.hex` (offset and bytes,
  `lib.byteGroupEnds` gives `.gap`) and `span.ascii`; a changed width or
  group redraws the source shown. `fitBytesText` (after each draw and on a
  `ResizeObserver`) measures one row once per draw with the text beside
  (rows are `width: max-content`), then sets `#bytes-view.wrap-text` when
  that is wider than the pane: the text becomes a block under the bytes,
  indented by `--off-chars` (the offset's digits, set through CSSOM).
  **Fitted rows** (0): `bytesPerRow` asks `lib.fitBytesPerRow` for 16, 8 or
  4, the first whose row fits the pane with its text beside it, computed
  from the font's `ch` (a canvas measure, once) since styles.css sizes a
  byte in `ch` (3, 0.8 more after a group, 1 of text) plus the two
  `--space-5` margins, so the answer can't flip with what is drawn;
  `fitBytesText` redraws the source when the pane's width changes it
  (`shownPerRow`), and only then wraps the text if even 4 don't fit. A
  group as wide as the row is no gap. At 16 a half-width pane cut the hex
  off and put every row's text under it. Only the viewer's pane: Show
  Packet Bytes and the packet window keep 16.
- **List density** (`pcapViewer.listDensity`: compact, normal, comfortable;
  posted as `listDensity` on "ready" and on change, like `coloringStyle`):
  `lib.densityRowHeight` (20/22/26 px) → `setRowHeight` sets
  `state.rowHeight` and `--row-height` (list, tree and bytes rows) and keeps
  the top row in place. Status bar items (`#status-lua`, `-names`, `-time`)
  get a Codicon and a `.status-text` span from `status.js` (`setStatusText`);
  the HTML buttons stay empty, since Prettier would put whitespace into
  them and make `textContent` non-empty. Their tooltip is their text, then
  what a click does ("Click to change the time format"). The packet counts
  (`#status-left`, at least `min(16em, 45%)`) keep their room on a narrow
  editor: `#status-right` shrinks, `#status-info` (format, size) is cut
  with an ellipsis, and below 640 px (`@container` on `#status-bar`) the
  items keep only their icons; at 520 px the right side used to push the
  counts out entirely. Both cut parts carry their text as a tooltip. With
  no packet selected the bytes pane says so too (`data-empty`, drawn by
  `#bytes-view[data-empty]:empty::before`; not while a packet loads).
- **Icons** are Codicons, VS Code's icon font (`@vscode/codicons`, pinned dev
  dependency). vsce packages with `--no-dependencies`, so
  `scripts/sync-codicons.mjs` (`pnpm run codicons`, run by `make update`)
  copies `codicon.css`, `codicon.ttf` and both licenses into
  `src/webview/codicons/` (inside every webview's `localResourceRoots`; in
  `.prettierignore`; `-text` in `.gitattributes`, as the LICENSE files are
  CRLF), and `test/scripts/codicons.test.mjs` fails when the copy differs from
  the installed package. The editor (`{{codiconsUri}}`) and `panelHtml` link
  the stylesheet before `base.css`; the CSP's `font-src cspSource` allows
  the font (fonts load in CORS mode: the test harness sends
  `Access-Control-Allow-Origin: *` like VS Code's resource server, and
  `codiconFontLoaded` checks the editor and the panels). Icons are
  `<span class="codicon codicon-NAME" aria-hidden="true">` built with
  `icon(name)` (main.js and each panel script), so buttons carry an
  `aria-label`. Checkable context-menu items (`checked`) are
  `menuitemcheckbox` with a check icon. Text symbols remain only inside text
  (● in `<option>`s and marked rows, ⚠ in a table cell, → in labels).
- **ARIA structure** (checked by axe, see _Accessibility checks_): the
  packet list's `#list-viewport` is the `grid` (`aria-multiselectable`,
  `aria-rowcount` = rows + 1) and owns the header row outside it
  (`aria-owns="list-header"`, `aria-rowindex` 1, `columnheader` cells with
  `aria-sort`); pooled rows are `row` with `aria-rowindex` (index + 2) and
  `aria-selected`, cells `gridcell`. The splitters are focusable
  `separator`s with `aria-valuenow` (10–90, the pane's percentage): arrow
  keys move them by 2, Home/End to the limits (`layout.js`). The detail and
  bytes panes are labelled regions. The flow graph's scroller is a `listbox`
  whose SVG is `role="none"`; rows are `option`s (`aria-selected`,
  `aria-posinset`/`setsize` over the whole view) and `aria-activedescendant`
  follows the selected one. The VoIP call flow is a labelled `group` of
  `button` rows named by their visible text (label in name).
- **High contrast** (`body.vscode-high-contrast`, `-high-contrast-light`): HC
  themes define no hover/selection/secondary-button fills, so the selected
  packet and tree node used to be invisible. base.css defines `--hc-active`
  and `--hc-border` and the button rules; the last sections of styles.css and
  panel.css outline their lists. `--hc-active` (=
  `--vscode-contrastActiveBorder`) solid for selected/pressed/active, dashed
  on hover, 2 px when the list or tree has focus (and for the focused row of a
  multi-selection), menu entries with `menu-selectionBorder`, popups bordered
  with `--hc-border` (`contrastBorder`); the zebra stripes go. Hover rules
  carry an id selector's specificity through `:is()`, so buttons have their
  own `:not(:focus-visible):hover` rule (the focus outline wins). The flow
  graph's rows are SVG: `stroke` instead of outline. `node
scripts/screenshots.js --theme light|hc --out <dir>` renders Light Modern
  and Dark High Contrast for checking (the default run also writes the
  README's `viewer-light.png`).
- **Shared stylesheet and tokens** (`src/webview/base.css`): the editor loads
  codicon.css, base.css, styles.css; the panels codicon.css, base.css,
  panel.css (no longer the viewer's styles.css; the panels e2e test checks the
  list). base.css holds the design tokens (spacing `--space-1…6` = 2, 4, 6, 8,
  12, 16 px; `--control-pad-y` 3 px / `-sm` 1 px; `--radius` 2 px,
  `--radius-toolbar` 5 px; `--text-xs` 11 px for chart labels, `--text-sm`
  0.9em, `--text-lg` 1.15em; `--mono`, `--mono-size`, `--row-height`,
  `--border`, `--shadow`) and the controls both use: buttons (primary,
  `.secondary`, `.icon`, `.link`, disabled), text/search/number inputs,
  selects and textareas, focus outlines, `.hidden`, `.visually-hidden`, and
  the high-contrast tokens. A disabled primary button takes the secondary
  colors (dimmed, its blue still read as an action). A panel's `.toolbar`
  holds at most one primary button, and every labelled button there starts
  with a Codicon (`withIcon`; a label set later keeps it with
  `replaceChildren(icon, text)`); buttons that belong together sit in a
  `.toolbar-group`, so a wrapping toolbar keeps them side by side (Replay's
  Stop wrapped alone under Start at 1300 px, Packet Bytes' Save Raw… under
  Copy and Save as… at 1320 px; the right-hand runs of Follow, Compare,
  Coloring Rules, HTTP Exchange and the packet window are groups too). Hex
  dumps and C/Rust arrays (Packet Bytes, Follow) never wrap (`.dump`:
  `white-space: pre`, the view scrolls sideways; a wrapped dump put an
  offset's last bytes on a line of their own at 640 px), and Replay's notes
  cell keeps 24ch, not a word per line. `PCAP_SCREENSHOTS_WIDTH` renders
  the panels as narrow as a panel beside the capture: the panels e2e test checks every panel as
  its test left it (Coloring Rules had two primaries; Copy, Go to Packet N,
  Switch Direction… had no icon). A line under a panel's title saying what
  it does is `p.panel-intro`. Empty states say so instead of drawing
  nothing: a TCP stream graph of no packets hides its chart and Ask
  Copilot, a followed stream without payload (tshark names its ends ":0")
  has no legend, directions or search box. Paddings, margins, gaps, radii and font sizes in
  styles.css and panel.css use the tokens; add a token rather than a new
  literal. **Icon buttons** look like VS Code's toolbar actions: no border or
  fill, `toolbar-hoverBackground` on hover, `toolbar-activeBackground` while
  pressed or `aria-pressed` (plus `inputOption-activeBorder`), 5 px corners.
  **Indent guides** in the detail tree: main.js sets `--depth` on each row;
  `.node-row` indents by `--depth × --tree-indent` (14 px) and paints one
  1 px line per level as a `background-image` (a repeating gradient at 7–8 px
  of each 14 px step, under the parent's chevron) sized to the indent, so the
  hover/selection rules set `background-color` only. The lines use
  `tree-inactiveIndentGuidesStroke`, and `tree-indentGuidesStroke` while the
  tree is hovered or focused (VS Code's default "onHover").
- **Protocol**: JSON-RPC 2.0 framing (`"jsonrpc": "2.0"`), LSP-style
  cancellation code -32800; app codes in `backend/pcap_backend/protocol.py`
  and mirrored in `src/backendClient.ts` (`ErrorCodes`; -32011 unsupported format,
  -32012 still indexing or still filtering). `open` returns the
  initial `filterId`; every `list_packets` result carries the current one so
  the webview drops stale pages.

## Performance notes (test/perf/bench.py, 1M synthetic packets, 146 MB)

With `-o tcp.analyze_sequence_numbers:FALSE`: open 29–36 s (first rows after
0.5 s with streaming, colored; +2 s with the 14 default coloring rules; reopening from the saved index 0.01 s, 104 MB;
closed at ~500k and reopened: the 501,575 saved rows after 0.2 s, caught up
after 18.6 s, done after 36.7 s, i.e. a resume shows rows at once but saves
no tshark time), filter 26 s
(first matches after 0.5 s when streaming), page
fetch < 1 ms, sort 0.6 s, detail of last frame 20–26 s (quick view of any
frame 0.25–0.3 s with a 300-packet window), backend RSS 125 MB,
tshark 225 MB. With TCP analysis on, the synthetic file (512 replayed flows)
makes tshark super-linear (filter 165 s for 1M vs 4.5 s for 100k); real
captures are not expected to behave like that. Sorting streams one column from
the row store and sorts indices with a stable key list (no per-row tuples):
this took the backend from 710 MB to 125 MB peak.

Re-measured 2026-11 (4 CPUs, same flags): open 27 s, filter 18 s, sort 0.45 s,
detail of last frame 18 s, quick view 0.24 s. The field catalogue, which the
viewer warms in every backend, adds 83 MB (121 MB before 1f45d07). Never
benched before (1M packets): expert summary 6 s; phs, conversations,
endpoints, io 3–4 s each; overview 23 s; session tables 18–22 s; field values
18 s; VoIP calls 17 s; triage 18 s; capture profile 25 s; find in the list
2.4 s; pcapng export of everything 0.5 s; CSV 3.9 s; set_coloring 20 s;
view_overview 0.1 s.

## Status

Steps 1–7 of the brief are implemented (packet list, details and bytes,
display filters, follow stream, statistics, Lua dissectors and Decode As,
coloring, export), and much beyond them: what each release added is in
CHANGELOG.md, newest first, and the design of each feature is above. The
latest release is the top `## x.y.z` section of the CHANGELOG (package.json's
`version` once `release:prepare` ran).
