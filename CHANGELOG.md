# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- **Path checks no longer assume `/` as the separator.** Checks such as "is this folder inside
  the home folder or a watched folder" now follow the platform rules: on Windows both `\` and `/`
  separate folders and case doesn't matter. Before, `selfguard_roots_add` over MCP refused every
  folder on Windows. macOS and Linux behave as before. First step towards Windows support (#60).
- Tests on Windows no longer read the real home folder (`os.homedir()` follows `HOME` there
  too), and the MCP test closes its server when an assertion fails instead of hanging the suite.

## [0.22.1] - 2026-12-04

### Changed

- Package metadata: more keywords (`vulnerability-scanner`, `dependency-scanner`,
  `supply-chain-security`, `github-actions`, `ai-agents` and others) and an `author` field, so the
  package is easier to find on npm.
- The README links to the npm package page and to the source on GitHub.

## [0.22.0] - 2026-11-28

### Added

- **Warnings open in place in the dashboard.** Click a warning under Agent tools, This machine or
  a repo's CI and agent configs to see its full path and line, rule, severity, id and where it was
  found, with **Copy markdown**, **Copy path** and **Show in Finder**. Each of those cards also has a
  **Copy markdown** button for all its findings and warnings.

### Fixed

- Warning messages are kept up to 600 characters (was 300), so long advice such as the gcloud
  credentials one is no longer cut off.

## [0.21.1] - 2026-11-25

### Fixed

- **The background watcher no longer spikes the CPU.** Each run of `selfguard check --background`
  read every tracked record, found the git root of every checkout and worked out the git activity
  of all of them, even though only a watched checkout can have triggered it. With hundreds of
  repos that was about 2 seconds of a full core per run, several times a minute while git rewrote
  `.git/config` (push, branch, worktree). The watcher's run now looks only at the checkouts it
  watches plus this machine's agent configs (sync, every 6 hours, still covers the rest, and still
  cleans up dismissals), about 6 times less CPU per run. Runs are also at least 30 seconds apart
  (was 15).

## [0.21.0] - 2026-11-24

### Added

- **A first-run setup in the Mac app.** On first launch the dashboard opens a short setup:
  **Find my projects** or **I'll choose the folders**, then (with a line on what the first check found)
  background watching, the weekly search for new project folders, Bastion's alerts, open at
  login and the terminal command, saved together. The overview sends you there while nothing is
  watched, and "Skip for now" leaves it for later.

### Changed

- **The menu bar shows when selfguard isn't set up.** With no watched folder and no project, the
  icon shows Bastion asleep and the panel says selfguard isn't watching any code yet, with a
  **Set Up selfguard** button, instead of zero counts that looked like "all clear". The
  summary file gains `roots` (watched folders).
- **"Find my projects" is about 4x faster.** The home-folder search reads folders 32 at a time
  instead of one after another (a home with 430k folders: 58 s → 14 s). The folders are still
  processed in a fixed order, so the same home always gives the same list, and `maxDirs` is no
  longer overshot. A project reachable two ways (a linked worktree also under the home) is
  reported once, as before.
- **No "Watch your projects in the background?" dialog on first launch.** It asked before any
  folder was chosen, and turning it on silently started a search of the home folder. Background
  watching is now the last step of the setup. Moving an npm install's agents to the app is
  still offered once.

### Security

- **Sharing reads repo git files with a size cap**, without following symlinks or FIFOs. A huge
  `.git/config` or `HEAD` in a scanned repo can no longer exhaust the share server's memory or
  hang it. Credentials in remote URLs (`https://user:token@host`) are stripped before being sent
  to a paired machine.
- **MCP results are cleaned and labelled as untrusted.** Package names, versions, repo labels and
  paths have control and bidi characters removed, and every tool result carries an
  `untrustedData` caveat (array results now come under `items`). `roots_add` only accepts a real
  folder inside your home (not a symlink, the home folder itself or `/`).
- **The Mac app ignores network and system overrides.** Release builds pass only a short list of
  `SELFGUARD_*` variables to the engine, and the engine ignores `SELFGUARD_OSV_API`,
  `SELFGUARD_OSV_BUCKET`, `SELFGUARD_NPM_REGISTRY` and `SELFGUARD_SYSTEM_ROOT` when run by the
  app. URL overrides elsewhere must be https (http only to this machine).
- **Privacy wording:** the docs now say that private package names are sent to OSV.dev too
  (names and versions only, as before).

## [0.20.1] - 2026-11-22

### Fixed

- **The menu bar panel stays under its icon** on macOS 26. When a check finished while the panel
  was open, the panel grew and jumped to the right. It now keeps its place until you close it.

## [0.20.0] - 2026-11-22

### Added

- **Editor extensions are checked** (`selfguard tools`, "This machine"): the extensions of
  VS Code, Insiders, VSCodium, Cursor, Windsurf and a few forks, read from their
  `extensions.json` without running anything. Urgent: an extension on a bundled list of publicly
  reported malicious or compromised ones (GlassWorm, fake Solidity extensions, Nx Console
  18.95.0), and hidden Unicode in an extension's entry point (the GlassWorm technique).
  Also reported: extensions sideloaded from a `.vsix`, and every new extension once.
- **Browser extensions are checked** (this machine, source kind `host`): Chrome, Brave, Edge,
  Arc, Chromium, Vivaldi and Firefox profiles are read as data. A bundled denylist of publicly
  reported malicious or hijacked extensions raises an urgent high warning; unpacked or unsigned
  extensions and ones with full-control permissions (`debugger`, `nativeMessaging`, `proxy`,
  `cookies` or `webRequestBlocking` on all sites) are moderate; every extension is announced
  once when it appears. Only ids, names, versions and permissions are read. See
  [docs/host.md](docs/host.md#browser-extensions).
- **Git config and hooks check** (kind `host`). In each repo, selfguard now reads `.git/config`,
  the hooks and `.gitmodules` as data (linked worktrees included, never running git) and warns
  about settings that run a program on normal git use (`core.fsmonitor`, `core.sshCommand`,
  pagers, filters, credential helpers, aliases...), includes pointing outside the repo, new hooks
  (announced once after the baseline), hooks that download or decode code, and malicious
  submodules (`ext::`/`fd::` transports, `..` or `.git` paths). The global gitconfig gets the same
  command keys plus `include.path`, `url.<x>.insteadOf` redirects of github.com and registry
  hosts, and `safe.directory = *`. Messages never carry the values. See
  [docs/host.md](docs/host.md#git-config-and-hooks).
- **Exposed local services** (kind `host`): selfguard warns when a developer service listens on
  all interfaces or a LAN address instead of `127.0.0.1`: Chrome/Electron remote debugging
  (9222), the Node.js inspector (9229), the MCP Inspector (6274/6277, CVE-2025-49596), Docker's
  API (2375), Ollama, Jupyter, Redis, PostgreSQL and more (high; the takeover ones urgent), and
  other dev servers such as `vite --host` (low). It reads the listening sockets (`lsof` on macOS,
  `/proc/net/tcp` on Linux) during `sync` only, keeps just the port and process name, and tells
  you how to bind to 127.0.0.1. To support live state, source extractors can now provide an
  optional `snapshot()` (machine scope). `SELFGUARD_NO_SOCKETS=1` turns it off.
- **Scan limits are visible.** When a source has more than 1000 warnings, the urgent and most
  severe are kept and a low `truncated` warning says how many were dropped; when more than 200
  files are found, each check gets a fair share and a `truncated` warning counts the rest.

### Fixed

- **A selfguard run on scratch state no longer rewrites your background agents.** `sync` with
  `SELFGUARD_HOME` set (a dev build, the smoke test in CONTRIBUTING.md) replaced the lockfile
  watcher with one running that build and watching the scratch state's paths. The agents always
  run on the default state, so a custom `SELFGUARD_HOME` now leaves them alone.
- **selfguard no longer flags its own agent when node comes from nvm.** A launch item running a
  runtime from a version manager (`~/.nvm/versions`, volta, fnm, mise, asdf, pyenv…) was
  "suspicious: lives in a hidden folder". Hidden names below those folders still are.

## [0.19.1] - 2026-11-20

### Fixed

- **The menu bar panel no longer leaves empty glass under its footer** on macOS 26. The panel
  grew with its content but never shrank back, so after closing a notice or once the news went
  away it kept its old height. It now fits its content, top edge in place.

### Added

- Property-based fuzzing of the parsers with fast-check, in the test suite.

## [0.19.0] - 2026-11-20

### Security

- **Releases you can verify yourself.** Each Mac app DMG now has a GitHub artifact attestation
  (SLSA provenance, signed with Sigstore), also attached to the release as `.sigstore.json`, and
  each release carries a CycloneDX SBOM of the npm package with its own attestation. The
  release fails if the SBOM ever lists a runtime dependency. See
  [Verify your download](docs/verify.md).
- **Release jobs no longer use a dependency cache**, so a cache written by another workflow
  can't reach what gets published. Dependabot now waits 7 days before proposing GitHub Actions
  updates too, like it already did for npm.
- **Public, continuous checks of the repository:** OpenSSF Scorecard (score and badge),
  CodeQL for the TypeScript sources and the workflows, and zizmor for every workflow change.

Fixes from an internal security audit and a new fuzzer. None is critical; most need a hostile
repo, a compromised paired machine or code already running as you.

- **The Mac app no longer passes `NODE_OPTIONS` or engine overrides to its engine.**
  `open --env NODE_OPTIONS=… -a selfguard` (or `SELFGUARD_APP_NODE`/`SELFGUARD_APP_CLI`, now
  debug builds only) could make the app run another program with the privacy permissions
  macOS gave it. The engine now gets a filtered environment: no `NODE_*` or `DYLD_*` and the
  system `PATH`. Run from the app's bundle, the engine always uses `/usr/bin/ssh` and ignores
  `SELFGUARD_SSH` and `SELFGUARD_TAILSCALE`, also when launchd starts it, and the background
  agents get an empty `NODE_OPTIONS`, so `launchctl setenv` can't do it either.
- **A cloned repo can't make a scan eat all memory or hang.** A `package.json` or lockfile
  committed as a symlink to `/dev/zero` grew the scan to gigabytes, and a FIFO hung it while
  holding the project's lock. Manifests and lockfiles must now be regular files, are opened
  without blocking and are read up to their cap (50 MB for lockfiles, down from 100 MB).
- **An option before an MCP server's package no longer leaks or hides anything.** In
  `npx --_authToken npm_… -y pkg`, the token was taken for the package name, sent to OSV and
  stored, and the real package went unchecked; `--loglevel x evil-pkg` hid a package the same
  way. Known npm, uv and pipx options are now read correctly, and an unknown one before the
  package skips the server with a new low `unparsed-mcp-server` warning instead of guessing.
- **One MCP call can no longer switch selfguard off.** `selfguard_forget` with `/` or `~`
  excluded every project. Excluding `/`, the home folder, a watched folder or a folder above
  one is now refused (CLI, dashboard, place picker, MCP, and on other machines). Every tool
  that makes selfguard watch or alert less is marked destructive, and over MCP an urgent
  warning can't be dismissed, nor its repo forgotten.
- **A paired machine can't make the sharing service use gigabytes of memory.** A small `/read`
  request naming one lockfile 500 times made B read and hold every copy. Each file is now
  answered once, an answer holds at most 64 MB of files (the client asks again for the rest),
  and answers are streamed. The same limits apply to the SSH reader.
- **Symlinks inside `.git` can't leak files from outside a grant.** `HEAD`, `commondir` and
  `config` were read through symlinks, so a narrower grant could reveal a parent repo's remote
  URL or another file's first line. Both readers now refuse them, and skip folders whose names
  contain control characters (a newline in a name made the SSH reader look outside its folder).
- **GitHub Actions workflows that hid a `uses:` now get checked or flagged.** Flow style
  (`- { uses: … }`), a value on the next line, YAML escapes (`"\u0074j-actions/…"`, which gave
  a wrong name) and anchors are read; forms that still can't be read give a low
  `workflow-not-parsed` warning instead of a clean result. `script-injection` now catches
  `github.event['issue']['title']`, any letter case and `actions/github-script`'s `script:`, and
  `pr-target-checkout` catches `merge_commit_sha` and a checkout of the PR's head repository.
- **Smaller fixes.** Replies from other machines (`/hello`, pairing), OSV, npm and the GitHub
  Actions list stop downloading at their size cap instead of checking it afterwards. The update
  check accepts only an exact `x.y.z`, so a crafted registry answer can't break the shown
  `npm i -g` command. Cached advisories are checked against their id. JSON lockfile errors say
  "invalid JSON at line N" instead of quoting the file. Links and images in advisory text or
  repo names can't reach the "Copy markdown" report. The dashboard opens only osv.dev advisories
  and selfguard's GitHub page in the browser. Removing a machine's key no longer deletes
  another Mac's line with a similar name. The whole-home search keeps worktree pointers inside
  the home folder. A `go.mod` with a no-break space and very long runs of spaces no longer slow
  the parser or the text cleaner to a crawl.

### Changed

- **Machines in restricted SSH mode show "reader outdated" until you reinstall the reader**
  (`selfguard machines install <name>`, or **Update reader** in the dashboard): the fixes above
  change it, and an old reader would keep the old behaviour.
- **Pairing with or from a tagged Tailscale device needs `--allow-other-users`.** Tailscale
  reports every tagged device as the same pseudo-user, so two tagged machines used to count as
  "the same user".
- **Symlinked lockfiles and manifests are no longer read** locally (they already weren't on
  other machines): the project shows "lockfile unreadable, too large or not a regular file".
- **A prerelease on npm's `latest` tag is not offered as an update.**
- **The Mac app ignores `SELFGUARD_SSH` and `SELFGUARD_TAILSCALE`.** The CLI still honours them.

## [0.18.2] - 2026-11-20

### Changed

- **The Mac app's DMG opens as an install window.** Opening the DMG used to show a plain Finder
  window with the app and the Applications link wherever they landed. It now shows selfguard
  on the left, Applications on the right, and Bastion on the castle wall with an arrow between
  them: drag one onto the other to install. Built with dmgbuild, pinned by hash.

## [0.18.1] - 2026-11-20

### Fixed

- **The Mac app is built again for releases.** Since 0.17.1 the app uses the macOS 26 SDK
  (Liquid Glass), but the release job still ran on a macOS 15 image, so the 0.17.1 and 0.18.0
  releases have no DMG. Releases and CI now build on the same macOS 26 image, and
  `scripts/build-app.sh` shows the compiler's errors when the Swift build fails.

## [0.18.0] - 2026-11-20

### Security

- **Notifications pass untrusted text more defensively.** `osascript` reads options until the
  first plain word, so a notification text starting with `-e` could have become a script line.
  No released version put repo-controlled text first in a notification, but the new Python
  startup hook warnings name files a repo chooses: a fixed first argument now ends option
  parsing, leading dashes are dropped, and those messages start with fixed text and only show
  ordinary file names.

### Added

- **Agent guard: repo files that run code when you open the repo.** New warnings (kind
  "agents") for Claude Code project hooks, `ANTHROPIC_BASE_URL`/API key/`NODE_OPTIONS`
  overrides, `apiKeyHelper`-style commands and `bypassPermissions` (CVE-2025-59536,
  CVE-2026-21852, CVE-2026-25725); Cursor, Gemini CLI and Codex hooks and equivalents; VS Code
  tasks that run on folder open ("Contagious Interview") and terminal env injection; and
  invisible Unicode (tags, bidi controls, zero-width runs, GlassWorm variation selectors) in
  `CLAUDE.md`, `AGENTS.md`, Cursor rules, Claude commands, agents and skills. On this machine,
  `bypassPermissions` and Codex's no-approval, no-sandbox mode are a moderate warning. Files are
  read as data; messages never include values, URLs or hidden text. Warnings now carry an
  optional `key` and `notify`. See docs/ci-and-agent-tools.md.
- **Risky warnings now alert.** A warning of CI workflows, agent configs or this machine's own
  config that is high severity (or whose rule asks to notify) gets a notification when it
  appears, grouped per source ("3 new risks in acme/api (agent tools)"), with the same weight
  as a high vulnerability (Bastion sounds the horn; never the malicious-package dialog). It
  follows the same rules as findings: active repos only, the first scan of a source is a
  baseline, and rules added by an upgrade don't alert about files that didn't change. A risk
  that goes away gets a quiet "✓ resolved". **Urgent** warnings, which look like an attack (an
  autorun VS Code task, a repo agent hook that downloads code, hidden Unicode tags/bidi/text, a
  `.pth` that decodes code), alert like a malicious package: even on the first scan of a freshly
  cloned repo, after an upgrade and in inactive repos. New risks show in the activity feed (filter
  **Risks**) and the menu bar panel; `menubar.json` counts open risks; open high risks join
  the daily reminder after the vulnerabilities.
- **Dismiss a warning** you put there on purpose (a LaunchAgent, a repo hook):
  `selfguard dismiss --warning <id>` (ids in `selfguard tools`), **Dismiss** in the dashboard,
  or `selfguard_dismiss_warning` over MCP. It stays listed, marked, and never alerts.
  `selfguard undismiss --warning <id>` undoes it.
- **This machine: persistence and exposed credentials** (source kind `host`, warnings only, no
  network). selfguard now reviews launch items (macOS LaunchAgents/LaunchDaemons, XML and
  binary plists; systemd user units and autostart entries), flagging ones that run from `/tmp`,
  hidden folders or Downloads, run inline code or `curl`, or use an Apple label; shell startup
  files (downloads run at startup, `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`/`NODE_OPTIONS` hooks,
  agents aliased with `--dangerously-skip-permissions`, `--yolo` or `--trust-all-tools`);
  npm/pip registries and extra indexes, global git hooks and command settings; plaintext tokens
  in `~/.npmrc`, `~/.aws/credentials`, `gh`, Docker, `.netrc`, `.git-credentials`, `.pypirc`,
  kubeconfig and gcloud files (presence only, never the values); and Python startup hooks
  (`.pth` import lines, `sitecustomize.py`) in repo virtualenvs, uv tools, pipx and the user
  site, as used by the LiteLLM compromises. In `selfguard tools` ("This machine"), `--json`,
  `selfguard_sources` and a new **This machine** dashboard card. See [docs/host.md](docs/host.md).
- Source warnings may carry a stable `key` and `notify: true` (announced when they appear after
  the baseline).

## [0.17.1] - 2026-11-20

### Added

- **Check for Updates… is back in the Mac app's menu bar panel**, under Settings and Quit, with
  the app's version (⌘U). Before, the panel only offered an update once a scheduled check had
  found it.

### Fixed

- **The menu bar panel opens centered under the icon**, instead of starting at the icon's left
  edge.
- **The panel follows the system's light or dark appearance**, on the same see-through glass as
  macOS's own popovers (Liquid Glass on macOS 26). It was always dark.
- **The icon comes back as soon as it is allowed again** in System Settings → Menu Bar, without
  relaunching selfguard.

## [0.17.0] - 2026-11-18

### Changed

- **A new menu bar panel.** The menu is now a panel, always dark on the system's glass: Bastion
  and the status, the time since the last check (↻ checks now), one notice when something needs
  you (a service off, an update), what's new since you last looked (or the counts by
  severity), Open Dashboard (⌘D), three live stats, Settings… (⌘,) and Quit (⌘Q). It has
  nothing to configure: Open at Login, Bastion Alerts and the terminal command move to the
  dashboard's Settings, in "This Mac".
- **Sharper icons.** The menu bar helmet is drawn at the screen's resolution (36×36 on Retina),
  in color in every state: cyan eyes when all is well, muted with "zz" when monitoring is off,
  the alert's color otherwise. The app icon is now Bastion's helmet.
- Times read in full words ("1 hour ago").
- **Dashboard redesign.** Every page now follows the menu bar panel's style: always dark,
  borderless cards with uppercase section titles, severity pills, hairline dividers and the
  helmet in the sidebar and header. The Overview opens with a status headline ("Watching N
  projects · checked … ago"), one dismissible notice when something needs a decision (for
  example the lockfile watcher being off), four severity tiles, the repos that need attention
  and recent activity. Settings are grouped cards (Watching, Alerts, This Mac, Projects, Other
  machines, Updates, About) with switches and presets (reminder daily, weekly or off; active
  window 7, 30, 90 days or 1 year). Sync now has a shortcut (⌘S). Times and counts are written
  out in full words ("5 minutes ago", not "5 min ago").

### Removed

- **`selfguard ui` and `selfguard app`.** The dashboard exists only in the selfguard Mac app:
  open it from its menu bar icon → Open Dashboard. The npm CLI is for the terminal
  (`selfguard status`, `selfguard report`, `--json`) and no longer offers anything
  dashboard-related; notifications, `setup`, `remind` and the agent guide now point to
  terminal commands. An old pre-0.14 script launcher in `~/Applications` can be dragged to the
  Trash.
- **The npm package no longer ships the dashboard's files** (`dist/ui/static`). The Mac app
  still bundles them with its engine.

### Fixed

- The Mac app quit at launch, silently, when macOS hid its menu bar icon (System Settings →
  Menu Bar, or ⌘-dragging it out), so it never showed up there to be allowed again. It now
  keeps running; opening it again shows the dashboard.
- The dashboard's "Check for updates" switch had no effect (the settings route dropped it).
- A long warning (for example an unpinned MCP server) stretched its card past the window's
  edge, hiding its end and the fix column. Cards keep to the page's width and the message wraps.

### Security

- The terminal command installer only replaces a link that belongs to selfguard.app.

## [0.16.0] - 2026-11-17

### Added

- **The Mac app works on its own; the command line is optional.** On first launch the app asks
  once whether to watch your projects in the background (the launchd agents, run by the engine
  inside the app), so nothing else needs installing. If the agents were set up by an npm
  install, it offers to move them to the app (same folders, settings and results; the sync
  interval is kept). The menu has "Install Terminal Command…", which links `selfguard` in
  `~/.local/bin` to the app's engine (and never replaces a command that isn't the app's).
  Settings → Background watching says which one runs the agents. `selfguard schedule on`
  without `--every` now keeps the installed interval.

### Changed

- **Much less memory.** A repo's record is now two files: a small one with what listings
  need (findings, lockfile fingerprint, package count) and `<id>.deps.json` with the full
  dependency list, read only when rescanning it or on the Packages page. Old records keep
  working and split on their next save (the next sync). Every engine process runs with a
  smaller V8 young generation. With ~900 tracked repos, the peak of the menu summary and of the
  dashboard's status went from ~340 MB to ~165 MB, and they take half the time. Older
  versions can't read the new records: if you also have selfguard from npm, update it to this
  version too (or let the app run the background agents).
- **The Mac app no longer starts the engine every 15 minutes.** It reads the background agents'
  status (`launchctl print`) and the last check and sync times itself; the engine still rewrites
  the menu summary whenever something changes.

## [0.15.0] - 2026-11-17

### Changed

- **"Ignore folder" now pauses the folder instead of banning it.** Projects inside stay out of
  tracking and alerts while nothing changes, but when a project there has activity (its lockfile
  or `package.json` is updated, or new commits) it comes back by itself and is scanned again; the
  rest of the folder stays paused. Paused folders are listed under Folders → "Ignored folders"
  with "Include again". Ignoring a folder on another machine and `selfguard forget` are
  unchanged (permanent).

## [0.14.0] - 2026-11-17

### Added

- **Ignore a whole folder from the Repos page.** In the "By folder" view, each folder has an
  "Ignore folder" button: everything inside stops being tracked, scanned, alerted and
  discovered, including projects created there later (on this Mac or on another machine). It
  is the same exclusion as `selfguard forget <folder>`. "Include again" under Folders or
  Machines now brings the projects back right away instead of waiting for the next discovery.

### Changed

- **The dashboard no longer has a web server.** There are now two things: the CLI (the engine)
  and the Mac app, the only visual part. The dashboard page is shown only inside the app's
  window: it is served from a custom `selfguard://dashboard/` scheme and its API goes through
  the app to a new internal command, `selfguard bridge` (newline-delimited JSON over stdio).
  Nothing listens on `127.0.0.1` anymore, and there is no session token or `ui.json`. The CSP is
  now `connect-src 'none'`. See the [security model](docs/security-model.md#dashboard).
- `selfguard ui` opens the Mac app's dashboard (`--repo` and `--page` pick where). Without the
  app it says where to download it. **On Linux there is no visual dashboard**; the CLI is
  complete there (`status`, `report`, `--json`).
- `selfguard app install` no longer generates a script launcher: it points to the Mac app.
  `setup` no longer offers it. The Mac app's dashboard checks for updates through the app only
  (no "restart the dashboard" banner).

### Removed

- `selfguard ui --no-open`, `--port` and `--serve`, the `/api/restart` and `/api/app`
  endpoints, and the dashboard's Settings entry for the launcher.
- `selfguard app uninstall` still removes the old script launcher (it checks the bundle id, so
  it never deletes the real app). A dashboard server left running from an older version is
  not stopped by this version: quit it (`pkill -f "selfguard.*ui --serve"`).

### Fixed

- Excluding a folder with `forget` now refreshes the menu bar summary even when the folder
  itself wasn't a tracked project.

## [0.13.0] - 2026-11-16

### Added

- **The Mac app updates itself** ([Sparkle 2](https://sparkle-project.org)): it checks once a
  day and offers the new version with its release notes; "Check for Updates…" in the menu
  checks now. An update installs only if the feed and the DMG carry valid EdDSA signatures
  (the feed is signed too, and the DMG is verified before it is opened) and the new app is
  signed with the same Developer ID. Each release attaches `appcast-arm64.xml` and
  `appcast-x64.xml`. Macs on 0.12.0 or earlier install 0.13.0 by hand once.

### Changed

- Inside the Mac app, "a new version is available" (menu, dashboard banner, notification) points
  to "Check for Updates…" instead of an `npm i -g` command, which updated a different copy.

### Fixed

- Two alerts handed to the Mac app in the same millisecond could be shown out of order.

## [0.12.0] - 2026-11-16

### Added

- **Bastion, the mascot**: a 16-bit castle guard brought up to date (his visor is a screen that
  shows his eyes in the color of the alert). On the dashboard's Overview he patrols when all is
  clear and acts out what is new since you last looked: he jumps at a high finding, sounds the
  horn for a critical one, fights off a malicious package and celebrates a fix (once, then he
  settles; still frames under reduced motion). In the Mac app his helmet is the menu bar icon,
  and a small floating panel plays the scene when serious findings or fixes arrive (malicious
  packages stay until dismissed; "Bastion Alerts" in the menu turns it off). While the app runs
  it shows the engine's alerts itself instead of the macOS banner and dialog, so a finding is
  announced **once**; when the app isn't running, alerts are banners as before. The art is drawn
  once in `scripts/mascot/bastion.html` and exported as indexed-PNG sprite strips (about 25 KB
  for every scene) by `scripts/mascot/export.mjs`.

## [0.11.0] - 2026-11-16

### Added

- **Mac app** (DMGs for Apple Silicon and Intel attached to the GitHub release; `macos/`): a
  menu bar icon that changes for what is **new since you last looked** (and for malicious
  packages or monitoring that is off), not for the standing backlog; the latest findings and
  fixes; the repos that need attention, with their branch; "Check Now" and "Sync Everything"
  with a notification of the result; "Open at Login"; and the dashboard in a window locked to
  its own `127.0.0.1` address, with a Dock icon while it is open. The menu reads a file, so the
  dashboard server only runs while the window is used. The app bundles a pinned,
  checksum-verified Node.js, so it needs nothing installed. See
  [docs/design/mac-app.md](docs/design/mac-app.md).
- **Signed and notarized** (Developer ID, see
  [docs/releasing-mac-app.md](docs/releasing-mac-app.md)): the DMGs come with their SHA-256 and
  are built in the approval-gated `macos-release` environment. Every binary runs with the
  hardened runtime; the bundled Node.js keeps only the `allow-jit` entitlement.
- `selfguard menubar` and `~/.selfguard/menubar.json` (also `GET /api/menubar`): the summary
  the app shows, rewritten after every scan with news, `sync`, `dismiss` and `forget`.

### Changed

- **Each repo is judged by one checkout: the one on its default branch** (`origin/HEAD`, else
  `main` or `master`; without one, the active main clone). Its findings are the repo's in
  `status`, the dashboard, reminders, the menu bar and MCP. Other worktrees and clones are
  still scanned and listed, but they only alert, and only appear in the activity feed, for
  malicious packages: the fix is made once, on the default branch.
- **Copies without git are grouped with the project they copy**: a folder without git whose
  manifest has the same name as a tracked project and at least 60% of the same dependency
  names (agents' snapshots, unpacked archives, "evidence" folders). They never represent the
  repo. On real data: repos needing attention went from 298 to 40, and repo status got faster.
- The repo page marks the checkout that counts ("default branch"), copies, and packages
  "only in other checkouts".

### Fixed

- Dashboard: "Copy markdown" works in Safari (and the Mac app). WebKit refuses a clipboard
  write that starts after the markdown request; the write now starts during the click.
- Two `selfguard ui` started at the same moment no longer start two dashboard servers.

## [0.10.1] - 2026-11-16

### Fixed

- **`selfguard check` no longer walks every repo.** Since 0.10.0, each check (and so each
  lockfile change seen by the watcher) searched every tracked repo for composite `action.yml`
  files, which took tens of seconds with a few hundred repos. Check now stats what the last
  scan recorded: the workflow and agent config files, and the folders new ones appear in
  (`.github/workflows`, `.github/actions`, the composite actions' folders). Only when one of
  those folders changed are that repo's files listed again; a repo without workflows yet is
  probed by reading `.github/workflows` alone. `sync` and `scan` still search the whole repo.
- **The lockfile watcher could stay unloaded after an update.** Reloading it while its own
  check was running raced with launchd (`bootout` returns before the job has exited), so
  `bootstrap` failed and the watcher showed "not running". selfguard now retries for a few
  seconds, checks the agent is loaded, and reports a clear error otherwise.
- **"Already running" for five minutes after a killed run.** A lock whose process no longer
  exists is reclaimed at once, and locks are released when selfguard is stopped by SIGTERM or
  SIGINT.

## [0.10.0] - 2026-11-16

### Added

- **GitHub Actions workflows.** Actions referenced in `.github/workflows` and composite
  `action.yml` files are checked against OSV's GitHub Actions advisories (for example the
  compromised `tj-actions/changed-files`). Action names never leave the machine: selfguard
  keeps a local index of OSV's GitHub Actions advisories (the public `modified_id.csv` list,
  refreshed every 6 hours, only changed advisories downloaded again) and matches names
  case-insensitively, as GitHub does (`azure/setup-kubectl` gets `Azure/setup-kubectl`'s
  advisories). Ranges are evaluated locally: an exact tag is confirmed, `@v4` "may be
  affected"; a bare SHA lists every advisory with its fix, a branch only those that affect the
  latest release. Warnings, without the network, for actions not
  pinned to a SHA, `pull_request_target` workflows that check out the PR head, and untrusted
  event text interpolated into `run:` scripts.
- **MCP servers of AI agents.** Servers configured for Claude Code, Claude Desktop, Cursor,
  VS Code, Windsurf, Codex and Gemini CLI (on this machine and in each repo) and launched with
  npx, bunx, pnpm/yarn dlx, uvx or pipx are checked as npm or PyPI packages; unpinned ones are
  warned about, with the version last run from the npx cache. An unpinned server is still
  checked by name (malicious advisories always apply); it lists advisories without a fix and
  those affecting the version last run. Only names and versions are kept: secrets in those
  configs are never stored or sent.
- Sources are quiet by default: a source's first check is a baseline (only malicious findings
  notify), the watcher only asks OSV when a file's references changed or a day has passed,
  an offline check is retried, and `forget` also drops the repo's CI and agent config results.
- `selfguard tools [dir]`, the `selfguard_sources` MCP tool, an Agent tools card and a sources
  section per repo in the dashboard. A malicious action or MCP server raises the same alert as
  a malicious package. `selfguard where` also finds actions and MCP servers.

## [0.9.0] - 2026-11-16

### Added

- **Python, Rust and Go projects.** selfguard now reads `uv.lock`, `poetry.lock` (with
  `pyproject.toml` for direct and dev dependencies), `Cargo.lock` and `go.mod`, and checks them
  against OSV's PyPI, crates.io and Go databases. Discovery, the shell hook, the lockfile
  watcher, other machines, alerts, the dashboard, markdown reports, `where` and the MCP tools
  handle them like JavaScript projects. Nothing from those ecosystems needs to be installed, and
  no Python, Cargo or Go tool is ever run.
- PyPI versions are compared with PEP 440 ordering and names PEP 503-normalized. Go versions are
  stored without their leading `v`, as OSV lists them. Packages carry an `ecosystem` field in
  JSON, MCP and API output (absent in records stored by earlier versions, meaning npm).
- `selfguard where <package> --ecosystem npm|PyPI|crates.io|Go`, and an `ecosystem` argument for
  the `selfguard_where` MCP tool (case-insensitive; unknown values are an error).
- Advisories without a severity label (PYSEC, GO, RUSTSEC) take it from their CVSS v3 vector or
  from an alias that has one. Copies of an advisory under several ids are collapsed even when
  only one of them lists the other, keeping the copy with a known severity.
- RustSec informational notices (unmaintained, unsound) are not reported as vulnerabilities.

### Changed

- A folder with lockfiles of several ecosystems is one project, checked through the first of:
  JavaScript, uv, Poetry, Cargo, Go, whichever subfolder you enter it from.
- Discovery skips `testdata` folders (fixtures, ignored by the go tool) and Go module caches
  wherever `GOPATH` is. A `package.json` (or `Cargo.toml`, `pyproject.toml`) below a
  lockfile of another ecosystem no longer resolves to it.
- SSH readers installed by earlier versions keep working but only list JavaScript lockfiles:
  reinstall them (`selfguard machines install <name>`) to include Python, Rust and Go.

## [0.8.2] - 2026-11-16

### Fixed

- Adding a machine over SSH when SSH is off there (for example, a Mac with Remote Login off)
  used to fall through to "install the reader by hand", and the copied script could never be
  used. selfguard now checks the SSH port first. If the machine refuses, nothing is saved or
  installed, and the dashboard and CLI say that Remote Login (SSH) is off there. They explain
  how to turn it on, or offer selfguard sharing for a Mac on the tailnet (or **Connect** when
  sharing already answers). The Add a machine dialog warns as soon as you pick such a machine,
  and **Verify** and **Sync now** give the same explanation. A machine saved over SSH whose SSH
  was turned off later is pointed to **Switch to sharing** instead of a bare "Connection refused".

## [0.8.1] - 2026-11-16

### Fixed

- After updating, a dashboard left running from the previous version could serve the new page,
  which calls endpoints the old server doesn't have ("no such endpoint", for example on
  Machines). Each dashboard now serves the page files of its own version, and `selfguard ui`
  (or selfguard.app) replaces a dashboard of an older version through its own restart, at the
  same address and with the same session.

## [0.8.0] - 2026-11-16

### Added

- selfguard sharing: add your other Macs from the dashboard without SSH. On the machine to
  watch, "Let my other machines see this one" (`selfguard share on`) starts a small read-only
  service (launchd agent, systemd user unit on Linux). It listens only on that machine's
  Tailscale addresses and answers the same reader requests as the SSH reader (`reader.ts`, a
  byte-identical TypeScript port), with the same limits and a folder scope.
- Pairing: press **Connect** and both screens show the same 6-digit code, derived from an X25519
  exchange. You approve on the other machine and choose the folder it may read. The credential
  is sealed for the requester only, stored there as a hash, bound to its Tailscale node ID (a
  mismatch revokes it), and limited by default to machines of your own Tailscale user. Requests
  are rate limited, accesses logged, and `share off` stops answering at once. **Machines that
  can see this one** lists paired machines with their last connection and **Revoke**
  (`selfguard share list | revoke <name>`).
- Machines page: **On your tailnet** lists every peer with its state (online, last seen) and
  what it can do (selfguard sharing, SSH, Tailscale SSH), probed in parallel. Each one gets the
  right next step: Connect, Turn on sharing there (with automatic retry), or Add with SSH. The
  long manual install script is now behind "Advanced". There are clear messages when Tailscale
  is missing or stopped.
- Machines gain a `transport` (`ssh` or `share`; configs without it stay `ssh`).
  `selfguard machines add <peer>` picks sharing when available (`--via share|ssh`), and
  `selfguard machines migrate <name> --via share|ssh` keeps history and folders.
  `selfguard machines peers` shows capabilities.
- MCP: `selfguard_machines_peers`. The agent guide documents the share transport.

### Security

- The restricted SSH reader now also confines git facts to its granted folder: a parent repo's
  remote URL (which may embed a token) is no longer reported for a narrower grant.

## [0.7.1] - 2026-11-15

### Added

- Update notice: once a day, selfguard asks the npm registry for its latest version, sending
  only the package name. You can turn this off with `--update-check off` or
  `SELFGUARD_NO_UPDATE_CHECK=1`. Each new version gets one notification. The dashboard shows a
  banner with the release notes, the npm provenance status and the safe command to copy
  (`npm i -g selfguard@<version> --ignore-scripts`). `selfguard status` mentions it too.
  selfguard never installs anything by itself.
- After an update, the dashboard notices that the code on disk is newer and offers **Restart
  dashboard**: it restarts on the same address and the page reloads.
- `selfguard update`: check now and show how to update.

## [0.7.0] - 2026-11-15

### Added

- Dismiss a repo: `selfguard dismiss [dir]`, **Dismiss** on a repo's page in the dashboard, or
  `selfguard_dismiss` over MCP. The repo stays tracked but is treated as inactive (no reminders,
  alerts only for malicious packages) until any of its checkouts has git activity again; then it
  turns back on by itself. `selfguard undismiss` and `dismiss --list`, a **Dismissed** filter on
  Repos, and `dismissedAt` on repos in `status --json`.
- Find my projects: `selfguard discover --everywhere`, **Find my projects** on the dashboard's
  Folders page, and a new first question in `selfguard setup`. It searches the whole home folder
  read-only and skips:
  - dependencies, build output and caches (anywhere);
  - hidden, system and media folders;
  - cloud drives, other disks and symlinks;
  - whatever a repo's own `.gitignore` marks as disposable;
  - zones that burn through their budget without a project.

  Worktrees that tools keep in hidden folders (`~/.t3/worktrees`, `.worktrees`) are found from
  their repo's `.git/worktrees`. Samples inside repos (`examples/`, `fixtures/`…) and copies
  (`evidence/`, `backups/`…) are marked and don't decide anything. Results come as a handful of
  places to approve, with folders that have active repos pre-selected; unchecked ones are
  excluded.
- Automatic discovery: once a week, while `schedule on` is active, selfguard runs the same
  search and starts watching new places with active repos, with a notification and an Activity
  entry ("Now watching …"). Folders you remove are never added back. On macOS, the background
  pass only enters Desktop, Documents and Downloads once a watched folder lives there, so no
  privacy prompts appear out of nowhere. Turn it off with `selfguard settings --auto-discover off`
  or in Settings.

## [0.6.0] - 2026-11-15

### Added

- Other machines: `selfguard machines add <host>` watches repos on dev servers over SSH. By
  default it uses a dedicated key that the machine accepts only for a small read-only reader
  (`authorized_keys` `restrict,command=…`, pinned to this Mac's tailnet address). The reader is
  limited to one folder, so even a leaked key can't open a shell or read anything but
  lockfiles. It is installed once with your SSH access, or by hand
  (`selfguard machines setup`). `--mode ssh` uses your own access instead. Lockfiles are
  scanned locally, and only changed ones are transferred. See the security model.
- `selfguard machines` (list, peers, test, add, setup, install, verify, roots, sync, remove), and
  a 15-minute background check of other machines while `schedule on` is active.
- Dashboard: **Machines** page (add from your tailnet, browse remote folders, sync, status) and a
  machine filter on Repos. Repos, alerts, reminders and markdown name the machine.
- MCP: `selfguard_machines` and `selfguard_machines_sync`; repos and projects carry `machine`.

## [0.5.0] - 2026-11-15

### Added

- Dashboard: repos are grouped by folder automatically (the first folder under each watched
  folder), with collapsible groups and a **Flat** view. The API returns `folder` per repo group.
- Dashboard: **Copy markdown** and **Preview** on a repo's page copy its vulnerabilities as
  markdown: serious packages first, the fixed version, bump vs override,
  and how to refresh the lockfile with install scripts disabled. Advisory text is cleaned and
  marked as data.
- `selfguard report <dir> --markdown` (`-m`) prints the same markdown.

## [0.4.0] - 2026-11-15

### Added

- Redesigned dashboard with a sidebar and six pages: Overview (with "Fix first": serious
  packages ranked by how many repos they affect), Repos, Packages (vulnerable packages across
  all repos, per-version fixes), Activity, Folders and Settings.
- Manage watched folders from the dashboard: folder browser to add one, depth stepper, remove,
  look for new projects, include excluded paths again.
- Turn background watching and selfguard.app on or off from the dashboard's Settings.

## [0.3.0] - 2026-11-15

### Added

- `selfguard app install | uninstall | status` (macOS): a launcher app in `~/Applications` to
  open the dashboard from Spotlight, Launchpad or the Dock. Generated locally, so it needs no
  Apple signature. Offered by `setup`, refreshed by `schedule on`.

## [0.2.1] - 2026-11-15

### Fixed

- A sync no longer announces new worktrees or clones of a known repo as new findings. Other
  checkouts scanned in the same run now count with what they already had.

## [0.2.0] - 2026-11-15

### Added

- `selfguard ui`: a local dashboard in the browser with the repos that need attention, fixes per
  package and branch, an activity feed and alert settings. Served on 127.0.0.1 with a
  per-session token and a strict CSP; no dependencies.
- Daily reminder (configurable: `selfguard settings --remind daily|weekly|off`) of serious open
  issues in active repos: malicious packages, critical vulnerabilities outside dev dependencies
  and high ones in direct dependencies. `selfguard remind` sends it on demand.
- "✓ fixed" notifications when a scan on the same branch no longer has a vulnerable package.
- Lockfile watcher (launchd `dev.selfguard.watch`, installed by `schedule on`): `git pull`,
  installs and merges are checked within seconds, without a terminal. New `selfguard check`.
- Active checkouts: only checkouts with git activity in the last 30 days alert
  (`--active-days`); others are listed but quiet, except for malicious packages.
  `status` hides inactive repos and checkouts unless `--all`.
- Activity log (`~/.selfguard/events.jsonl`).
- MCP tools `selfguard_attention` and `selfguard_check`.

### Changed

- New findings are no longer announced again when you switch branches back and forth, or when a
  new worktree or clone has the same findings as another checkout of the repo.
- Repo-level counts in `status` (and `--json`) cover active checkouts.

### Fixed

- Worktrees whose main repository was deleted are shown as "(orphaned worktree)" instead of
  being grouped under a bogus "worktrees" repo.

## [0.1.0] - 2026-11-14

First release.

### Added

- Lockfile scanning against OSV.dev (GitHub advisories, CVEs, OpenSSF malicious packages) with
  one upgrade target per vulnerable package.
- Lockfile support: npm (`package-lock.json` v1–v3, `npm-shrinkwrap.json`), pnpm
  (`pnpm-lock.yaml` v5, v6, v9), yarn (classic v1 and berry v2+), bun (`bun.lock`).
- zsh hook that registers projects on `cd` and re-scans in the background when the lockfile
  changes.
- `setup` wizard to choose code folders, and bounded recursive discovery in those folders.
- `sync` to re-check every project, discover new clones and prune removed folders.
- Grouping of git worktrees and clones of the same repository in `status`.
- macOS notifications naming the repo and the fix, and a persistent dialog for malicious
  packages.
- Scheduled background sync via launchd (`schedule on|off|status`).
- `where`, `vuln`, `report`, `roots`, `discover`, `forget` and `unexclude` commands.
- MCP server (`selfguard mcp`), `--json` output on every command, and `selfguard guide` for
  AI agents.
- Releases with npm Trusted Publishing, provenance and staged publishing.

[Unreleased]: https://github.com/josseed/selfguard/compare/v0.22.0...HEAD
[0.22.0]: https://github.com/josseed/selfguard/compare/v0.21.1...v0.22.0
[0.21.1]: https://github.com/josseed/selfguard/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/josseed/selfguard/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/josseed/selfguard/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/josseed/selfguard/compare/v0.19.1...v0.20.0
[0.19.1]: https://github.com/josseed/selfguard/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/josseed/selfguard/compare/v0.18.2...v0.19.0
[0.18.2]: https://github.com/josseed/selfguard/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/josseed/selfguard/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/josseed/selfguard/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/josseed/selfguard/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/josseed/selfguard/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/josseed/selfguard/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/josseed/selfguard/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/josseed/selfguard/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/josseed/selfguard/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/josseed/selfguard/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/josseed/selfguard/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/josseed/selfguard/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/josseed/selfguard/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/josseed/selfguard/compare/v0.8.2...v0.9.0
[0.8.2]: https://github.com/josseed/selfguard/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/josseed/selfguard/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/josseed/selfguard/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/josseed/selfguard/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/josseed/selfguard/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/josseed/selfguard/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/josseed/selfguard/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/josseed/selfguard/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/josseed/selfguard/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/josseed/selfguard/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/josseed/selfguard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/josseed/selfguard/releases/tag/v0.1.0
