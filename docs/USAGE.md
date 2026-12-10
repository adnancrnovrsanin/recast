# Using Recast

Recast rebuilds an existing app (a Windows `.exe`, a .NET or Java app, an Electron or PyInstaller bundle, or a web app) in a stack you choose. Your AI host does the analysis and the coding. Recast keeps the record: what the original does, what you decided to keep, change, or drop, and which checks prove the new app behaves the same.

Use Recast only on software you are entitled to inspect. Recast does not enforce this.

The work runs in `Slices`, one feature at a time. Every `Slice` ends with a `Parity Check` that runs against the original and the replacement. Recast stops at a few points to ask you, and nothing moves past those points without your approval.

## Set up once per machine

1. Build the CLI and put `recast` on your `PATH` (see [README](../README.md#build-the-cli)). Check it with `recast --version`.
2. Install the plugin in your AI host. In Claude Code:

   ```text
   /plugin marketplace add /path/to/recast
   /plugin install recast@recast-marketplace
   ```

   Codex, OpenCode, and Antigravity are covered in the [README](../README.md#install-in-your-ai-host).
3. Install Lucy, which the Builder needs for its coding discipline and visual checks: `recast setup --profile all --install-lucy`. In Claude Code, also run `/plugin marketplace add adnancrnovrsanin/lucy` and `/plugin install lucy@lucy`.

You do not need every analysis tool up front. On the first run, `/recast` (and `/recast-study`) detects the app type, runs `recast doctor` for it, and treats **every** missing dependency for that app type (including `ghidra`, `rea`, `pycdc`, `playwright`, `mitmdump`, `tshark`, etc.) as needed — insisting on installing or configuring it via `recast setup` before continuing, unless you explicitly tell it to proceed without a tool. Tools checked per type:

| App type | Required | Optional |
|----------|----------|----------|
| Native `.exe` / ELF / Mach-O (`desktop:native`) | Python, Lucy, `diec` | Ghidra + JDK (much deeper analysis), `rea`, `tshark` |
| .NET (`desktop:dotnet`) | Python, Lucy, `ilspycmd` | `dotnet`, `tshark` |
| Java (`desktop:java`) | Python, Lucy, JDK, `cfr` | `tshark` |
| Electron (`desktop:electron`) | Python, Lucy | Node, Playwright, `tshark` |
| PyInstaller (`desktop:pyinstaller`) | Python, Lucy | `pycdc`, `tshark` |
| Web app (`web`) | Python, Lucy, Node, npm | Playwright, `mitmdump`, `tshark` |
| Web app with source or Compose files (`web:*` per `Component`) | Python, Lucy, Node, npm, Docker with Compose 2.24.4 or newer (for a managed `Stack`), `rea` 7.0.0 or newer (Node `Components`) | Playwright (headed recording), `psql` or `mysql` (host database access), `mitmdump`, `tshark` |

## Start a migration

Make an empty folder outside the `recast` repository, open your AI host there, and run `/recast`. It asks six questions in one message:

1. **Target.** Path to the app file or folder, or the web app URL. For a web app, `/recast` also asks which of these you have: the running URL, source folders, a Docker Compose file. See [Web apps with source](#web-apps-with-source).
2. **Isolation Mode.** Both modes decompile and trace the original. They differ in what the Builder may read.
   - `clean-room`: the Builder sees only a technology-neutral spec and test fixtures. Pick this when the new app must stay independent of the original's code, for licensing or to get a clean architecture.
   - `legacy-port`: the Builder may also read the raw decompilation. Pick this when you own the original or want the closest possible port.
3. **Trust Level.** Whether Recast may run the original app: `prompt` asks you each time, `trusted` runs it freely, `sandbox-only` never runs it and sticks to static analysis.
4. **Replacement stack.** For example "Tauri + React" or "ASP.NET Core + Postgres". You can also answer "propose after triage".
5. **Replacement codebase.** Where the new code goes. Defaults to `./candidate`.
6. **Goals.** Optional. What to improve, what to leave out, and constraints such as platforms, accessibility, or performance.

Answers land in `.recast/brief.md`. Edit that file any time; the next step reads it again.

## What happens next, and where you step in

| Step | What the agent does | What you do |
|------|---------------------|-------------|
| Triage and survey | Detects the app type, checks tools, maps features, and cuts the work into `Slices` | Approve tool installs if asked |
| **Pause: after Recon** | Shows `.recast/recon.md`, the `Slice` list, and a proposed stack if you asked for one | Review the plan, ask for changes, then approve |
| Study | Analyses one `Slice` and records each behavior as a `Claim` with `Evidence` | Confirm before the original runs (under `prompt`) |
| **Decide** | Proposes keep / improve / drop for every behavior, based on your Goals | Confirm or edit the table |
| Build | Writes the code with tests in your stack | Nothing |
| Check | Runs the `Parity Checks`; on failure, sends the `Slice` back to Build or Study | Nothing, unless it fails four times in a row (**Escalation** pause) |
| **Pause: milestones** | Stops after the first verified `Slice` and at each group boundary | Look at the result in the replacement codebase, then approve |

## Web apps with source

If you have the source folders or a Compose file, Recast studies each part of the app separately and checks the replacement by replaying recorded HTTP requests. Tell `/recast` what you have, and it runs `recast init` with the matching flags:

| You have | `init` flags |
|----------|--------------|
| The URL, source, and a Compose file | `--target http://127.0.0.1:3000 --source-dir D:\code\shop --compose-file D:\code\shop\compose.yaml` |
| The URL and source, no Compose file | `--target http://127.0.0.1:5173 --source-dir D:\code\shop-web --source-dir D:\code\shop-api`, then `recast stack set target --kind command ...` with the command that starts the app |

Any source flag implies `--kind web`. When you supply your own source, `/recast` recommends `legacy-port`, so the Builder may read it, and you can still pick `clean-room`. In `clean-room`, the Builder never reads your source folders, and `recast slice build` rejects a spec that names one of them or one of their files.

Running Compose projects, image archives, and public-URL-only analysis are not available yet.

**Prerequisites.** Docker with Compose 2.24.4 or newer for a managed Compose `Stack` (`recast doctor --profile web:stack` checks it, and `--profile all` now requires it). A headed Chromium through Playwright for `recast http record`. `rea` 7.0.0 or newer for Node `Components`. `recast doctor --components` lists what your `Components` need.

**What you do.**

1. **Review the generated `Stack`.** Recast never runs your own deployment for testing. `recast stack set target` writes `.recast/stacks/target/override.yaml` on top of your Compose files: it removes fixed container names, moves published ports to free loopback ports, swaps data bind mounts for named volumes, and refuses `external: true` volumes and networks. Read the file, the port map, and the list of external dependencies (environment names that point outside the `Stack`). Each external dependency needs your explicit `--ack-external NAME` before the first `stack up`. A seed command, if the app needs data, is set with `--seed-component <service> --seed-cmd <arg> ...`, repeating `--seed-cmd` once per argument.
2. **Confirm starting the original.** `recast stack up target`, `http record`, `http probe`, and replays against the original run its code. Under `prompt`, confirm each, or set `RECAST_CONFIRM_TARGET_EXEC=1` for the session. Under `sandbox-only` they are refused. `recast http replay --base-url` needs the same confirmation as `--side target`, and `--allow-mutating`, which sends `POST`, `PUT`, and `DELETE` to a `Stack` Recast did not create, also needs the `trusted` Trust Level. `recast stack status` and `recast stack down` never ask.
3. **Record a session.** `recast http record --side target` opens a browser on the original. Use the app the way a user would, covering the features you want kept, then close the window. Recast imports the recording into redacted requests and responses under `.recast/exchanges/`. For non-browser clients, `--mode proxy --duration-secs 300` starts one reverse proxy per origin for that long and prints the ports to point your client at.
4. **Supply replay credentials.** Logins that were recorded are replayed from `RECAST_SECRET_<NAME>` environment variables or from `.recast/secrets.local.env`. The import report names each secret it needs. The Builder never reads that file.
5. **Approve the plan.** After Recon, `.recast/recon.md` lists the `Components`, how they connect, which endpoints no recording exercised, and source files that look sensitive. Record more sessions for missing endpoints during Study.

**Data warning.** Raw HAR recordings in `.recast/vault/` are unredacted and hold real tokens. Snapshots in `.recast/cache/snapshots/` can hold personal data. Both stay local: `init` writes a `.recast/.gitignore` for `vault/`, `cache/`, and `secrets.local.env`, and you should not share those folders. A Snapshot taken from a `Stack` that Recast did not create needs `--consent-data`. Fixtures, reports, and seed files are redacted, and Recast does not print environment values or database connection strings.

**Known limits in this release.** Host-connection Postgres and MySQL Snapshots are not supported for `command` `Stacks` (use `--reset recreate`), and a SQLite datastore on the replacement needs a Compose `Stack`. `recast db seed-export --where` accepts only simple conditions on the entity's own columns. `recast component acquire --include-env-values` is not available.

## Come back later

Open the same folder and run `/recast` again. The session hook shows where the migration stopped, and the agent picks up from `.recast/` and `.recast/brief.md`. `recast status` shows the same state in a terminal.

## Only analyse, don't rebuild

Run `/recast-study` instead. It investigates one module, binary, or endpoint, stores the evidence, and writes findings without starting the `Slice` loop.

## When something goes wrong

- Exit code `1` from a check means the replacement differs from the original. The agent routes that on its own.
- Exit code `2` means a tool, timeout, or trust problem, such as a missing tool or the original running without your confirmation. Run `recast doctor --profile <type> --json` to see what is missing.
- `recast recon --triage-only` shows how Recast classifies your app without changing anything. If it fails, the app type is not supported yet, or the path points at the wrong file.
- Decompilations and captures stay in `.recast/vault/`. Keep migration folders and third-party binaries out of the `recast` repository.
