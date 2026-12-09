# Using Recast

Recast rebuilds an existing app (a Windows `.exe`, a .NET or Java app, an Electron or PyInstaller bundle, or a web app) in a stack you choose. Your AI host does the analysis and the coding. Recast keeps the record: what the original does, what you decided to keep, change, or drop, and which checks prove the new app behaves the same.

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

You do not need every analysis tool up front. On the first run, `/recast` detects the app type, runs `recast doctor` for it, and offers `recast setup` for anything missing. Required tools per type:

| App type | Required | Optional |
|----------|----------|----------|
| Native `.exe` / ELF / Mach-O (`desktop:native`) | Python, Lucy, `diec` | Ghidra + JDK (much deeper analysis), `rea`, `tshark` |
| .NET (`desktop:dotnet`) | Python, Lucy, `ilspycmd` | `dotnet`, `tshark` |
| Java (`desktop:java`) | Python, Lucy, JDK, `cfr` | `tshark` |
| Electron (`desktop:electron`) | Python, Lucy | Node, Playwright, `tshark` |
| PyInstaller (`desktop:pyinstaller`) | Python, Lucy | `pycdc`, `tshark` |
| Web app (`web`) | Python, Lucy, Node, npm | Playwright, `mitmdump`, `tshark` |

## Start a migration

Make an empty folder outside the `recast` repository, open your AI host there, and run `/recast`. It asks six questions in one message:

1. **Target.** Path to the app file or folder, or the web app URL.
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

## Come back later

Open the same folder and run `/recast` again. The session hook shows where the migration stopped, and the agent picks up from `.recast/` and `.recast/brief.md`. `recast status` shows the same state in a terminal.

## Only analyse, don't rebuild

Run `/recast-study` instead. It investigates one module, binary, or endpoint, stores the evidence, and writes findings without starting the `Slice` loop.

## When something goes wrong

- Exit code `1` from a check means the replacement differs from the original. The agent routes that on its own.
- Exit code `2` means a tool, timeout, or trust problem, such as a missing tool or the original running without your confirmation. Run `recast doctor --profile <type> --json` to see what is missing.
- `recast recon --triage-only` shows how Recast classifies your app without changing anything. If it fails, the app type is not supported yet, or the path points at the wrong file.
- Decompilations and captures stay in `.recast/vault/`. Keep migration folders and third-party binaries out of the `recast` repository.
