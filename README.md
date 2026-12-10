# Recast

Recast drives evidence-led software replacement and targeted analysis starting from an existing `Target` rather than clean source code. One Rust binary owns workspace state, workflow transitions, triage, archive inspection (`.jar`/`.class`, `.asar`), `Claim` gates, `Parity Check` execution, and host hook dispatch. Python bridges in `bridges/` and external CLI tools handle Ghidra, Frida, `rea`, `ilspycmd`, `cfr`, `pycdc`, UI tree inspection, Playwright CDP, mitmproxy, and `tshark` packet inspection.

To run a migration, read [docs/USAGE.md](docs/USAGE.md). The rest of this README covers building, installing, and testing Recast.

## License

Recast is licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Build the CLI

Recast requires Rust 1.75+ and Python 3.11+. Build the `recast` binary from the repository root and add it to your `PATH`.

```powershell
cargo build --release --manifest-path cli/Cargo.toml
```

On Windows with self-contained linking, set `$env:RUSTFLAGS = "-C link-self-contained=yes"` before building if your toolchain does not provide a system `link.exe`. Copy or symlink `cli/target/release/recast` to a directory on your `PATH`, then verify it runs.

```powershell
recast --version
```

## Check tools and set up bridges

Run `recast doctor` for your `Profile` or `Subprofile` to check required external tools, then run `recast setup` to create `~/.recast/venv`, install `recast-bridges`, and save local tool paths in `~/.recast/config.json`.

```powershell
recast doctor --profile desktop:native --json
recast doctor --profile desktop:dotnet --json
recast doctor --profile desktop:java --json
recast doctor --profile desktop:electron --json
recast doctor --profile desktop:pyinstaller --json
recast doctor --profile web --json
recast doctor --profile web:stack --json
recast setup --profile all --dry-run
recast setup --profile all --install-lucy
recast setup --profile desktop:java --cfr-jar C:\tools\cfr-0.152.jar --lucy-dir C:\work\lucy
recast setup --profile all
```

`recast doctor` requires Lucy across every `Profile`/`Subprofile` for Builder's Tier 2 skills and `look-compare`. Pass `--install-lucy` to clone Lucy into `~/.recast/lucy` and wire detected host plugins (`Antigravity`, `OpenCode`, `Codex`; in Claude Code run `/plugin marketplace add adnancrnovrsanin/lucy` and `/plugin install lucy@lucy`), or pass `--lucy-dir <path>` to point at an existing checkout. Pass `--ghidra-dir <path>`, `--jdk-home <path>`, and `--cfr-jar <path>` to `recast setup` when Ghidra, JDK, or `cfr.jar` live outside standard paths. Pass `--yes-pkg-mgr` only when you want `recast setup` to invoke `winget`, `brew`, `npm`, or clone missing Lucy automatically. For `desktop:native`, `Recon` queries PyGhidra when available and falls back to `rea` on `PATH` without `npx` auto-download when Ghidra is absent.

## Subprofiles and shared tools

Recast `Recon` triages PE/CLR, ELF, Mach-O, `.jar`/`.class`, `.asar`, PyInstaller bundles, macOS `.app` bundles, and web URLs, auto-binding generic `project.subprofile` settings while keeping explicit `--subprofile` flags intact.

| `Subprofile` | Runtime actions | Notes |
|--------------|-----------------|-------|
| `desktop:native` | `frida_runner`, `rea_analyze`, `rea_providers` | Plus `recast ghidra`; `rea` runs via `PATH` only |
| `desktop:dotnet` | `ilspy_list_types`, `ilspy_decompile`, `ilspy_il` | Backed by `ilspycmd` |
| `desktop:java` | `jar_list`, `jar_manifest`, `jar_extract`, `cfr_decompile` | Pure-Rust JAR inspection plus `cfr` or `--cfr-jar` |
| `desktop:electron` | `asar_list`, `asar_read`, `asar_extract`, `electron_cdp` | Pure-Rust ASAR inspection plus Electron CDP |
| `desktop:pyinstaller` | `pyinstaller_list`, `pyinstaller_extract`, `pyinstaller_inspect_pyc` | Python CArchive/PYZ bridge with `pycdc` or `dis` fallback |
| `web` | `web_cdp`, `web_proxy_parse_har`, `web_proxy_record`, `har_record`, `har_to_exchanges`, `rea_har_inspect` | Playwright CDP, headed HAR recording, and mitmproxy HAR captures |
| `web:static`, `web:source`, `web:proxy` | `source_inventory`, `source_read`, `api_contract_inspect` | Per-`Component` analysis of a web `Target`'s source |
| `web:node` | the three above plus `package_inventory`, `rea_js_analyze`, `rea_endpoints_compare` | Needs `rea` 7.0.0 or newer |
| `web:python`, `web:jvm`, `web:dotnet`, `web:native` | the three above plus `python_inventory` or `build_inventory` | Source reads; image decompilation arrives in a later phase |
| `web:datastore` | the three above plus `schema_from_declarative`, `sqlite_schema`, `schema_dump`, `seed_export` | Prisma, Rails, Flyway, SQLite files, and live Postgres or MySQL dumps |

Shared actions across `Subprofiles`:

- `ui_tree` (`ui_tree_snapshot`, `ui_tree_screenshot`, `ui_tree_interact`) across all five `desktop:*` `Subprofiles`.
- `tshark` (`tshark_inspect`, `tshark_follow_stream`, `tshark_capture`) across all five `desktop:*` `Subprofiles` and `web`.

Pure-text sample fixtures for local checks live under [fixtures/stage2_samples/](fixtures/stage2_samples/) with zero committed binaries.

## Web Targets with source

For a web `Target` with source directories or Docker Compose files, `recast init` accepts `--source-dir` (repeatable), `--compose-file` (repeatable), and `--compose-env-file`, and `--target` becomes optional. The commands below cover discovery, running the `Target`, recording its behavior, and checking the `Candidate`. Each takes `--workspace <PATH>` and `--json`.

| Command | Purpose |
|---------|---------|
| `recast component discover\|list\|show\|set\|acquire` | Find `Components` (Compose services and source app roots), adjust role or `Subprofile`, and record a hashed source inventory as `Evidence` |
| `recast doctor --components` | Check the tools the discovered `Components` need; `--profile web:stack` and `--profile all` require Docker and Compose 2.24.4 or newer |
| `recast stack set\|up\|reset\|down\|status\|logs\|seed` | Configure and run the managed `Target` and `Candidate` `Stacks` (Compose or `command`) |
| `recast stack snapshot\|restore` | Capture and load datastore Snapshots under `.recast/cache/snapshots/` |
| `recast db schema\|schema-diff\|check-add\|seed-export` | Dump and compare the neutral schema, add schema `Parity Checks`, and export `seed.json` |
| `recast http record\|import-har\|probe\|replay\|check-add` | Record a session, import a HAR into redacted `Exchanges`, probe volatility, replay, and add HTTP `Parity Checks` |

Replay secrets come from `RECAST_SECRET_<NAME>` or `.recast/secrets.local.env`. `RECAST_CONFIRM_TARGET_EXEC=1` works like `--confirm-target-exec`. In `clean-room`, `recast slice build` rejects a `spec.md` that names a source directory or an acquired source file path. See [docs/USAGE.md](docs/USAGE.md#web-apps-with-source) for the workflow and the data warnings.

Pure-text fixtures for these commands live under [fixtures/stage3_samples/](fixtures/stage3_samples/).

## Install in your AI host

Recast ships Stage 1 and Stage 2 manifests, hooks, and skills for four hosts. All four load [skills/recast/SKILL.md](skills/recast/SKILL.md) and [skills/recast-study/SKILL.md](skills/recast-study/SKILL.md), and route lifecycle hooks through the `recast` binary.

### Claude Code

Register the local marketplace from this checkout using [.claude-plugin/marketplace.json](.claude-plugin/marketplace.json) and [.claude-plugin/plugin.json](.claude-plugin/plugin.json). Claude Code loads [hooks/hooks.json](hooks/hooks.json), which calls `recast hook session-start --host claude` and `recast hook stop --host claude`.

```text
/plugin marketplace add /path/to/recast
/plugin install recast@recast-marketplace
```

### Codex

Point Codex at the repository's [.agents/plugins/marketplace.json](.agents/plugins/marketplace.json) and [.codex-plugin/plugin.json](.codex-plugin/plugin.json). Codex reads `./skills/` and [hooks/codex-hooks.json](hooks/codex-hooks.json), which calls `recast hook session-start --host codex` and `recast hook stop --host codex`.

### OpenCode

Install or reference [.opencode-plugin](.opencode-plugin/package.json) in your OpenCode configuration and link `skills/` into your skills directory. The `recast-opencode-plugin` ES module registers `experimental.chat.system.transform` and injects `recast hook session-start --host opencode` into system context. OpenCode has no Stop hook, so the `recast` skill runs `recast status --json` explicitly before advancing phases or ending a turn.

### Antigravity

Point Antigravity CLI at this repository root. It reads [plugin.json](plugin.json), [hooks.json](hooks.json), and `skills/`. The hooks dispatch `recast hook session-start --host antigravity` and `recast hook stop --host antigravity`.

## Configure UI Parity Checks (Lucy `look-compare`)

For workspaces with UI `Slices`, register Lucy's `look-compare` command as `ui_check_cmd` (default timeout `120`s so the Judge reports its own `90`s timeout before Recast kills it) and attach `--kind ui` checks to each UI `Slice`:

```powershell
recast project ui-check --lucy
recast slice check-add <slice-id> --id chk-ui --kind ui `
  --baseline-image .recast/vault/baseline.png `
  --candidate-image candidate/out/screen.png `
  --rubric .recast/slices/<slice-id>/rubric.json `
  --viewport 1280x800 -- node candidate/capture.mjs
```

`--lucy` resolves `<lucy-checkout>/skills/look/scripts/look-compare.mjs` from `~/.recast/config.json`, `RECAST_LUCY_DIR`, `~/.recast/lucy`, or installed host plugins; append `-- --judge <host> ...` for non-default Judge flags. The optional trailing `-- <capture-command...>` runs automatically before `ui_check_cmd` on every `recast slice check` so stale Candidate screenshots are never judged. See Lucy's `skills/look/references/compare.md` for Rubric schema and Judge flags (`--judge`, `--model`, `--agy`).

## Pilot quickstart

Both Stage 1 pilot targets live outside the `recast` git repository. Each `fetch_target.py` script rejects any `--dest` equal to or inside the `recast` repository with exit code `2`.

1. **PuTTYgen `0.83`, `desktop:native`, `clean-room`.** Fetch the SHA-256 verified binary and follow [pilots/puttygen/PLAYBOOK.md](pilots/puttygen/PLAYBOOK.md).

```powershell
python pilots/puttygen/fetch_target.py --dest C:\work\targets\puttygen-0.83
```

2. **OWASP Juice Shop `v17.1.1`, `web`, `legacy-port`.** Clone the pinned tag and follow [pilots/juice-shop/PLAYBOOK.md](pilots/juice-shop/PLAYBOOK.md).

```powershell
python pilots/juice-shop/fetch_target.py --dest C:\work\targets\juice-shop-v17.1.1
```

## Run the test suite

Run the Rust CLI tests, Clippy lints, Python bridge tests, and OpenCode shim tests from the repository root. On Windows toolchains lacking `libgcc_eh.a`, set `$env:RUSTFLAGS = "-C link-self-contained=yes"` first.

```powershell
cargo test --manifest-path cli/Cargo.toml
cargo clippy --manifest-path cli/Cargo.toml --all-targets -- -D warnings
$env:PYTHONPATH = "bridges"; python -m pytest -p no:cacheprovider bridges/tests -v
node --test .opencode-plugin/index.test.mjs
```

## Documentation

- [docs/USAGE.md](docs/USAGE.md): how to run a migration or a study from your AI host, what `/recast` asks, and where you approve.
- [CONTEXT.md](CONTEXT.md): canonical domain vocabulary shared across the CLI, schemas, hooks, and skills.
- [docs/specs/recast-stage1.md](docs/specs/recast-stage1.md): as-built Stage 1 architecture, schemas, CLI commands, and gate rules.
- [docs/specs/recast-stage2.md](docs/specs/recast-stage2.md): as-built Stage 2 desktop adapters, triage priority, shared `ui_tree`/`tshark`/`rea` modules, and subprofile-scoped `doctor`/`setup`.
- [docs/specs/recast-stage3.md](docs/specs/recast-stage3.md): Stage 3 specification (Phase A as built: web `Targets`, `Components`, `docker_io`, managed `Stacks`/`Snapshots`, datastore schema/seed checks, HTTP `Exchanges`; Phases B & C planned).
- [docs/adr/](docs/adr/): accepted architecture decision records (`0001` single-authority Rust hooks, `0002` loopback PyGhidra daemon, `0003` file-based `ui_check_cmd` contract, `0005` Exchange-based HTTP `Parity Checks`, `0006` `web:*` `Subprofiles`, `0007` managed `Stacks` and Snapshots).
- [docs/pilot-stage1-report.md](docs/pilot-stage1-report.md): Phase 1B pilot execution report for PuTTYgen and OWASP Juice Shop.
