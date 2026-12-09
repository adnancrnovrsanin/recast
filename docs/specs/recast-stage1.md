# Recast Stage 1 specification (as built)

Date: 2026-12-08 (reconciled 2026-12-09 with `f4cc763`)
Status: implemented (merged on `master`)

## Problem statement

AI coding workflows assume a project starts from a blank repository or clean source code. When a developer starts from existing software, whether migrating a legacy application to a new stack or building a replacement for an existing product, agents fail in two predictable ways. They guess business rules, edge cases, and proprietary algorithms without proof, or they try to reverse engineer the entire program up front and flood the context window.

Existing tools cover only half the problem. Evidence wrappers like `morluto/rea` extract binary facts without iterative orchestration, parity gates, or regression locking. Broad reverse-engineering MCP bundles like `storytold/craft-anything` push hundreds of tool schemas into every session and duplicate the coding discipline Lucy already provides.

## Solution

Recast is a standalone multi-host plugin (Claude Code, Codex, OpenCode, and Antigravity CLI) backed by a cross-platform Rust CLI (Windows and macOS) and isolated Python tool bridges. On migrations and reverse-engineering projects, Recast owns the outer iterative loop while its Builder subagent uses Lucy's Tier 2 coding skills (`tdd`, `craft`, `look`, `diagnose`, `inspect`, `verify`) for writing target code. On ordinary Lucy projects that need a one-off investigation of a single module or binary, Lucy stays in charge and calls `/recast-study` once without activating Recast's migration loop.

Stage 1 delivers the Rust core (`cli/`), versioned local workspace schemas, milestone and escalation gates, four-host manifests and hooks, semi-automatic environment setup, the `CommandRunner`, `ProfileAdapter`, `HostDialect`, and `ui_check_cmd` seams, the `desktop:native` and `web` adapters (`bridges/`), deterministic fixtures (`fixtures/`), and external pilot playbooks plus Phase 1B validation (`pilots/`, [docs/pilot-stage1-report.md](../pilot-stage1-report.md)).

## Architecture

Recast uses a single-authority Rust core paired with thin four-host plugin adapters and process-isolated Python tool bridges (see [ADR-0001](../adr/0001-rust-single-authority-hooks.md)). State invariants, schema checks, gate rules, and host hook translations live behind Rust module interfaces so ledger logic is never duplicated in JavaScript or Python.

### Deep modules and seams

- **`state_store` (`cli/src/state_store/`)**: Owns all workspace persistence under `.recast/`. Exposes typed loads and atomic transactional mutations (`load_project`, `load_ledger`, `load_slice`, `load_all_slices`, `load_state`, `load_recon`, `load_study`, `load_all_studies`, `save_study`, `ingest_vault_bytes`, `validate_vault_path`, `mutate_atomically`). Hides cross-platform exclusive file locking (`std::fs::File::lock` on `.recast/.lock`), temp-file atomic rename (`NamedTempFile::new_in` + `sync_all` + `persist`), `schema_version` validation, path-traversal guards, and deterministic generation of readable Markdown views (`recon.md`, `ledger.md`).
- **`workflow_engine` (`cli/src/workflow_engine/`)**: Pure state machine with zero filesystem or subprocess I/O. Exposes `start_recon`, `complete_recon`, `advance_slice`, `record_decision`, `add_slice_check`, `add_claim`, `prove_claim`, `waive_claim`, `refute_claim`, `record_check_result`, `route_slice`, `reopen_slice`, and `resolve_pause`. Enforces every Slice transition, `parity` Claim gates, `checks_locked` protection, the transitive refutation cascade, Milestone triggers, and the consecutive-failure escalation threshold (`> 3`).
- **`spec_linter` (`cli/src/spec_linter/`)**: Stateless validator invoked before `decide -> build` when Isolation Mode is `clean-room`. Accepts specification Markdown and Vault path configuration and returns structured `LintViolation` records covering `.recast/vault/` and `.recast\vault\` references, common decompiler symbol prefixes (`FUN_`, `DAT_`, `sub_`, `LAB_` + 4+ hex digits), Ghidra/Hex-Rays decompiler markers, and raw disassembly dumps.
- **`trust_guard` (`cli/src/trust_guard/`)**: Single authorization gate consulted before dynamic Target execution (`frida_runner`, live `ui_tree` `snapshot`/`screenshot`/`interact`, `web_cdp`, live `web_proxy` `record`, `baseline_command`). Accepts Target Trust Level, confirmation (`None`, `InteractiveApproved`, `ExplicitFlag`), and action metadata, returning allow or `RecastError::TrustDenied` (exit `2`).
- **`check_runner` (`cli/src/check_runner/`)**: Executes a Slice's declared `Parity Check` list and optional `ui_check_cmd` across the **`CommandRunner` seam** (`OsCommandRunner` in production, fakes in unit tests). On Windows, `OsCommandRunner` resolves `.cmd`/`.bat` shims via `cmd /C` and attaches spawned children to a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `TerminateJobObject`, `taskkill /F /T` fallback); on Unix, it uses `process_group(0)` and `SIGKILL` to `-pid`. Bounded pipe drains prevent hung grandchildren from blocking timeout returns. `check_runner` executes an optional Candidate capture `command` on `CheckKind::Ui` checks before invoking `ui_check_cmd` (halting with exit `2` if capture fails), handles `ui_check_cmd` request serialization, stdout JSON parsing, exit code mapping (`0`/`1`/`2`, with `2` taking precedence over `1`), and failure routing (`analyst` on `baseline_command` drift against `baseline.golden`, `builder` otherwise).
- **`profile_registry` and `bridge_host` (`cli/src/profile_registry/`, `cli/src/bridge_host/`)**: Profiles plug in at the **`ProfileAdapter` seam** (`probe_tools`, `triage`, `supported_actions`, `execute`). Stage 1 ships `desktop:native` and `web` adapters; Stage 2 and v2 adapters attach to the same interface without changing core orchestration. `bridge_host` manages Python discovery (`override`, `RECAST_PYTHON`, `~/.recast/venv`, `PATH`), stdin/stdout JSON invocation of one-shot bridges (`ui_tree`, `frida_runner`, `web_cdp`, `web_proxy`), and lifecycle control of the persistent `pyghidra_daemon` over raw `127.0.0.1` `TcpStream` HTTP/1.1 with bearer auth (`120s` startup poll for `--backend pyghidra`, `10s` for `--backend stub`, stale-PID recovery, SHA-256 reuse, idle timeout, and explicit stop; bearer tokens are omitted from CLI stdout JSON).
- **`hook_dispatcher` (`cli/src/hook_dispatcher/`)**: Evaluates workspace state once and translates the outcome across the **`HostDialect` seam** (`claude`, `codex`, `opencode`, `antigravity`). Exits with empty stdout (0 bytes) outside Recast workspaces or in dormant `study` mode, renders concise `<RECAST-STATE>` context when active, tracks a 6-block canonical-state loop guard per session (up to 64 recent sessions, ignoring timestamps), translates Stop verdicts (`block` vs Antigravity's `continue`, allowing non-`NO_TOOL_CALL` Antigravity stops without incrementing the guard), and fails open with exit `0` on missing workspaces, bad stdin, or corrupt state files.
- **`triage`, `diff`, and `setup_doctor` (`cli/src/triage/`, `cli/src/diff/`, `cli/src/setup_doctor/`)**: Direct Rust `diec -j` wrapper with native PE32/PE64 (including CLR `.NET` detection), Mach-O 32/64/universal, ELF 32/64, and macOS `.app/Contents/Info.plist` fallback; deterministic directory and bundled `rusqlite` SQLite schema/row diffing; read-only `doctor` probing and semi-automatic `setup` managing `~/.recast/venv`, profile-matched `bridges` extras (`[desktop]`, `[web]`, `[desktop,web]`), `--bridges-dir` discovery, confirmation-gated `winget`/`brew`/`npm`, and `~/.recast/config.json` Ghidra/JDK paths.

### Data flow

1. **Initialization and setup**: `recast init` writes `project.json` and `state.json`. `recast doctor` and `recast setup` inspect or prepare tools for the active Profile.
2. **Recon**: `recast recon` runs triage (`diec` with Rust header fallback), warms `pyghidra_daemon` (for `desktop:native` when configured and not skipped) or runs `web_cdp` (for `web` when not skipped), writes `recon.json` and `recon.md`, seeds the Slice Queue from `--input <draft.json>` (or a default `s1` slice), and triggers the `after_recon` Milestone pause. `recast recon --triage-only` runs the same triage and Subprofile binding resolution, prints `triage` and `binding` (`profile`, `subprofile`, `auto_bound`), and exits without probes or state writes; it rejects `--input` and obeys the same pause, `recon_completed`, and `active_run` guards. The `recast` skill uses it to choose survey actions before writing the draft, and `.recast/brief.md` (replacement stack, replacement codebase, goals) is a skill-owned file the CLI ignores.
3. **Slice iteration**: After resuming past the Milestone, `/recast` runs each Slice through `Study -> Decide -> Build -> Check -> Verify`. The Analyst subagent queries adapters, stores raw captures in the Vault, registers hashed Evidence, records Claims, and drafts the neutral specification and golden fixtures. Decide classifies every behavior item as `parity`, `improve`, or `drop`. Before Build, `workflow_engine` checks parity claim readiness and `spec_linter` validates clean-room rules. The Builder subagent implements target code using Lucy's Tier 2 coding skills. `recast slice check` executes `check_runner` (and `ui_check_cmd` if configured), routing mismatches to Builder or Analyst. `recast slice verify` verifies that all checks pass and every `parity` Claim is `proven` (with Evidence) or explicitly `waived`, locks regression checks (`checks_locked: true`), and pauses on configured Milestones.
4. **Refutation and escalation**: Calling `recast claim refute` marks the Claim `refuted`, reopens direct owner and transitively dependent `verified` Slices while keeping `checks_locked: true`, leaves non-`verified` slices untouched, and activates an `escalation` pause (`claim_refuted`) immediately.

### Error handling

Every non-hook CLI command supports `--json` and maps typed errors (`RecastError`) to three deterministic exit codes:

- **Exit `0`**: Command succeeded and all enforced gates passed.
- **Exit `1`**: Domain, gate, lint, pause, or parity failure (`GateBlocked`, `ParityMismatch`, `LintFailed`, `Paused`, `InvalidTransition`, `NotFound`).
- **Exit `2`**: Tool, environment, schema, timeout, path-traversal, or Trust Level error (`TrustDenied`, `SchemaInvalid`, `PathTraversal`, `Timeout`, `ToolError { tool, message }`, `Io`, `Json`, invalid CLI arguments). Exit `2` never increments `consecutive_check_failures`.

Host hooks (`recast hook ...`) always exit `0` and fail open on missing binaries, unreadable files, or malformed host payloads.

## Implementation decisions

### Monorepo packaging and license

- Licensed under **Apache-2.0** (`LICENSE` and `NOTICE`).
- Cross-platform monorepo (Windows and macOS): Rust CLI and library (`cli/`), Python bridges (`bridges/`), two user-invoked skills (`skills/recast/`, `skills/recast-study/`), four-host manifests and hooks (`.claude-plugin/`, `.codex-plugin/`, `.agents/plugins/`, `.opencode-plugin/`, `hooks/`, root `plugin.json` and `hooks.json`), deterministic fixtures (`fixtures/`), and external-workspace pilot playbooks (`pilots/`).
- OpenCode uses a thin ESM shim (`.opencode-plugin/index.js`) invoking `recast hook session-start --host opencode` and failing open with a single stderr warning if `recast` is absent. Because OpenCode V2 has no Stop hook, `/recast` enforces state via explicit `recast status --json` checks.

### Versioned workspace schemas (`schema_version: 1`)

All canonical JSON documents carry `schema_version: 1`, reject unsupported versions with exit `2`, and are written atomically under `.recast/.lock`. Markdown views (`recon.md`, `ledger.md`) are derived outputs regenerated deterministically on every write.

| Document | Path | Required fields and invariants |
| --- | --- | --- |
| Project config | `.recast/project.json` | `schema_version`, `project_mode` (`migration` or `study`), `isolation_mode` (`legacy-port` or `clean-room`), `target` (`kind`, `location`, optional `sha256`, `trust`: `prompt`, `trusted`, or `sandbox-only`), `profile`, `subprofile`, optional `ui_check_cmd` (`command`, `timeout_secs`), `milestones` (`after_recon`, `after_first_slice`, `group_boundaries`). |
| Ledger | `.recast/ledger.json` | `schema_version`, `evidence[]` (`id`, `kind`, `vault_path`, `sha256`, `summary`, `created_at`), `claims[]` (`id`, `statement`, `status`: `proven`, `inferred`, `unknown`, `waived`, or `refuted`, `slice_ids[]`, `evidence_ids[]`, optional `waiver` with `reason`, `approved_by`, `at`, optional `refutation` with `by_slice_id`, `evidence_id`, `reason`, `at`). |
| Slice record | `.recast/slices/<id>/slice.json` | `schema_version`, `id`, `title`, `group`, `order`, `status` (`planned`, `study`, `decide`, `build`, `check`, `verified`, `reopened`), `depends_on[]`, `decisions[]` (`id`, `behavior`, `kind`: `parity`, `improve`, or `drop`, `claim_ids[]`, `notes`), `checks[]` (`id`, `kind`: `parity`, `regression`, or `ui`, `command`, optional `baseline_command`, `fixtures_dir`, `timeout_secs`, optional `ui` block with `baseline_image`, `candidate_image`, `rubric_path`, `viewport`), `checks_locked`, `no_target_claim`, `consecutive_check_failures`, optional `last_route` (`target`: `builder` or `analyst`, `reason`, `at`). |
| Runtime state | `.recast/state.json` | `schema_version`, `recon_completed`, `first_slice_verified`, optional `active_run` (`run_id`, `active_slice_id`, `phase`, `started_at`), optional `pause` (`kind`: `milestone` or `escalation`, `reason_code`, `message`, `affected_slices[]`, `created_at`), `stop_guard` (`sessions` map storing canonical 24-char hex state hash, block count capped at 6, and `updated_at`, retaining at most 64 recent entries). |
| Recon report | `.recast/recon.json` | `schema_version`, `triage` (`tool`, `format`, `arch`, `subprofile`, optional `compiler_or_runtime`, optional `bundle_id`, `details`), `subsystems[]`, `dependencies[]`, `crown_jewels[]`, `slice_queue[]`, `completed_at`. |
| Study record | `.recast/studies/<id>.json` | `schema_version`, `id`, `target`, `status` (`active` or `finished`), `evidence_ids[]`, `summary`, `started_at`, optional `finished_at`. Used exclusively by `/recast-study` without modifying migration `active_run`. |
| User config | `~/.recast/config.json` | `schema_version`, `venv_dir`, optional `ghidra_install_dir`, optional `jdk_home`. |

### External `ui_check_cmd` contract (`schema_version: 1`)

See [ADR-0003](../adr/0003-ui-check-cmd-contract.md).

- Invocation: `<ui_check_cmd...> --input <absolute-request-json-path>` (request written atomically to `.recast/slices/<slice_id>/runs/<check_id>-request.json`). `recast project ui-check` defaults `--timeout-secs` to `120` so vision judges (such as Lucy's `look-compare`, default `90`s) report their own timeout before Recast kills them.
- Optional Candidate capture command: when a `CheckKind::Ui` check defines a non-empty `command` (via `recast slice check-add ... --kind ui ... -- <capture-command...>`), Recast runs it in the workspace root using `check.timeout_secs` before invoking `ui_check_cmd`. If capture fails or exits non-zero, Recast returns exit `2` (`tool_error`, leaving `consecutive_check_failures` unchanged) without invoking `ui_check_cmd`.
- Request JSON fields: `schema_version` (`1`), `slice_id`, `check_id`, `baseline_image`, `candidate_image`, `rubric_path`, `rubric` (parsed rubric JSON object), optional `viewport` (`width`, `height`), `isolation_mode`.
- Response JSON (single JSON object on stdout): `schema_version` (`1`), `passed` (boolean), optional `score` (number), `summary` (string), `findings[]` (`id`, `severity`: `error`, `warning`, or `info`, optional `region`, `expected`, `actual`, `hint`).
- Exit codes and CLI output: `0` pass (`passed: true`), `1` visual mismatch (`passed: false`), `2` tool, schema, or consistency error (including `passed != (exit_code == 0)`). Non-`--json` `recast slice check` output prints `[ui:<check_id>] <summary>` plus each structured finding on exit `1` and trimmed tool stderr on exit `2`.

### Slice state machine and gate rules

- `planned -> study`: Requires `recon_completed`, cleared `after_recon` Milestone, and all `depends_on` slices in `verified`.
- `study -> decide`: Requires recorded Claims on the slice or `no_target_claim: true` (set via `recast slice decide --no-target-claim` for purely net-new `improve`/`drop` work). `recast slice decide` advances `study -> decide` automatically when the slice is currently in `study` and generates `dec-<n>` if `--id` is omitted.
- `decide -> build`: Requires recorded decisions, non-empty `claim_ids` and zero `unknown` Claims on every `parity` Decision, and a passing `spec_linter` run over `.recast/slices/<id>/spec.md` in `clean-room` Isolation Mode.
- `build -> check`: Runs every declared check on the Slice (and `ui_check_cmd` for `ui` checks). `baseline_command` is gated through `trust_guard` and compared against `<fixtures_dir>/baseline.golden` with normalized line endings. Exit `2` halts with a tool diagnostic and leaves `consecutive_check_failures` unchanged. Exit `1` increments `consecutive_check_failures`, routes to `analyst` (`check -> study`) on baseline drift or to `builder` (`check -> build`) otherwise, and raises an `escalation` pause (`check_failures_exceeded`) when `consecutive_check_failures > 3` (on the fourth consecutive mismatch). Exit `0` resets `consecutive_check_failures` to `0`.
- `check -> verified`: Requires `consecutive_check_failures == 0` and every Claim linked to a `parity` Decision marked `proven` (with non-empty `evidence_ids`) or explicitly `waived` with a non-blank `reason` and `approved_by`. Locks regression checks (`checks_locked: true`, blocking overwrites of existing check IDs in `slice check-add`), fires `after_first_slice` once (`first_slice_verified`), and fires `group_boundary` when the final slice in a group reaches `verified`.
- **Refutation cascade**: Calling `recast claim refute` transitions the Claim to `refuted`, reopens direct owner slices and transitively dependent `verified` slices (leaving `planned`/`study` slices untouched and keeping `checks_locked: true`), and raises an `escalation` pause (`claim_refuted`).
- **Recovery**: Resuming `claim_refuted` requires `--strategy reopened-first` or `--strategy finish-active`. Resuming `check_failures_exceeded` clears the pause and resets `consecutive_check_failures` to `0`. A `reopened` Slice transitions via `recast slice reopen <id> --to <study|decide|build>` and must pass `check` and `verify` again.

### CLI commands

All commands accept global `--workspace <path>` and `--json`:

- Workspace and setup: `recast init`, `recast doctor`, `recast setup`, `recast status`, `recast project ui-check`
- Loop and ledger: `recast recon`, `recast slice <list|show|start|decide|check-add|build|check|verify|route|reopen>`, `recast claim <add|prove|waive|refute>`, `recast evidence add`, `recast pause <status|resume>`, `recast diff <files|sqlite>`
- Bridges and study: `recast ghidra <start|status|query|stop>`, `recast tool <adapter> <action>`, `recast study <start|finish>`
- Host hooks: `recast hook session-start --host <claude|codex|opencode|antigravity>`, `recast hook stop --host <claude|codex|opencode|antigravity>`

All slice, claim, decision, check, evidence, and study ID arguments validate safe ASCII IDs before lookup and reject path traversal with exit `2`.

### Stage 1 adapters and bridges

- **`pyghidra_daemon` (`desktop:native`)**: Local HTTP JSON-RPC 2.0 server bound strictly to `127.0.0.1:0` with a 256-bit bearer token stored in `.recast/runtime/ghidra.json` (`0o600` on POSIX, `icacls` owner-only ACL on Windows; see [ADR-0002](../adr/0002-pyghidra-loopback-daemon.md)). Caches analysis by `binary_sha256`, exposes `list_functions`, `list_strings`, `list_imports`, `decompile` (saved to Vault with SHA-256), `xrefs_to`, `xrefs_from`, `read_bytes` (using JPype `JArray(JByte)`), `health`, and `shutdown`, supports `--backend pyghidra` and `--backend stub`, and defaults to 30-minute (`1800s`) idle shutdown.
- **`ui_tree` (`desktop:native`)**: Windows UIA and macOS AX (`ApplicationServices` + `Quartz`) bridge returning one canonical UI node JSON shape (`id`, `role`, `name`, `automation_id`, `value`, `enabled`, `focused`, `bounds`, `children`), plus window screenshots and trust-gated interaction (`click`, `set_value`, `focus`, `press_key`). Offline `raw_tree` normalization is exempted from `trust_guard` only on `snapshot`; live `screenshot` and `interact` always require trust authorization.
- **`frida_runner` (`desktop:native`)**: Runs targeted function hooks under `trust_guard` with hard timeouts, bounded cleanup wait on timeout, and Vault JSON trace storage.
- **`web_cdp` (`web`)**: Playwright/CDP bridge capturing DOM HTML, accessibility tree, viewport screenshots, cookies, and localStorage into the Vault. Defaults to `backend="auto"`, falling back to the stdlib `"http"` backend when Python `playwright` or its Chromium browser binary is unavailable, while preserving strict `missing_dependency` failures for explicit `backend="playwright"`.
- **`web_proxy` (`web`)**: `mitmproxy` session recorder (resolving sibling `mitmdump` in `~/.recast/venv` before `PATH`, using `CREATE_NEW_PROCESS_GROUP` + `CTRL_BREAK_EVENT` on Windows and `SIGINT` on POSIX for graceful HAR flushing) and HAR parser emitting sorted HTTP endpoint contracts and golden fixtures into the Vault.
- **Direct Rust utilities**: `diec -j` wrapper with native PE/Mach-O/ELF and `.app`/`Info.plist` fallback triage, plus deterministic directory and bundled SQLite diffs.

### Four-host skills and Lucy integration

- Both `/recast` and `/recast-study` set `disable-model-invocation: true` in `SKILL.md` and `allow_implicit_invocation: false` in `agents/openai.yaml` for zero standing context tokens.
- `/recast` dispatches an Analyst subagent for Study (`skills/recast/references/analyst-brief.md`, including UI Baseline PNG capture and pre-build `rubric.json` authoring referencing Lucy's `skills/look/references/compare.md`) and a Builder subagent for Build (`skills/recast/references/builder-brief.md`, naming Lucy Tier 2 skills `tdd`, `craft`, `look`, `diagnose`, `inspect`, `verify`, requiring Candidate screenshot refreshes when no capture command is attached, and prohibiting Vault reads in `clean-room` mode).
- `/recast-study` runs a single targeted investigation under `.recast/studies/` without setting a migration `active_run`.
- SessionStart injects `<RECAST-STATE>` only when a workspace exists and either `project_mode == migration` or a Study record has `status == active`. Stop blocks only when `project_mode == migration`, `active_run` is open, and `pause` is null.

## Verification and known Stage 1 caveats

- **Phase 1A automated seam suites**: All four seam layers pass on `main` (61 Rust unit and integration tests, `cargo clippy --all-targets -- -D warnings` with 0 warnings, 20 Python bridge tests via `python -m pytest`, and 1 Node.js OpenCode shim test).
- **Phase 1B external pilots**: PuTTYgen `0.83` (`desktop:native`, `clean-room`) and OWASP Juice Shop `v17.1.1` (`web`, `legacy-port`) ran in external workspaces outside git (`D:\Projects - Current\recast-pilots\`), verifying 8 slices per pilot, both live fault-injection exercises (`claim refute` cascade and `> 3` check-failure escalation), and locking every discovered defect with TDD regression tests. Full transcripts, environment details, and caveats (Pilot 1's stubbed Win32 native window and absent global `diec`/`ghidra`/`playwright`/`mitmdump` during Phase 1B) live in [docs/pilot-stage1-report.md](../pilot-stage1-report.md).
- **Playwright setup behavior**: `recast setup --profile web` (and `--profile all`) installs Python `playwright` via `bridges[web]` (or `pip install playwright`) and runs `<venv_python> -m playwright install chromium` autonomously inside `~/.recast/venv`, without scheduling global `npm install -g playwright`.

## Out of scope (deferred to Stage 2 / v2)

- Stage 2 adapters: `desktop:dotnet` (`ilspycmd`), `desktop:java` (`cfr` / JAR), `desktop:electron` (`asar` + CDP), `desktop:pyinstaller`, `tshark` network protocol adapter, and the optional `rea` fallback adapter.
- Version 2 capabilities: `game` Profile (Unity Mono/IL2CPP, Unreal, Godot, RenderDoc, simulation tests), thin MCP server, and OS-enforced hard clean-room sandboxing or `PreToolUse` Vault read blocking.
- Lucy's two-layer UI vision gate implementation (implemented separately in the `lucy` repository as `skills/look/scripts/look-compare.mjs`, Lucy ADR-0028, against Recast's frozen `ui_check_cmd` v1 contract).
- Committing third-party pilot binaries or migrated pilot target repositories into this repository.
