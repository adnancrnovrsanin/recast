# Recast Stage 2 specification (as built)

Date: 2026-12-08
Status: implemented (merged on `main`)

## Problem statement

Stage 1 delivered Recast's workflow engine, `Ledger`, `Vault`, host hooks, and two concrete adapters (`desktop:native` and `web`). Real legacy desktop migrations rarely stop at native C or C++ executables. Teams routinely inherit .NET WinForms and WPF binaries, desktop Java JAR bundles, Electron applications packed inside `.asar` archives, and Python tools frozen with PyInstaller. They also need packet-level inspection for proprietary desktop or web network protocols, and an optional lighter fallback when Ghidra is not installed on a workstation.

Without Stage 2 adapters, Recast either falls back to generic triage and leaves `Subprofile` unbound, forces developers to run ad-hoc shell commands outside `Trust Level` and `Vault` discipline, or requires installing native-only tools such as Ghidra when studying managed or packaged runtimes.

## Solution

Recast Stage 2 completes desktop runtime coverage and cross-cutting analysis adapters while keeping Stage 1's workflow state machine, exit-code contract (`0`/`1`/`2`), `clean-room` `spec_linter` rules, and `schema_version: 1` workspace schemas backwards-compatible.

Stage 2 delivers four new `desktop:*` `Subprofile` adapters (`desktop:dotnet`, `desktop:java`, `desktop:electron`, and `desktop:pyinstaller`), a shared `tshark` packet-analysis module across every desktop and web adapter, shared `ui_tree` desktop inspection across all five desktop subprofiles, an optional `rea` static-analysis fallback on `desktop:native`, expanded pure-Rust triage with automatic `Recon` subprofile binding, subprofile-scoped `doctor` and `setup`, and pure-text sample fixtures (`fixtures/stage2_samples/`).

## Architecture

Stage 2 keeps Recast's single-authority Rust control plane and thin Python bridge split (see [ADR-0001](../adr/0001-rust-single-authority-hooks.md)). External CLI wrappers (`ilspycmd`, `cfr`, `tshark`, `rea`), binary and archive triage, `.jar` inspection, and `.asar` parsing live in Rust behind deep shared tool modules so they execute without a Python subprocess hop and test cleanly through the `CommandRunner` and `ToolProbe` seams. Python bridges handle only the two capabilities where Python stdlib or Stage 1 bridge reuse gives direct leverage: PyInstaller bytecode inspection (`marshal`/`dis`) and Electron live CDP capture (extending `web_cdp`).

### Deep modules and seams

- **`ProfileRegistry`, `ProfileAdapter`, and `ActionContext` (`cli/src/profile_registry/mod.rs`)**: `ProfileAdapter` keeps its five Stage 1 methods (`subprofile`, `probe_tools`, `triage`, `supported_actions`, `execute`) and adds a defaulted `recon_probe(&self, ctx, triage) -> Result<ReconProbeOutput>` returning optional `subsystems` and `dependencies`. `ActionContext` exposes `probe: &dyn ToolProbe` and `home_dir: Option<&Path>`. `ProfileRegistry::default_registry()` registers all six adapters (`desktop:dotnet`, `desktop:electron`, `desktop:java`, `desktop:native`, `desktop:pyinstaller`, `web`) while keeping `ProfileRegistry::stage1_default()` (2 adapters) intact for Stage 1 unit tests. Shared parameter validation helpers (`validate_safe_arg`, `optional_safe_string`, `require_safe_string`, `optional_filter`, `optional_pos_usize`) live in `profile_registry/mod.rs`.
- **Shared Vault and archive safety (`cli/src/profile_registry/vault_io.rs`)**: Owns atomic SHA-256 `Vault` artifact writes (`write_vault_artifact` -> `.recast/vault/<subdir>/<sha12>-<sanitized>`), archive entry path validation (`validate_archive_entry_path`), extraction path containment (`resolve_safe_extract_path`), and symlink target validation (`validate_symlink_target`). Rejects empty paths, NUL bytes, `..`, leading `/` or `\`, Windows drive prefixes (`:`), symlinked `dest_root` targets, pre-existing ancestor symlinks or Windows NTFS reparse points, and intermediate symlinks popped by `..` with `RecastError::PathTraversal` (exit `2`).
- **Shared cross-cutting tools**:
  - **`ui_tree` (`cli/src/profile_registry/ui_tree.rs`)**: Extracted from `DesktopNativeAdapter` with Stage 1's exact trust rules preserved and composed into all five `desktop:*` adapters.
  - **`tshark` (`cli/src/profile_registry/tshark.rs`)**: Owns offline `.pcap`/`.pcapng` JSON/field inspection, allowlisted stream following, and trust-gated timed live capture, composed into all five `desktop:*` adapters and `web`.
  - **`rea` (`cli/src/profile_registry/rea.rs`)**: Static-analysis CLI wrapper (`rea_analyze`, `rea_providers`) and `probe_rea_recon` helper composed into `desktop:native`, discovering `rea` strictly via `ToolProbe::which("rea")` without `npx`.
- **Runtime adapter modules (`cli/src/profile_registry/`)**: `dotnet_ilspy.rs`, `java_cfr.rs` (using pure-Rust `zip` v2 with `deflate`), `electron_asar.rs`, and `pyinstaller.rs` each encapsulate argument construction, bounds and traversal validation, atomic `Vault` writes, and `recon_probe` seeding.
- **Python bridge modules (`bridges/recast_bridges/`)**:
  - **`pyinstaller_inspector.py`**: One-shot stdin/stdout JSON bridge using Python stdlib (`struct`, `zlib`, `marshal`, `dis`) plus optional bounded `pycdc` invocation.
  - **`web_cdp.py` (`inspect_electron_cdp`)**: Adds `electron_cdp` attach and trust-gated launch modes on top of Stage 1's DOM, accessibility tree, screenshot, cookie, and localStorage capture, storing Electron artifacts under `.recast/vault/electron/`.
- **`triage` (`cli/src/triage/`)**: Pure-Rust 5-step detector chain fused with optional `diec -j` output, classifying Electron bundles and `.asar` archives, Java JAR/WAR/EAR and raw `.class` files, PyInstaller CArchive overlays and onedir layouts, PE CLR `.NET` assemblies, native PE/ELF/Mach-O binaries, and macOS `.app` bundles.
- **`setup_doctor` (`cli/src/setup_doctor/`)**: Single subprofile-keyed tool catalog serving `recast doctor`, `recast setup`, and `ProfileAdapter::probe_tools` across all eight scopes. `ToolProbe` adds a defaulted `env_var(&self, name: &str) -> Option<String>` implemented by `OsToolProbe`.

### Data flow

1. **Setup and doctor**: `recast doctor --profile <scope>` queries the unified catalog for a concrete `Subprofile` (`desktop:native`, `desktop:dotnet`, `desktop:java`, `desktop:electron`, `desktop:pyinstaller`, `web`) or an aggregate (`desktop`, `all`). `recast setup --profile <scope>` validates and persists `~/.recast/config.json` (including optional `cfr_jar` via `--cfr-jar <FILE>`, persisted even on `--dry-run`), installs bridge extras into `~/.recast/venv` (`[desktop,web]` plus Playwright Chromium without `mitmproxy` for `desktop:electron`), and gates global package-manager installs behind `--yes-pkg-mgr`.
2. **Recon and subprofile auto-binding**: `recast recon` runs pure-Rust triage fused with `diec -j` when available (skipping `diec` on directories). `resolve_recon_subprofile` binds generic `project.subprofile` values (`""`, `"generic"`, or `"desktop"`) to any registered concrete `Subprofile` (promoting `""`/`"generic"` `project.profile` to `"desktop"` for `desktop:*` or `"web"` for `web`) while keeping explicit `--subprofile` overrides intact. Unless `--skip-bridges` is passed, `cmd_recon` optionally discovers `BridgeHost` via `BridgeHost::discover(&home_dir, None).ok()` so pure-Rust `recon_probe` adapters succeed even without Python, looks up `effective_subprofile` in `ProfileRegistry::default_registry()`, invokes `adapter.recon_probe(&probe_ctx, &triage)?`, and merges discovered `subsystems` and `dependencies` whenever the optional `--input` draft left them empty. The atomic recon commit writes `recon.json`, `recon.md`, initial slices, runtime state, and any auto-bound `project.profile` and `project.subprofile`.
3. **Study tool invocation**: `recast tool <subprofile> <action> --params <json>` resolves the adapter from `ProfileRegistry::default_registry()` and discovers `BridgeHost` optionally so pure-Rust actions run without Python. Dynamic actions consult `trust_guard` before binary or bridge lookup, write raw outputs atomically into `.recast/vault/<subdir>/` with SHA-256 hashes, and return a JSON summary plus `vault_artifacts`.

### Error handling

Stage 2 preserves Stage 1's three-code CLI exit contract (`0` success, `1` domain/gate/parity failure, `2` tool/trust/schema/path-traversal/timeout error):

- Missing external binaries (`ilspycmd`, `cfr`/`cfr_jar`, `tshark`, `rea`) or missing Python `BridgeHost` on Python-backed actions fail direct `recast tool` calls with exit `2` (`tool_error`) and an actionable install or configuration hint.
- Dynamic actions (`electron_cdp` attach or launch, `tshark_capture`, live `ui_tree`, `frida_runner`) check `trust_guard` before probing `PATH` or spawning subprocesses and return exit `2` (`trust_denied`) when blocked by `sandbox-only` or unconfirmed `prompt`.
- Archive extractors (`jar_extract`, `asar_extract` including `.unpacked` sidecars, and `pyinstaller_extract`) perform two-pass validation and reject parent traversal (`..`), absolute paths, Windows drive prefixes, NUL bytes, and escaping or ancestor symlinks with exit `2` (`path_traversal`) before creating `dest_dir` or writing any file.
- Parameter validation failures (disallowed `tshark_follow_stream` protocol or mode, out-of-range capture duration, leading `-` flag injection, malformed Chromium Pickle headers, unknown `doctor`/`setup` scope) return exit `2` (`schema_invalid`).
- `recon_probe` degrades cleanly when an optional external tool is absent (`ilspycmd`, Ghidra + `rea`, `pyinstaller` bridge host) so `recast recon` still finishes with pure-Rust triage data. `pyinstaller_inspect_pyc` reports magic/unmarshal mismatches as structured `version_mismatch: true` metadata and falls back to `decompiler: "dis_fallback"` when `pycdc` is missing, fails, or times out.

## Implementation decisions

### Pure-Rust triage priority and `diec` fusion

After checking for `web` targets, `triage_target` runs pure-Rust inspection and (on files) fuses `diec -j` output so generic native `diec` classifications never downgrade higher-priority Electron, Java, or PyInstaller detections while preserving `tool: "diec"` and PE/ELF/Mach-O format metadata when `diec` succeeds.

Pure-Rust inspection evaluates in strict priority order:

1. **Electron (`desktop:electron`)**: Directories or macOS `.app` bundles containing valid `resources/app.asar` or `Contents/Resources/app.asar` (verified via `parse_asar_header`), unpacked app folders (`resources/app/package.json`, `Contents/Resources/app/package.json`, or a root `package.json` such as an extracted `app.asar` or a source checkout) recognized by Electron runtime files in the install root, an `electron` dependency, or a `main` entry (resolved inside the folder, first 256 KiB scanned) that `require`s or `import`s `electron`, or direct `.asar` files with valid Chromium Pickle bounds and a top-level JSON `"files"` object. Sibling `resources/app.asar` checks on files are gated on native headers or `electron`/`electron.exe` binary names so standalone `.jar`/`.class` files in shared directories are not misclassified.
2. **Java (`desktop:java`)**: ZIP containers (`.jar`, `.war`, `.ear`) containing `META-INF/MANIFEST.MF` or `.class` entries (via `inspect_jar_archive`), or raw `.class` files starting with `0xCAFEBABE` and class major version `>= 45` (disambiguated from universal Mach-O files where `nfat_arch` is `1..=32`).
3. **PyInstaller (`desktop:pyinstaller`)**: PE, ELF, or Mach-O executables whose trailing 64 KiB contains the `MEI\x0c\x0b\x0a\x0b\x0e` CArchive cookie (tolerating trailing Authenticode or codesign signatures), or executables paired with sibling `_internal/base_library.zip` or `PYZ` markers.
4. **.NET (`desktop:dotnet`)**: PE32/PE64 binaries with a non-zero CLR Data Directory entry 14, or `diec` `.NET`/`dotnet` detection.
5. **Native (`desktop:native`)**: PE32/PE64, ELF32/ELF64, and Mach-O 32/64/universal executables. macOS `.app` bundles without Electron markers safely unwrap `Contents/MacOS/<CFBundleExecutable>` (preserving `bundle_id` and rejecting escaping symlinks) and run steps 1 through 5 on the resolved executable.

### Runtime adapter contracts

- **`desktop:dotnet` (`cli/src/profile_registry/dotnet_ilspy.rs`)**:
  - Actions: `ilspy_list_types`, `ilspy_decompile`, `ilspy_il` (static, allowed under `sandbox-only`), plus shared `ui_tree*` and `tshark*`.
  - Accepts optional `assembly` (defaults to `project.target.location`), case-insensitive substring `filter` and `limit` for listing, `type_name` or `project: true` (or whole-assembly default) for C# decompilation, and optional `type_name` for CIL output.
  - Invokes `ilspycmd` through `CommandRunner` using explicit argument vectors (`-l cisde`, `-t`, `-p -o`, `-il`) into `.recast/vault/dotnet/`.
  - `recon_probe` runs `ilspy_list_types` capped at 50 entries when `ilspycmd` is on `PATH` and groups entries by top-level namespace (or `"global"`) into `subsystems`.
- **`desktop:java` (`cli/src/profile_registry/java_cfr.rs`)**:
  - Actions: `jar_list`, `jar_manifest`, `jar_extract`, `cfr_decompile` (static, allowed under `sandbox-only`), plus shared `ui_tree*` and `tshark*`.
  - `jar_list`, `jar_manifest` (RFC continuation-line unfolding for `Main-Class`, `Class-Path`, `Implementation-Version`, and full headers), and two-pass safe `jar_extract` run in pure Rust via `zip` v2 (`deflate`), storing artifacts in `.recast/vault/java/`.
  - `cfr_decompile` resolves `cfr` on `PATH` first, then falls back to `java -jar <UserConfig.cfr_jar>`, then `java -jar <RECAST_CFR_JAR>` (resolving `java` via `UserConfig.jdk_home` then `PATH`). Passes `<class_name> --extraclasspath <jar_path>` for archive targets with `class_name`, `<target_path>` for `.class` targets or whole-archive runs, and `--methodname <method_name>` when supplied.
  - `recon_probe` indexes packages, `Main-Class`, `Class-Path`, and `BOOT-INF/lib/*.jar` / `WEB-INF/lib/*.jar` dependencies with zero external tools.
- **`desktop:electron` (`cli/src/profile_registry/electron_asar.rs`, `bridges/recast_bridges/web_cdp.py`)**:
  - Static actions (`asar_list`, `asar_read`, `asar_extract`, allowed under `sandbox-only`): locate `app.asar` directly or inside an app directory or macOS `.app`, validate Chromium Pickle header bounds and packed `data_offset + offset + size` with checked arithmetic, validate every entry path, symlink target, and `.unpacked` sidecar in Pass 1 before creating `dest_dir` or writing files, and store artifacts under `.recast/vault/electron/`.
  - Dynamic action (`electron_cdp`, always gated by `trust_guard`): dispatches to `recast_bridges.web_cdp` and saves all artifacts under `.recast/vault/electron/`. Attach mode (`cdp_url` or `cdp_port`) uses Playwright `connect_over_cdp` with `"auto"` HTTP `/json/list` + `/json/version` fallback; launch mode (`launch: true`) allocates an ephemeral `127.0.0.1` port, launches the target with `--remote-debugging-port=<port>` in a dedicated OS process group with `TemporaryFile` stderr capture, polls `/json/version` within `startup_timeout_secs`, and reaps the spawned process tree in `finally` (`taskkill /F /T` fallback on Windows, `os.killpg` on POSIX).
  - `recon_probe` reads `package.json` from ASAR, unpacked `resources/app/package.json`, or the target folder root to seed `subsystems` and `dependencies`.
- **`desktop:pyinstaller` (`cli/src/profile_registry/pyinstaller.rs`, `bridges/recast_bridges/pyinstaller_inspector.py`)**:
  - Actions: `pyinstaller_list`, `pyinstaller_extract`, `pyinstaller_inspect_pyc` (static, allowed under `sandbox-only`, never executing target bytecode), plus shared `ui_tree*` and `tshark*`.
  - Parses v2.0 (`!8siiii`) and v2.1+ (`!8siiii64s`) `MEI` cookies in the trailing 64 KiB using the `toc_offset + toc_len == pkg_len - cookie_size` invariant, TOC records (`!iIIIBB`), zlib payloads, nested `PYZ\x00` archives (`dict` or `list` TOCs), and onedir `_internal/` layouts. `pyinstaller_extract` runs two-pass path-traversal and symlink checks (`BridgeError("unsafe_path")` mapped to `RecastError::PathTraversal` exit `2`) and reconstructs 16-byte PEP 552 `.pyc` headers.
  - `pyinstaller_inspect_pyc` runs `marshal.loads` and recursive `dis.Bytecode` (returning `version_mismatch: true` with `pyc_magic_hex` and `runtime_magic_hex` on magic/unmarshal failures) and optional bounded `pycdc` falling back with `decompiler: "dis_fallback"` and `decompiler_note` when `pycdc` is absent, fails, or times out.
  - `recon_probe` invokes `pyinstaller_list` when `BridgeHost` is available, filtering `pyimod*`/`pyiboot*`/`_pyi_*` internals from `dependencies`.

### Cross-cutting tools (`tshark`, `rea`, `ui_tree`)

- **`tshark`**:
  - `tshark_inspect` (static): validates `pcap_path`, runs `tshark -r <pcap> [-Y <filter>] [-c <max_packets>] (-T json | -T fields -e ...)`, summarizes packet count, protocols, and endpoints, and writes `.recast/vault/network/`.
  - `tshark_follow_stream` (static): enforces allowlists for `protocol` (`tcp|udp|tls|http`), `mode` (`ascii|hex|raw`), and unsigned `stream_index` before running `tshark -r <pcap> -q -z follow,<protocol>,<mode>,<index>`.
  - `tshark_capture` (dynamic, trust-gated before `PATH` lookup): validates non-empty `interface` (no leading `-`) and `duration_secs` in `1..=300` (default `15`), invokes `tshark -i <iface> -a duration:<secs> [-f <bpf>] [-c <max>] -w <temp_pcapng>` with `CommandRunner` timeout `duration_secs + 15`, and stores `.pcapng` in `.recast/vault/network/`.
- **`rea` fallback on `desktop:native`**:
  - Discovers `rea` strictly via `ctx.probe.which("rea")` (never `npx`). Exposes `rea`, `rea_analyze`, and `rea_providers` (static), storing outputs in `.recast/vault/rea/`.
  - `DesktopNativeAdapter::recon_probe` checks running `pyghidra_daemon` and `UserConfig.ghidra_install_dir` first. It skips `rea` whenever Ghidra is running or `UserConfig.ghidra_install_dir.is_some()`, attempting `GhidraClient::ensure_started` only when `dir.is_dir()` and `ctx.bridge_host.is_some()`. Only when Ghidra is neither running nor configured and `rea` is on `PATH` does `recon_probe` invoke `rea analyze <target> --json`.
- **`ui_tree`**:
  - Composed into all five `desktop:*` adapters with Stage 1's exact trust rules preserved (offline `raw_tree` JSON object exemption applies only to `snapshot`; `screenshot` requires `!is_stub`; `interact` and `launch` always require `trust_guard`).

### Configuration, `doctor`/`setup`, `spec_linter`, and skills

- **User config (`~/.recast/config.json`, `schema_version: 1`)**: Adds optional backwards-compatible fields `cfr_jar` (`recast setup --cfr-jar <FILE>`, validating `<FILE>` exists as a file) and `lucy_dir` (`recast setup --lucy-dir <DIR>` or `--install-lucy`, validating a Lucy checkout containing `skills/using-lucy/SKILL.md` and `skills/look/scripts/look-compare.mjs`), both persisted even on `--dry-run`. Workspace JSON schemas and Stage 1 `clean-room` `spec_linter` rules remain unchanged.
- **Subprofile-scoped `doctor` and `setup`**: Accepts `desktop:native`, `desktop:dotnet`, `desktop:java`, `desktop:electron`, `desktop:pyinstaller`, `web`, `desktop`, and `all` (rejecting unknown scopes with `SchemaInvalid`, exit `2`).
  - Required tools per scope: `desktop:native` (`python`, `lucy`, `diec`); `desktop:dotnet` (`python`, `lucy`, `ilspycmd`); `desktop:java` (`python`, `lucy`, `jdk`, `cfr`); `desktop:electron` (`python`, `lucy`); `desktop:pyinstaller` (`python`, `lucy`); `web` (`python`, `lucy`, `node`, `npm`); `desktop` (`python`, `lucy`, `diec`); `all` (`python`, `lucy`, `diec`, `node`, `npm`).
  - `lucy` is detected in order `UserConfig.lucy_dir` -> `RECAST_LUCY_DIR` -> `~/.recast/lucy` -> Antigravity/Claude/OpenCode installed plugin checkouts; `recast setup --install-lucy` (or `--yes-pkg-mgr`) clones Lucy into `~/.recast/lucy`, wires detected host plugins (`Antigravity`, `OpenCode`, `Codex`), and prints Claude Code's `/plugin` commands. `recast project ui-check --lucy` auto-configures `look-compare.mjs`.
  - `cfr` is detected in order `probe.which("cfr")` -> `UserConfig.cfr_jar.is_file()` -> `RECAST_CFR_JAR` file path.
  - Global installs (`dotnet tool install -g ilspycmd`, `npm install -g rea-agents`, `winget`/`brew` for `tshark`, `brew install cfr-decompiler` on macOS) remain gated behind `--yes-pkg-mgr`. `desktop:electron` setup installs `[desktop,web]` bridge extras plus `~/.recast/venv` Playwright Chromium without `mitmproxy`.
- **Skills and docs**: Updated `skills/recast/references/analyst-brief.md`, `skills/recast/SKILL.md`, `skills/recast-study/SKILL.md`, and `README.md` with all six subprofiles, shared `ui_tree`/`tshark`, `rea` fallback, and `--cfr-jar`, preserving `disable-model-invocation: true`, `allow_implicit_invocation: false`, and host-neutral phrasing.

## Verification and known Stage 2 caveats

- **Automated seam suites**: All four suites pass on `main` (`6f4ec0b`): 85 Rust unit and integration tests (61 Stage 1 + 24 Stage 2, including `stage2_shared_tools_tests`, `stage2_dotnet_adapter_tests`, `stage2_java_adapter_tests`, `stage2_electron_adapter_tests`, `stage2_pyinstaller_adapter_tests`, `stage2_triage_recon_tests`, and `stage2_local_smoke_tests`), `cargo clippy --manifest-path cli/Cargo.toml --all-targets -- -D warnings` (0 warnings), 27 passed / 1 skipped Python bridge tests (`PYTHONPATH=bridges python -m pytest -p no:cacheprovider bridges/tests -v`), and 1 Node.js OpenCode shim test (`node --test .opencode-plugin/index.test.mjs`).
- **Pure-text fixtures and local smoke tests**: Deterministic sample sources live under `fixtures/stage2_samples/` (`HelloApp.java`, `MANIFEST.MF`, `Program.cs`, `electron_app/*`, `pyinstaller_app/*`) with zero committed binaries. On the merge verification host, `javac`/`java` ran a live end-to-end JAR compile, `recast recon` auto-binding to `desktop:java`, and `jar_manifest` smoke test; optional external-tool smoke branches (`cfr`, `tshark`, `rea`, `ilspycmd`, `pycdc`) skip cleanly when those binaries are not installed on `PATH`.

## Out of scope (deferred to v2)

- Version 2 capabilities: `game` `Profile` (Unity Mono/IL2CPP, Unreal, Godot, RenderDoc, simulation checks), thin MCP server, and OS-enforced hard clean-room sandboxing or `PreToolUse` Vault read blocking.
- Stage 2 `spec_linter` pattern additions (kept on Stage 1 rules).
- Full external Phase 2B pilot migrations (Stage 2 completes on deterministic in-repo fixtures, seam suites, and local tool smoke tests).
- Lucy's two-layer UI vision gate implementation (implemented separately in the `lucy` repository as `skills/look/scripts/look-compare.mjs`, Lucy ADR-0028, against Recast's frozen `ui_check_cmd` v1 contract).
- Committing third-party binaries or migrated pilot workspaces into this repository.
