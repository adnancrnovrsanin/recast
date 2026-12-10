---
name: recast-study
description: "Investigate one module, binary, or endpoint under Recast study mode without starting a migration loop."
disable-model-invocation: true
---

# Recast study

Run a single targeted investigation of an existing `Target` inside an ordinary project without creating `RuntimeState.active_run` or arming the migration Stop hook.

## 1. Verify study mode without arming active_run

Run `recast status --json`.

- If `.recast/` does not exist, run `recast init --target <path-or-url> --kind <kind> --mode study --isolation clean-room --trust <prompt|trusted|sandbox-only> --profile <desktop|web> [--subprofile <subprofile>]`.
- Keep `project_mode` as `study` and never populate `RuntimeState.active_run` or invoke `recast recon` or `recast slice` commands here.

## 2. Check dependencies and start an isolated study record

Before investigating, run `recast recon --triage-only --json` (if the `Subprofile` is not already known) and `recast doctor --profile <subprofile> --json`. Treat **every** tool in the doctor report with `"installed": false` — whether `required` is `true` or `false` (including `ghidra`, `jdk`, `rea`, `diec`, `ilspycmd`, `dotnet`, `cfr`, `pycdc`, `playwright`, `mitmdump`, `tshark`, and `lucy`) — as a needed dependency. Do **not** silently degrade to a weaker fallback just because `doctor` returned `ok: true`; list every missing dependency with its `fix` instruction, offer `recast setup --profile <subprofile>` (confirming `--yes-pkg-mgr` / `--install-lucy` where applicable), and **stop and insist** on installing or configuring missing tools (such as `ghidra` via `--ghidra-dir <path>`) before proceeding, continuing without one only if the user explicitly waives it.

Run `recast study start --target "<module-binary-or-endpoint>" --json` to create an active study record under `.recast/studies/`. `SessionStart` injects `<RECAST-STATE>` only while a study has `status: active`, and the `Stop` hook stays dormant.

## 3. Investigate and ingest Evidence

Inspect the `Target` using `recast ghidra` (for native binaries) and `recast tool <subprofile> <action> --params '<json>' --json` within the configured `Trust Level`:

- `desktop:native`: `frida_runner` (Frida 17 hooks with `module`/`offset`, register `context`, memory `dumps`, or custom `script`/`script_path`), `rea_analyze`, `rea_providers` (plus `recast ghidra` queries: `list_functions`, `list_strings`, `list_imports`, `list_exports`, `list_symbols`, `decompile`, `xrefs_to`, `xrefs_from`, `read_bytes`).
- `desktop:dotnet`: `ilspy_list_types`, `ilspy_decompile`, `ilspy_il`.
- `desktop:java`: `jar_list`, `jar_manifest`, `jar_extract`, `cfr_decompile`.
- `desktop:electron`: `asar_list`, `asar_read`, `asar_extract`, `electron_cdp`.
- `desktop:pyinstaller`: `pyinstaller_list`, `pyinstaller_extract`, `pyinstaller_inspect_pyc`.
- `web`: `web_cdp`, `web_proxy_parse_har`, `web_proxy_record`.
- Shared across all five `desktop:*` `Subprofiles`: `ui_tree` (`ui_tree_snapshot`, `ui_tree_screenshot`, `ui_tree_interact`).
- Shared across all `desktop:*` and `web` `Subprofiles`: `tshark` (`tshark_inspect`, `tshark_follow_stream`, `tshark_capture`).

Store raw captures in `.recast/vault/` with `recast evidence add --kind <kind> --file <path> --summary "<summary>"`, and write any detailed study notes under `.recast/studies/<study-id>.md`.

## 4. Finish the study and verify dormancy

Run `recast study finish <study-id> --summary "<concise-findings>" --evidence <ev-id>` once the investigation is complete. Then run `recast status --json` to confirm the study status is `finished` and `active_run` is null.

Done when the study is `finished`, `Evidence` is recorded, and findings are returned to the caller.
