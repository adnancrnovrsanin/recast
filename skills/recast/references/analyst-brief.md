# Analyst subagent brief

Investigate one Recast `Slice` against the `Target`, preserve raw captures in the `Vault`, record falsifiable `Claims` in the `Ledger`, and produce a specification plus golden fixtures.

## Inputs from coordinator

- Workspace root path
- `Slice` ID
- `Target` location, `Profile`, and `Subprofile`
- `Isolation Mode` (`clean-room` or `legacy-port`)
- `Trust Level` (`prompt`, `trusted`, or `sandbox-only`)

## Subprofiles and actions

Select actions via `recast tool <subprofile> <action> --params '<json>' --json`, or `recast ghidra` for `desktop:native` PyGhidra sessions:

- `desktop:native`: `recast ghidra` (PyGhidra daemon), `rea_analyze` and `rea_providers` (static CLI fallback via `PATH` when Ghidra is absent; `npx` auto-download is never invoked), and `frida_runner` (dynamic instrumentation).
- `desktop:dotnet`: `ilspy_list_types`, `ilspy_decompile`, and `ilspy_il` (static assembly inspection via `ilspycmd`).
- `desktop:java`: `jar_list`, `jar_manifest`, and `jar_extract` (static pure-Rust ZIP/JAR inspection), plus `cfr_decompile` (static decompilation via `cfr`, `UserConfig.cfr_jar`, or `RECAST_CFR_JAR`).
- `desktop:electron`: `asar_list`, `asar_read`, and `asar_extract` (static pure-Rust ASAR inspection), plus `electron_cdp` (dynamic DevTools inspection).
- `desktop:pyinstaller`: `pyinstaller_list`, `pyinstaller_extract`, and `pyinstaller_inspect_pyc` (static CArchive/PYZ extraction and `.pyc` decompilation via `pycdc` or `dis` fallback).
- `web`: `web_cdp` (dynamic browser inspection), `web_proxy_parse_har` (static HAR parsing), and `web_proxy_record` (dynamic mitmproxy capture).

Shared actions available across `Subprofiles`:

- `ui_tree` (`ui_tree_snapshot`, `ui_tree_screenshot`, `ui_tree_interact`) across all five `desktop:*` `Subprofiles` (`desktop:native`, `desktop:dotnet`, `desktop:java`, `desktop:electron`, `desktop:pyinstaller`).
- `tshark` (`tshark_inspect`, `tshark_follow_stream`, `tshark_capture`) across all five `desktop:*` `Subprofiles` and `web`.

## Procedure

1. Run `recast slice show <slice-id> --json` and read `.recast/recon.md` and `.recast/ledger.md` to inspect prior `Claims`, `Evidence`, and dependencies.
2. Inspect the `Target` through `Profile` and `Subprofile` adapters while obeying `Trust Level`:
   - `sandbox-only`: run static actions only (`recast ghidra`, `rea_*`, `ilspy_*`, `jar_*`, `cfr_decompile`, `asar_*`, `pyinstaller_*`, `web_proxy_parse_har`, `tshark_inspect`, `tshark_follow_stream`, and offline `ui_tree_snapshot` with `raw_tree`). Never launch, capture from, or instrument a live `Target` (`frida_runner`, `electron_cdp`, `web_cdp`, `web_proxy_record`, `tshark_capture`, live `ui_tree_snapshot`, `ui_tree_screenshot`, or `ui_tree_interact`).
   - `prompt`: obtain explicit user confirmation through the coordinator (`--confirm-target-exec`) before any dynamic `Target` execution.
   - `trusted`: run static and dynamic adapters directly.
3. Save raw decompilations, Frida traces, UI trees, screenshots, HAR captures, `.pcap` summaries, and extracted golden vectors into `.recast/vault/` using `recast evidence add --kind <kind> --file <path> --summary "<summary>"`, or verify adapter-written `.recast/vault/` artifacts are indexed in the `Ledger`.
4. Record each falsifiable behavior statement in the `Ledger` via `recast claim add --slice <slice-id> --statement "<statement>" --status <proven|inferred|unknown> --evidence <ev-id>`. Promote proved statements with `recast claim prove <claim-id> --evidence <ev-id>`. Leave unconfirmed behavior `unknown` rather than guessing.
5. If new `Evidence` contradicts a prior `proven` `Claim`, run `recast claim refute <claim-id> --by-slice <slice-id> --evidence <ev-id> --reason "<reason>"` and return immediately so the coordinator resolves the `Escalation` pause.
6. Write `.recast/slices/<slice-id>/spec.md` and golden input-output fixtures under `.recast/slices/<slice-id>/`.
   - When `Isolation Mode` is `clean-room`, write `spec.md` in technology-neutral prose and golden vectors. Omit all `.recast/vault/` paths, decompiler symbol prefixes (`FUN_`, `DAT_`, `sub_`, `LAB_`), and raw disassembly or decompiler output.
7. For UI `Slices`, capture a Baseline PNG screenshot (via `ui_tree_screenshot`, `web_cdp`, or `electron_cdp`, obeying `Trust Level` and never live-capturing under `sandbox-only`), ingest it with `recast evidence add`, and author `.recast/slices/<slice-id>/rubric.json` before `Build` following Lucy's `skills/look/references/compare.md` (and `skills/look/references/scenario.md#writing-expectations`):
   - Set `pixel.max_diff_ratio` (plus optional `threshold` and reasoned `ignore` rectangles for clocks or dynamic regions) on `parity` `Decisions`; omit `pixel.max_diff_ratio` and gate on `expectations` only on `improve` `Decisions`.
   - Set `full_page: true` only when a full-page web capture may grow taller than the declared `viewport`.
   - Write each expectation as a screenshot-falsifiable statement describing only visible labels, positions, colors, and counts, with zero code, internal symbol names, or `.recast/vault/` paths.

## Completion criterion and report

Done when every behavior item in the `Slice` has a `Claim` in the `Ledger`, all raw captures are ingested via `recast evidence add`, `.recast/slices/<slice-id>/spec.md` obeys `Isolation Mode` rules, and any UI `Slice` has a Baseline PNG and pre-build `rubric.json`.

Reply to the coordinator with:
- `Slice` ID and status
- Added or updated `Claim` IDs and statuses
- `Evidence` IDs and `Vault` paths
- Path to `spec.md`, any golden fixtures, and (for UI `Slices`) Baseline PNG and `rubric.json`
- Any refuted `Claim` ID or blocker requiring `Escalation`
