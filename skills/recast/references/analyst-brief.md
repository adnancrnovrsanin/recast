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

- `desktop:native`: `recast ghidra` (PyGhidra daemon: `list_functions`, `list_strings`, `list_imports`, `list_exports`, `list_symbols`, `decompile`, `xrefs_to` / `xrefs_from` supporting both memory and `EXTERNAL:` addresses or `symbol`, `read_bytes`), `rea_analyze` and `rea_providers` (static CLI fallback via `PATH` when Ghidra is absent; `npx` auto-download is never invoked), and `frida_runner` (dynamic instrumentation supporting Frida 17 module/symbol/offset hooks, `capture_context` registers including `ecx`/`rcx`, `dumps` on `enter`/`leave`, spawn-mode module observers, and custom `script` / `script_path`).
- `desktop:dotnet`: `ilspy_list_types`, `ilspy_decompile`, and `ilspy_il` (static assembly inspection via `ilspycmd`).
- `desktop:java`: `jar_list`, `jar_manifest`, and `jar_extract` (static pure-Rust ZIP/JAR inspection), plus `cfr_decompile` (static decompilation via `cfr`, `UserConfig.cfr_jar`, or `RECAST_CFR_JAR`).
- `desktop:electron`: `asar_list`, `asar_read`, and `asar_extract` (static pure-Rust ASAR inspection), plus `electron_cdp` (dynamic DevTools inspection).
- `desktop:pyinstaller`: `pyinstaller_list`, `pyinstaller_extract`, and `pyinstaller_inspect_pyc` (static CArchive/PYZ extraction and `.pyc` decompilation via `pycdc` or `dis` fallback).
- `web`: `web_cdp` (dynamic browser inspection), `web_proxy_parse_har` (static HAR parsing), `web_proxy_record` (dynamic mitmproxy capture), `har_record` (dynamic headed-browser HAR recording into the `Vault` under `web_har`), `har_to_exchanges` (static: the `recast http import-har` import), and `rea_har_inspect` (static `rea` summary of a HAR).
- `web:*` per `Component`: pass `{"component": "<id>"}` in `--params`, and use the `Subprofile` that `recast component show <id>` reports.
  - Every `web:*` `Subprofile`: `source_inventory`, `source_read` (a bounded excerpt, saved to the `Vault`), and `api_contract_inspect` (OpenAPI or GraphQL files).
  - `web:node`: also `package_inventory`, `rea_js_analyze` (static, needs `rea` 7.0.0 or newer), and `rea_endpoints_compare` (frontend calls against a recorded HAR).
  - `web:python`: also `python_inventory`. `web:jvm`, `web:dotnet`, and `web:native`: also `build_inventory`.
  - `web:datastore`: `schema_from_declarative` (Prisma, Rails, Flyway, and similar files), `sqlite_schema`, and the dynamic `schema_dump` and `seed_export`.

Shared actions available across `Subprofiles`:

- `ui_tree` (`ui_tree_snapshot`, `ui_tree_screenshot`, `ui_tree_interact`) across all five `desktop:*` `Subprofiles` (`desktop:native`, `desktop:dotnet`, `desktop:java`, `desktop:electron`, `desktop:pyinstaller`).
- `tshark` (`tshark_inspect`, `tshark_follow_stream`, `tshark_capture`) across all five `desktop:*` `Subprofiles` and `web`.

## Procedure

1. Run `recast slice show <slice-id> --json` and read `.recast/recon.md` and `.recast/ledger.md` to inspect prior `Claims`, `Evidence`, and dependencies.
   - If a tool needed for this `Subprofile` (`ghidra`, `rea`, `ilspycmd`, `cfr`, `pycdc`, `playwright`, `mitmdump`, `tshark`, etc.) is missing or fails because it is not installed, do **not** silently fall back to shallow analysis unless the coordinator explicitly states the user waived that dependency. Stop and report the missing dependency and its fix command back to the coordinator so it can insist on installing it.
2. Inspect the `Target` through `Profile` and `Subprofile` adapters while obeying `Trust Level`:
   - `sandbox-only`: run static actions only (`recast ghidra`, `rea_*`, `ilspy_*`, `jar_*`, `cfr_decompile`, `asar_*`, `pyinstaller_*`, `web_proxy_parse_har`, `tshark_inspect`, `tshark_follow_stream`, offline `ui_tree_snapshot` with `raw_tree`, and the static web `Component` actions: `source_*`, `api_contract_inspect`, `*_inventory`, `rea_js_analyze`, `rea_endpoints_compare`, `rea_har_inspect`, `har_to_exchanges`, `schema_from_declarative`, `sqlite_schema`). Never launch, capture from, or instrument a live `Target` (`frida_runner`, `electron_cdp`, `web_cdp`, `web_proxy_record`, `har_record`, `tshark_capture`, live `ui_tree_snapshot`, `ui_tree_screenshot`, or `ui_tree_interact`), and never run `schema_dump`, `seed_export`, `recast stack up|reset|restore|snapshot|logs target`, `recast http record`, `recast http probe`, `recast http replay --side target`, or `recast http replay --base-url`. Outside `sandbox-only`, `--allow-mutating` needs the `trusted` Trust Level.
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

## Web Slices: Exchanges, Masks, schema, and seed data

Use this section for a `Slice` that names `components`. Raw HAR files in the `Vault` are unredacted; everything you write into fixtures, `spec.md`, and `Claims` is not.

1. **Exchanges.** Take the recorded session from `.recast/exchanges/<name>.json` (made by `recast http record`, or by `recast http import-har --har <file> --origin <key>=<url> --out <file>`), and copy the Exchanges the `Slice` covers into one fixture file. Read the import report next to it (`<name>.report.json`): it lists placeholders, dropped static assets, proposed `Masks`, weak Exchanges, and each `unresolved_credential` with a hint. Never type a credential value into a fixture; use `${secret:NAME}`, which replay resolves from `RECAST_SECRET_NAME` or `.recast/secrets.local.env`.
2. **Probe volatility.** Under `prompt` or `trusted`, run `recast http probe --exchanges <file> --side target`. It lists every JSON pointer and header whose value differed between runs.
3. **Write Masks.** An Exchange's `masks` entry is `{"pointer": "/path", "match": "<matcher>", "reason": "<why>"}`.
   - Every `Mask` needs a `reason`. Accept a proposed `Mask` only when you can state why the value is volatile.
   - Matchers: `type`, `present`, `unordered`, `date-shaped`, `any`, `regex:<pattern>`, and `approx:<epsilon>`. Prefer `type`, `regex`, `unordered`, and `approx`; use `any` only when nothing narrower holds.
   - A masked string in the fixture reads `"<masked>"`. Under a `type` `Mask`, `"<masked>"` means the actual value must be a JSON string. For a number, boolean, or object, keep the recorded value in `expect` and the `Mask` takes its type from it. Every `"<masked>"` needs a value `Mask` (`type`, `present`, `regex`, `date-shaped`, or `any`) with a reason, or the fixture fails to load.
   - `text/html` Exchanges are `weak` until you add `text_contains` assertions to `expect.body`; replace the page text with the few strings that prove the page rendered the right thing. `recast http check-add --strict` refuses weak Exchanges.
   - Integers compare exactly only when they fit a 64-bit integer. Larger integers compare as floating point and can hide a difference, so put any value above that range under a `regex` `Mask` or in `text_contains`.
4. **Replay against the Target** to confirm the fixture is stable: `recast http replay --exchanges <file> --side target --reset`. Exit `0` means every Exchange matched.
5. **Schema model.** `recast db schema --side target --component <id> --out <file>` writes the canonical neutral schema (entities, fields with type families, keys, references, indexes) without `engine_detail`, so the file is safe as a fixture in both `Isolation Modes`. Register it as the golden with `recast db check-add`.
6. **Seed data.** HTTP parity needs both `Stacks` to hold the same records. Export what the `Slice` needs: `recast db seed-export --side target --component <id> --entities <a,b> --limit <n> --out <dir>/seed.json`. Keep `seed.json` in the same directory as the Exchange fixture, since `check-add` copies it from there. `--where "<entity>:<filter>"` accepts only column names of that entity, literals, numbers, comparison operators, and `AND`, `OR`, `NOT`, `IN`, `IS`, `NULL`, `LIKE`, `BETWEEN`, `TRUE`, `FALSE`. Fields that look like secrets (passwords, tokens, keys) are refused unless `--allow-field <name>` names them; allow one only when the `Slice` needs it and the value is test data.
7. **Read source routes yourself** for server code that `rea` does not analyze (Java, C#, Python, Go, PHP): use `source_read` and record what you found as `Claims`. Say in `spec.md` when coverage rests on reading, not recording.

Isolation for web `Slices`: in `clean-room`, `spec.md` describes interfaces (methods, paths, status codes, field names and meanings, ordering, error shapes) in technology-neutral prose. It never names a source directory, an absolute path, a file from the source inventory (for example `src/orders/service.ts`), or a framework class. `recast slice build` rejects those lines. The Builder reads the fixtures: `exchanges.json` with its `Masks`, `schema.json`, `seed.json`, and any UI rubric. Keep database engine names, Compose service names, and image names out of `spec.md` unless the `Slice` `Decision` keeps them.

## Completion criterion and report

Done when every behavior item in the `Slice` has a `Claim` in the `Ledger`, all raw captures are ingested via `recast evidence add`, `.recast/slices/<slice-id>/spec.md` obeys `Isolation Mode` rules, and any UI `Slice` has a Baseline PNG and pre-build `rubric.json`.

Reply to the coordinator with:
- `Slice` ID and status
- Added or updated `Claim` IDs and statuses
- `Evidence` IDs and `Vault` paths
- Path to `spec.md`, any golden fixtures, and (for UI `Slices`) Baseline PNG and `rubric.json`
- For web `Slices`: the Exchange fixture, `schema.json`, and `seed.json` paths, and every `Mask` you added with its reason
- Any refuted `Claim` ID or blocker requiring `Escalation`
