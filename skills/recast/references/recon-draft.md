# Recon draft

`recast recon --input .recast/recon-draft.json` turns this file into the `Slice Queue` and the `Crown Jewel` list. `Recon` runs once per workspace, so the draft decides how the whole migration is cut.

## Survey before drafting

Use static actions first; run dynamic actions only as the `Trust Level` allows (`prompt` needs `--confirm-target-exec` after explicit user confirmation, `sandbox-only` forbids them).

| `Subprofile` | Static survey actions |
|--------------|-----------------------|
| `desktop:native` | `recast ghidra start`, then `recast ghidra query` with `list_functions`, `list_imports`, `list_strings`; `rea_analyze` when Ghidra is absent |
| `desktop:dotnet` | `ilspy_list_types` |
| `desktop:java` | `jar_manifest`, `jar_list` |
| `desktop:electron` | `asar_list`, `asar_read` on `package.json` and the main entry |
| `desktop:pyinstaller` | `pyinstaller_list` |
| `web` | `web_proxy_parse_har` on a HAR the user supplies; `web_cdp` is dynamic |
| `web:node` (a `Component` with source) | `source_inventory`, `package_inventory`, `api_contract_inspect`, `rea_js_analyze`, then `rea_endpoints_compare` against a recorded HAR |
| `web:python`, `web:jvm`, `web:dotnet`, `web:native` | `source_inventory`, `python_inventory` or `build_inventory`, `api_contract_inspect`, then `source_read` on route files |
| `web:datastore` | `schema_from_declarative` or `sqlite_schema`; `recast db schema` once the managed `Stack` runs |
| Recorded session | `recast http record --side target`, then the import report and the coverage table in `.recast/recon.md` |

Run each web `Component` action with `--params '{"component": "<id>", ...}'` under the `Component`'s own `Subprofile`.

The survey is done when you can name every user-visible feature of the `Target` and the data formats, protocols, or persistence it depends on.

## Schema

```json
{
  "schema_version": 1,
  "subsystems": [
    { "name": "storage", "summary": "SQLite-backed notes store", "entry_points": ["NotesDb.Open"] }
  ],
  "dependencies": ["System.Data.SQLite"],
  "crown_jewels": [
    { "id": "cj-db", "name": "Notes database schema", "location": "notes-storage", "risk": "Existing user databases must open unchanged" }
  ],
  "slices": [
    { "id": "notes-storage", "title": "Notes database read and write", "group": "core", "order": 1, "depends_on": [] },
    { "id": "notes-search", "title": "Full-text search over notes", "group": "core", "order": 2, "depends_on": ["notes-storage"] },
    { "id": "main-window", "title": "Main window layout and note list", "group": "ui", "order": 3, "depends_on": ["notes-storage"] }
  ]
}
```

- A non-empty `subsystems` or `dependencies` list replaces what the `Subprofile` probe would find; omit a list to keep the probe's result.
- `crown_jewels[].location` names the `Slice` that owns that `Crown Jewel`.
- `slices[].components` applies only to web `Targets` (omit it on desktop `Targets`); it is optional and lists the IDs of the `Components` a web `Slice` covers (for example, `"components": ["web-api", "orders-db"]`), as `recast component list` shows them. An ID that is not in `components.json` fails the draft. Per-`Component` subsystems that probes find are kept in `recon.json` under `component_subsystems`, keyed by `Component` ID.

## Cutting Slices

- One `Slice` is one user-observable capability with a `Parity Check` that can run against both the `Target` and the replacement: CLI output, a file the app writes, an HTTP exchange, or a screen.
- Size each `Slice` so one Builder session finishes it; split any `Slice` that spans more than one subsystem.
- Order `Crown Jewel` `Slices` (file formats, crypto, protocols, persistence) first, and UI `Slices` after the logic they display.
- `depends_on` lists only `Slices` that must reach `verified` first.
- `group` clusters related `Slices`; every group boundary raises a `Milestone` pause, so aim for three to six groups.
- Write `id` values in kebab-case; they become directory names under `.recast/slices/`.
- For a web `Target` with several `Components`, cut one `Slice` per user-visible capability across all the `Components` it touches, and list them in `components`. "Place order" spans the checkout page, the orders endpoints, and the orders schema. Put the schema and authentication `Slices` first, since other `Slices` replay through them.
- Cover every feature the survey found, including features the user's `## Goals` drop; Decide records the drop with its `Claim`.

The draft is done when every surveyed feature belongs to exactly one `Slice` and every `Crown Jewel` names its owning `Slice`.
