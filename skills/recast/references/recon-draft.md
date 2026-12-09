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

## Cutting Slices

- One `Slice` is one user-observable capability with a `Parity Check` that can run against both the `Target` and the replacement: CLI output, a file the app writes, an HTTP exchange, or a screen.
- Size each `Slice` so one Builder session finishes it; split any `Slice` that spans more than one subsystem.
- Order `Crown Jewel` `Slices` (file formats, crypto, protocols, persistence) first, and UI `Slices` after the logic they display.
- `depends_on` lists only `Slices` that must reach `verified` first.
- `group` clusters related `Slices`; every group boundary raises a `Milestone` pause, so aim for three to six groups.
- Write `id` values in kebab-case; they become directory names under `.recast/slices/`.
- Cover every feature the survey found, including features the user's `## Goals` drop; Decide records the drop with its `Claim`.

The draft is done when every surveyed feature belongs to exactly one `Slice` and every `Crown Jewel` names its owning `Slice`.
