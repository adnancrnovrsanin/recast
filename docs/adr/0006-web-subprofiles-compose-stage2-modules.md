---
status: accepted
---

# `web:*` Subprofiles compose the Stage 2 deep modules

A web `Target` is several `Components`, and each one needs analysis that matches its runtime: a Node API, a Python worker, a static frontend, a database. Recast adds nine `Subprofile` keys (`web:static`, `web:node`, `web:python`, `web:jvm`, `web:dotnet`, `web:native`, `web:source`, `web:datastore`, `web:proxy`). Each `Component` binds one, and its adapter reuses the Stage 2 shared modules (`rea`, `vault_io`, `ui_tree`, `tshark`) and `web` actions. The `desktop:*` keys keep their names.

## Considered options

- **Rename `desktop:*` to runtime names and keep an alias table**: Breaks every existing `project.json`, skill, and doc for no gain. `CONTEXT.md` already reserved "web variants" of `Subprofile`.
- **One `web` adapter that switches on runtime inside each action**: One adapter would hold every runtime's actions, so `supported_actions`, `doctor` requirements, and the trust matrix could not differ per `Component`.
- **Add a `component` field to `ActionContext`**: It touches 37 construction sites, 30 of them in tests, to pass one optional value that actions can read from their own `--params`.

## Decision

- **Adapters.** `web:static`, `web:source`, and `web:proxy` offer `source_inventory`, `source_read`, and `api_contract_inspect`. `web:node` adds `package_inventory`, `rea_js_analyze`, and `rea_endpoints_compare`. `web:python` adds `python_inventory`. `web:jvm`, `web:dotnet`, and `web:native` add `build_inventory`. `web:datastore` adds `schema_from_declarative`, `sqlite_schema`, `schema_dump`, and `seed_export`. Source and image `Components` share one `detect_runtime` view, so the image path in a later phase reuses the same adapters.
- **`web` stays the URL scope.** Its adapter gains `har_record` (dynamic, trust-gated), `har_to_exchanges`, and `rea_har_inspect`. Its `recon_probe` runs `web_cdp` only when `target.sources.url` is set.
- **Component resolution.** Actions read `params["component"]`. When it is absent, the only `Component` bound to that adapter's key is used, and zero or several candidates is an error that lists them. A named `Component` whose `Subprofile` differs from the adapter key is rejected. `ActionContext` is unchanged.
- **Recon.** Per-`Component` probes run through a static `component_recon_probe(ctx, component)` that `Recon` calls for each `Component`. Their subsystems are stored in `recon.json` under `component_subsystems`, keyed by `Component` ID, and `SubsystemSummary` is unchanged. Dependency names from the probes join the top-level list only when the draft supplied none.
- **`rea` runner.** One runner discovers `rea` through `ToolProbe::which` only, requires 7.0.0 or newer, and applies flags per command.

## Consequences

- Stage 1 and Stage 2 workspaces load and run unchanged, because no key was renamed and every new schema field is optional.
- `doctor` scopes (`web:static` through `web:stack`) and `doctor --components` compute requirements from each `Component`'s `Subprofile` and origin, so a Python-only stack does not require `rea`.
- For server code in languages `rea` does not analyze (Java, C#, Python, Go, PHP), the Analyst reads routes through `source_read`, and `recon.md` states that coverage limit instead of claiming full coverage.
- Adding a runtime later is one adapter and one `doctor` scope. It does not change the schemas.
