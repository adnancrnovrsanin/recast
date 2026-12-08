---
name: recast-study
description: "Investigate one module, binary, or endpoint under Recast study mode without starting a migration loop."
disable-model-invocation: true
---

# Recast study

Run a single targeted investigation of an existing `Target` inside an ordinary project without creating `RuntimeState.active_run` or arming the migration Stop hook.

## 1. Verify study mode without arming active_run

Run `recast status --json`.

- If `.recast/` does not exist, run `recast init --target <path-or-url> --kind <kind> --mode study --isolation clean-room --trust <prompt|trusted|sandbox-only> --profile <desktop|web>`.
- Keep `project_mode` as `study` and never populate `RuntimeState.active_run` or invoke `recast recon` or `recast slice` commands here.

## 2. Start an isolated study record

Run `recast study start --target "<module-binary-or-endpoint>" --json` to create an active study record under `.recast/studies/`. `SessionStart` injects `<RECAST-STATE>` only while a study has `status: active`, and the `Stop` hook stays dormant.

## 3. Investigate and ingest Evidence

Inspect the `Target` using `Profile` adapters (`recast ghidra`, `recast tool`) within the configured `Trust Level`. Store raw captures in `.recast/vault/` with `recast evidence add --kind <kind> --file <path> --summary "<summary>"`, and write any detailed study notes under `.recast/studies/<study-id>.md`.

## 4. Finish the study and verify dormancy

Run `recast study finish <study-id> --summary "<concise-findings>" --evidence <ev-id>` once the investigation is complete. Then run `recast status --json` to confirm the study status is `finished` and `active_run` is null.

Done when the study is `finished`, `Evidence` is recorded, and findings are returned to the caller.
