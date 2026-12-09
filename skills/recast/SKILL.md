---
name: recast
description: "Run an evidence-led migration from an existing Target through Recon and verified Slices."
disable-model-invocation: true
---

# Recast migration loop

Drive an iterative software replacement starting from an existing `Target` through `Recon`, `Slice` analysis, clean-room specification, target implementation, and `Parity Check` verification.

## 1. Check state and take the brief

Run `recast status --json` first to inspect workspace mode, `Recon` progress, `Slice Queue`, and active `Milestone` or `Escalation` pauses.

- **OpenCode note:** OpenCode has no Stop hook. Before advancing any phase or ending a turn, run `recast status --json` explicitly to verify `active_run`, `Slice` status, and any active pause.
- If `.recast/brief.md` exists, read it and carry its replacement stack, replacement codebase path, and goals into every later step. Ask only for fields it leaves empty.
- If `.recast/` does not exist, ask the user every intake question below in one message, offering the stated default for each:
  1. **Target:** path to the `.exe`, `.dll`, `.jar`, `.asar`, `.app`, or app folder, or the web app URL.
  2. **Isolation Mode:** `clean-room` (Builder sees only technology-neutral specs and fixtures; pick it when the replacement must stay legally or architecturally independent of the original) or `legacy-port` (Builder may also read raw decompilations in the `Vault`; pick it when the user owns the original or wants the closest port). Both modes decompile during Study.
  3. **Trust Level:** `prompt` (default; ask before running the `Target`), `trusted`, or `sandbox-only` (static analysis only).
  4. **Replacement stack:** language, framework, and platform for the new app, or "propose after triage".
  5. **Replacement codebase:** directory for the new code (default `./candidate`).
  6. **Goals:** optional free text naming what to improve, what to drop, and any constraints (performance, accessibility, platforms, licensing).

  Then run `recast init --target <path-or-url> --kind <web|binary> --mode migration --isolation <isolation> --trust <trust> --profile generic`, leaving `Recon` to bind the `Subprofile`. Pass `--profile` and `--subprofile <subprofile>` only when the user pins one. Write `.recast/brief.md` with three headings, `## Replacement stack`, `## Replacement codebase`, and `## Goals`, holding the user's answers in their own words. Keep `.recast/brief.md` free of `Vault` content and decompiler symbols in every `Isolation Mode`, because Builder reads it.

Done when `recast status --json` exits `0` and reports the initialized `migration` workspace, and `.recast/brief.md` holds all three headings.

## 2. Check tools and run Recon

Run `recast recon --triage-only --json` to learn the format and the `Subprofile` that `Recon` will bind (`binding.subprofile`) without writing state or starting probes.

Run `recast doctor --profile <subprofile> --json` for that `Subprofile`. Lucy is required across every scope for Builder's Tier 2 coding discipline and `look-compare`. If `lucy` is missing, confirm with the user and run `recast setup --profile <scope> --install-lucy` (or point to an existing checkout with `--lucy-dir <path>`); in Claude Code, also instruct the user to run `/plugin marketplace add adnancrnovrsanin/lucy` and `/plugin install lucy@lucy`. If other required tools are missing, run `recast setup --profile <scope>`. Pass `--ghidra-dir <path>`, `--jdk-home <path>`, `--cfr-jar <path>`, or `--lucy-dir <path>` for manually installed tools, and confirm `--yes-pkg-mgr` with the user before allowing `winget`, `brew`, or `npm`.

Survey the `Target` with `recast tool <subprofile> <action> --params '<json>' --json` (and `recast ghidra` for `desktop:native`) within the `Trust Level`, then write `.recast/recon-draft.json` following [`references/recon-draft.md`](references/recon-draft.md). `recast recon` runs once per workspace, and without `--input` it seeds a single placeholder `s1` `Slice`, so the draft is the `Slice Queue`.

Run `recast recon --input .recast/recon-draft.json` (add `--confirm-target-exec` under `prompt` only after explicit user confirmation). `Recon` triages PE/CLR, ELF, Mach-O, `.jar`/`.class`, `.asar`, PyInstaller, macOS `.app`, and web `Targets`, binds generic `project.profile` and `project.subprofile` to the detected `Subprofile` (keeping any explicit `--subprofile` override), runs `Subprofile` probes, and writes `.recast/recon.md`. On `desktop:native` `Targets` where Ghidra is neither configured nor running, it falls back to `rea` on `PATH` without `npx` auto-download.

`Recon` raises the `after_recon` `Milestone` pause automatically. Present `.recast/recon.md` and the `Slice Queue` with each `Slice`'s scope in one line. When the brief says "propose after triage", propose a replacement stack with a one-sentence reason and write the accepted answer into `.recast/brief.md`. Stop until the user authorizes `recast pause resume`.

Done when `Recon` is complete, `.recast/brief.md` names a concrete replacement stack, and `after_recon` is cleared by the user.

## 3. Execute Slices in queue order

For workspaces with UI `Slices`, configure `ui_check_cmd` once before the first UI `Parity Check` (default timeout is `120`s): `recast project ui-check --lucy [-- --judge <claude|opencode|antigravity> --model <model> --agy <path>]` (or pass `node "<lucy-checkout>/skills/look/scripts/look-compare.mjs"` explicitly).

Run `recast slice list --json` and process the next unverified `Slice` through five phases:

1. **Study:** Run `recast slice start <id>`, then dispatch an Analyst subagent using [`references/analyst-brief.md`](references/analyst-brief.md). Pass the workspace root, `Slice` ID, `Target` location, `Profile`/`Subprofile`, `Isolation Mode`, and `Trust Level`. Done when `Claims` and hashed `Evidence` are recorded in the `Ledger` and `.recast/slices/<id>/spec.md`, golden fixtures, and (for UI `Slices`) Baseline PNG plus `rubric.json` are written.
2. **Decide:** Propose a `Decision` for every behavior item from the `Slice` `Claims` and the `## Goals` in `.recast/brief.md`: `improve` where the goals ask for change, `drop` where they exclude behavior, `parity` otherwise. Show the proposals as one table (behavior, proposed kind, `Claim`, reason) and record them only after the user confirms or edits them, via `recast slice decide <id> --behavior "<behavior>" --kind <parity|improve|drop> --claim <claim-id>`. Done when every item has a `Decision` and zero `unknown` `Claims` attach to `parity` `Decisions`.
3. **Build:** Run `recast slice build <id>` to enforce `parity` `Claim` gates and the `clean-room` specification linter. Register executable `Parity Check` commands with `recast slice check-add <id> --id <check-id> -- <command...>`. For UI `Slices`, register visual checks with `recast slice check-add <id> --id <check-id> --kind ui --baseline-image <png> --candidate-image <png> --rubric <json> [--viewport WIDTHxHEIGHT] [-- <capture-command...>]` (an optional trailing capture command refreshes `candidate_image` automatically before `ui_check_cmd` runs). Then dispatch a Builder subagent using [`references/builder-brief.md`](references/builder-brief.md), passing only the workspace root, `Slice` ID, `Isolation Mode`, `.recast/slices/<id>/spec.md`, golden fixtures path, `.recast/brief.md`, and the replacement codebase path.
4. **Check:** Run `recast slice check <id> --json` (pass `--confirm-target-exec` only after explicit user confirmation under `prompt` `Trust Level`).
   - Exit `0`: All `Parity Check` items passed; continue to Verify.
   - Exit `1`: Read `routed_to` (or `slice.last_route`) in the JSON output. Route `builder` re-dispatches Builder (passing any `ui_response.findings` and `.recast/slices/<id>/runs/<check-id>-diff.png` on UI mismatches); route `analyst` returns the `Slice` to Study for baseline drift. After four consecutive mismatches (`> 3`), Recast raises an `Escalation` pause; stop and present the failure summary to the user.
   - Exit `2`: Tool, timeout, or `Trust Level` error. Fix the tool or authorization issue without counting a parity mismatch.
5. **Verify:** Run `recast slice verify <id>` (requires passing checks and every `parity` `Claim` marked `proven` or explicitly `waived`). If `after_first_slice` or `group_boundary` triggers a `Milestone` pause, stop and wait for user approval before `recast pause resume`.

Done when all `Slices` in the `Slice Queue` reach `verified`.

## 4. Handle refutations and pauses

- If later analysis disproves an earlier `proven` `Claim`, run `recast claim refute <claim-id> --by-slice <slice-id> --evidence <ev-id> --reason "<reason>"`. Recast reopens dependent `verified` `Slices` (keeping their regression checks intact) and raises an immediate `claim_refuted` `Escalation` pause.
- Never clear a `Milestone` or `Escalation` pause without explicit user direction. When authorized, run `recast pause status --json` and `recast pause resume` (with `--strategy reopened-first` or `--strategy finish-active` for `claim_refuted`), then route any `reopened` `Slice` via `recast slice reopen <id> --to <study|decide|build>`.
