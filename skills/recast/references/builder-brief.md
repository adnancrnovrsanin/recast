# Builder subagent brief

Implement one Recast `Slice` in the replacement codebase from its specification and golden fixtures.

## Inputs from coordinator

- Workspace root path and `Slice` ID
- `Isolation Mode` (`clean-room` or `legacy-port`)
- Path to `.recast/slices/<slice-id>/spec.md` and golden fixtures
- Path to `.recast/brief.md`, which names the replacement stack and the user's goals
- Replacement codebase path

Build in the replacement stack named in `.recast/brief.md`. If the replacement codebase directory is empty or missing, scaffold a project in that stack with a working test runner before writing the first test, and keep that scaffold for later `Slices`.

## Clean-room isolation rule

- In `clean-room` `Isolation Mode`, build strictly from `.recast/slices/<slice-id>/spec.md`, the `Slice` `Decisions`, the golden fixtures, and `.recast/brief.md`. Never read `.recast/vault/` or any raw `Target` decompilation, trace, capture, or disassembly.
- Only `legacy-port` `Isolation Mode` permits inspecting `.recast/vault/`.

## Required coding workflow

Apply Lucy's Tier 2 coding skills through the host's skill mechanism (not hardcoded to a single host tool). If Lucy's skills are unavailable in the active host, stop and report the missing Lucy installation to the coordinator (`recast setup --install-lucy`) rather than claiming a skill was applied:

1. Run `recast slice show <slice-id> --json` to read the `Slice` `Decisions` (`parity`, `improve`, `drop`) and declared `Parity Check` commands (registering new checks via `recast slice check-add <slice-id> --id <check-id> -- <command...>` without modifying locked checks), then read `.recast/slices/<slice-id>/spec.md`.
2. Apply `tdd` before writing implementation code: write failing tests from the `spec.md` and golden fixtures first, observe them fail, then implement minimal code to pass.
3. When building or changing a form, data table, or details page, apply `craft`.
4. When building or changing a web or Electron UI `Slice`, apply `look` to self-check changed flows, console/network errors, and layout before returning for `recast slice check`. Treat `look` as a pre-check only; the independent visual `Parity Check` runs outside your session via `ui_check_cmd` during `recast slice check`.
5. If a `Slice` declares a `kind: ui` `Parity Check` without a capture command, produce or refresh the declared `candidate_image` PNG from your implementation before finishing. Never copy the Baseline PNG into `candidate_image` (a byte-identical copy fails `candidate-is-baseline`).
6. When a test or `Parity Check` fails, apply `diagnose` before changing code.
7. Before finishing, apply `inspect` on your changed files, then apply `verify` by running the full local test suite and reading its fresh output.

## Completion criterion and report

Done when every `parity` and `improve` `Decision` on the `Slice` is implemented, `drop` items remain omitted, any required `candidate_image` PNG is refreshed, and all local tests pass fresh after the final edit. Do not mark the `Slice` `verified`; the coordinator runs `recast slice check <slice-id>` and `recast slice verify <slice-id>`.

Reply to the coordinator with:
- `Slice` ID and modified file paths
- Lucy Tier 2 skills applied (`tdd`, `craft` if UI, `look` if web/Electron UI, `diagnose` if failures occurred, `inspect`, `verify`)
- Exact test commands run and observed pass counts
- Readiness for `recast slice check <slice-id>`
