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
- For a web `Target`, `clean-room` also forbids reading the `Target`'s source directories (the folders given to `recast init --source-dir`, stored as `source_dirs`), `.recast/cache/`, `.recast/components.json`, and `.recast/secrets.local.env`. `legacy-port` permits the source directories, the `Vault`, and `components.json`. Neither mode may read `.recast/secrets.local.env` or the Snapshots under `.recast/cache/snapshots/`.

## Required coding workflow

Apply Lucy's Tier 2 coding skills through the host's skill mechanism (not hardcoded to a single host tool). If Lucy's skills are unavailable in the active host, stop and report the missing Lucy installation to the coordinator (`recast setup --install-lucy`) rather than claiming a skill was applied:

1. Run `recast slice show <slice-id> --json` to read the `Slice` `Decisions` (`parity`, `improve`, `drop`) and declared `Parity Check` commands (registering new checks via `recast slice check-add <slice-id> --id <check-id> -- <command...>` without modifying locked checks), then read `.recast/slices/<slice-id>/spec.md`.
2. Apply `tdd` before writing implementation code: write failing tests from the `spec.md` and golden fixtures first, observe them fail, then implement minimal code to pass.
3. When building or changing a form, data table, or details page, apply `craft`.
4. When building or changing a web or Electron UI `Slice`, apply `look` to self-check changed flows, console/network errors, and layout before returning for `recast slice check`. Treat `look` as a pre-check only; the independent visual `Parity Check` runs outside your session via `ui_check_cmd` during `recast slice check`.
5. If a `Slice` declares a `kind: ui` `Parity Check` without a capture command, produce or refresh the declared `candidate_image` PNG from your implementation before finishing. Never copy the Baseline PNG into `candidate_image` (a byte-identical copy fails `candidate-is-baseline`).
6. When a test or `Parity Check` fails, apply `diagnose` before changing code.
7. Before finishing, apply `inspect` on your changed files, then apply `verify` by running the full local test suite and reading its fresh output.

## Web Slices: the Candidate Stack

A web `Slice`'s `Parity Checks` replay the recorded `Exchanges` against your `Candidate`, so Recast must be able to start it. Define the `Candidate` `Stack` once, in the first web `Slice`, and update it as later `Slices` add `Components`.

1. Define it with `recast stack set candidate --kind compose --compose-file <candidate/compose.yaml> --origin <key>=<url>...`, or `recast stack set candidate --kind command --cwd <dir> --health-url <url> --origin <key>=<url>... -- <start argv...>` when the `Candidate` is one process. Pass one `--origin` for every origin key the `Exchanges` use. Recast runs your Compose file as written; unlike the `Target` `Stack`, it generates no override. Show the coordinator the command you ran.
2. Expose the same origin keys and paths as the `Target`. The `Exchanges` name origins by key (usually `app`, sometimes `api`), and a replay sends each request to the `Candidate` origin with that key. Ideally one origin sits behind a reverse proxy, as in the `Target`.
3. Declare the `Candidate`'s published ports in `.recast/brief.md` under `## Replacement codebase`, so the coordinator and later `Slices` agree on them. Recast does not remap `Candidate` ports.
4. Give the `Stack` a health check: a Compose `healthcheck` (replay waits with `--wait`), or `--health-url` for a `command` `Stack` (polled until a non-`5xx` response).
5. Provide a `seed` command that loads `seed.json` from the `Slice` fixtures into the `Candidate`'s datastore: `--seed-component <service> --seed-cmd <arg> ...` (repeat `--seed-cmd` once per argument). Recast runs that argv as given and does not pass `seed.json` to it, so the argv must name the file or the file must be mounted where the command reads it. The `Target` `Stack` starts from the data that `seed.json` was exported from, so loading it makes both sides hold the same logical records. Set `--reset recreate` (with `seed.json`) for `Candidate` `Stacks`; `Snapshots` are taken from the `Target` `Stack` only.
6. A Compose `Candidate` `Stack` may list `--borrowed <id>` `Components` (services in your Compose file that use the `Target`'s images or build contexts) while other `Components` are still being rebuilt. Borrowed `Components` run `Target` code, so starting such a `Stack` needs the coordinator's confirmation, and a borrowed frontend with a build-time absolute API URL works only when that URL resolves to the `Candidate` origin.
7. Read `.recast/slices/<slice-id>/runs/<check-id>-http-diff.json` after a failed HTTP check. It lists each mismatching Exchange with the expected and actual values and the `Mask` that applied. Fix the `Candidate`; never edit `exchanges.json` or its `Masks`, which belong to the Analyst.

For a schema check, make the `Candidate`'s datastore match `schema.json` (`recast db schema-diff --golden <schema.json> --side candidate --component <id> --report <file>` shows the differences).

## Completion criterion and report

Done when every `parity` and `improve` `Decision` on the `Slice` is implemented, `drop` items remain omitted, any required `candidate_image` PNG is refreshed, and all local tests pass fresh after the final edit. Do not mark the `Slice` `verified`; the coordinator runs `recast slice check <slice-id>` and `recast slice verify <slice-id>`.

Reply to the coordinator with:
- `Slice` ID and modified file paths
- Lucy Tier 2 skills applied (`tdd`, `craft` if UI, `look` if web/Electron UI, `diagnose` if failures occurred, `inspect`, `verify`)
- Exact test commands run and observed pass counts
- Readiness for `recast slice check <slice-id>`
