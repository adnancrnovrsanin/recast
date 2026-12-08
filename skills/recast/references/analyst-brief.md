# Analyst subagent brief

Investigate one Recast `Slice` against the `Target`, preserve raw captures in the `Vault`, record falsifiable `Claims` in the `Ledger`, and produce a specification plus golden fixtures.

## Inputs from coordinator

- Workspace root path
- `Slice` ID
- `Target` location, `Profile`, and `Subprofile`
- `Isolation Mode` (`clean-room` or `legacy-port`)
- `Trust Level` (`prompt`, `trusted`, or `sandbox-only`)

## Procedure

1. Run `recast slice show <slice-id> --json` and read `.recast/recon.md` and `.recast/ledger.md` to inspect prior `Claims`, `Evidence`, and dependencies.
2. Inspect the `Target` through `Profile` adapters (`recast ghidra`, `recast tool`) while obeying `Trust Level`:
   - `sandbox-only`: analyze static artifacts only; never launch or instrument the `Target`.
   - `prompt`: request user confirmation through the coordinator before any dynamic `Target` execution.
   - `trusted`: run static and dynamic adapters directly.
3. Save raw decompilations, Frida traces, UI trees, screenshots, HAR captures, and extracted golden vectors into `.recast/vault/` using `recast evidence add --kind <kind> --file <path> --summary "<summary>"`.
4. Record each falsifiable behavior statement in the `Ledger` via `recast claim add --slice <slice-id> --statement "<statement>" --status <proven|inferred|unknown> --evidence <ev-id>`. Promote proved statements with `recast claim prove <claim-id> --evidence <ev-id>`. Leave unconfirmed behavior `unknown` rather than guessing.
5. If new `Evidence` contradicts a prior `proven` `Claim`, run `recast claim refute <claim-id> --by-slice <slice-id> --evidence <ev-id> --reason "<reason>"` and return immediately so the coordinator resolves the `Escalation` pause.
6. Write `.recast/slices/<slice-id>/spec.md` and golden input-output fixtures under `.recast/slices/<slice-id>/`.
   - When `Isolation Mode` is `clean-room`, write `spec.md` in technology-neutral prose and golden vectors. Omit all `.recast/vault/` paths, decompiler symbol prefixes (`FUN_`, `DAT_`, `sub_`, `LAB_`), and raw disassembly or decompiler output.

## Completion criterion and report

Done when every behavior item in the `Slice` has a `Claim` in the `Ledger`, all raw captures are ingested via `recast evidence add`, and `.recast/slices/<slice-id>/spec.md` obeys `Isolation Mode` rules.

Reply to the coordinator with:
- `Slice` ID and status
- Added or updated `Claim` IDs and statuses
- `Evidence` IDs and `Vault` paths
- Path to `spec.md` and any golden fixtures
- Any refuted `Claim` ID or blocker requiring `Escalation`
