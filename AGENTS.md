# Recast

Use these project documents before changing schemas, workflow gates, hooks, or tool bridges:

- Read [CONTEXT.md](CONTEXT.md) before naming types, flags, docs, or tests: canonical domain vocabulary (`Target`, `Profile`, `Subprofile`, `Component`, `Stack`, `Snapshot`, `Candidate`, `Exchange`, `Mask`, `Slice`, `Claim`, `Evidence`, `Decision`, `Ledger`, `Vault`, `Milestone`, `Escalation`, `Parity Check`).
- Read [docs/specs/recast-stage1.md](docs/specs/recast-stage1.md) when changing CLI commands, workspace JSON schemas (`schema_version: 1`), Slice transitions, exit-code contracts (`0`/`1`/`2`), or host hook behavior.
- Read [docs/specs/recast-stage2.md](docs/specs/recast-stage2.md) when changing Stage 2 desktop adapters (`desktop:dotnet`, `desktop:java`, `desktop:electron`, `desktop:pyinstaller`), shared `ui_tree`/`tshark`/`rea`/`vault_io` modules, pure-Rust triage priority or `Recon` subprofile auto-binding, `cfr_jar`, or subprofile-scoped `doctor`/`setup`.
- Read [docs/specs/recast-stage3.md](docs/specs/recast-stage3.md) when changing Stage 3 web `Targets` (`target.sources`), `Components` and `web:*` `Subprofiles`, `docker_io`, managed `Stacks`/`Snapshots`, `datastore` schema/seed checks, `http_parity` (`Exchanges`/`Masks`/replay/import/record), `rea >= 7.0.0`, or clean-room source-path linting.
- Read ADRs before altering architectural boundaries: [0001](docs/adr/0001-rust-single-authority-hooks.md) (hook dispatch), [0002](docs/adr/0002-pyghidra-loopback-daemon.md) (`pyghidra_daemon` transport/auth), [0003](docs/adr/0003-ui-check-cmd-contract.md) (`ui_check_cmd` contract), [0005](docs/adr/0005-exchange-http-parity-checks.md) (Exchange HTTP checks, Masks, baseline stability, sink scrubbing, integer limit), [0006](docs/adr/0006-web-subprofiles-compose-stage2-modules.md) (`web:*` Subprofiles and `ActionContext`), and [0007](docs/adr/0007-managed-stacks-and-snapshots.md) (Compose `override.yaml`, `--seed-cmd`, Snapshots, trust).
- Read [docs/pilot-stage1-report.md](docs/pilot-stage1-report.md) before modifying pilot playbooks, Windows shim handling, or Phase 1B regression tests.

## Repo boundaries and Windows build gotcha

- Never commit third-party pilot binaries or migrated pilot workspaces inside this repository.
- On Windows toolchains whose `PATH` includes a MinGW/GCC lacking `libgcc_eh.a`, set `RUSTFLAGS="-C link-self-contained=yes"` for `cargo build` and `cargo test`.
