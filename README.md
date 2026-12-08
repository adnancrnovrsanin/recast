# Recast

Recast drives evidence-led software replacement and targeted analysis starting from an existing `Target` rather than clean source code. One Rust binary owns workspace state, workflow transitions, `Claim` gates, `Parity Check` execution, and host hook dispatch. Python bridges in `bridges/` handle Ghidra, Frida, UI tree inspection, Playwright CDP, and mitmproxy captures.

## License

Recast is licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Build the CLI

Recast requires Rust 1.75+ and Python 3.11+. Build the `recast` binary from the repository root and add it to your `PATH`.

```powershell
cargo build --release --manifest-path cli/Cargo.toml
```

On Windows with self-contained linking, set `$env:RUSTFLAGS = "-C link-self-contained=yes"` before building if your toolchain does not provide a system `link.exe`. Copy or symlink `cli/target/release/recast` to a directory on your `PATH`, then verify it runs.

```powershell
recast --version
```

## Check tools and set up bridges

Run `recast doctor` for your `Profile` to check required external tools, then run `recast setup` to create `~/.recast/venv` and install `recast-bridges`.

```powershell
recast doctor --profile desktop --json
recast doctor --profile web --json
recast setup --profile all --dry-run
recast setup --profile all
```

Pass `--ghidra-dir <path>` and `--jdk-home <path>` to `recast setup` if Ghidra is installed outside standard paths. Pass `--yes-pkg-mgr` only when you want `recast setup` to invoke `winget`, `brew`, or `npm`.

## Install in your AI host

Recast ships Stage 1 manifests, hooks, and skills for four hosts. All four load [skills/recast/SKILL.md](skills/recast/SKILL.md) and [skills/recast-study/SKILL.md](skills/recast-study/SKILL.md), and route lifecycle hooks through the `recast` binary.

### Claude Code

Register the local marketplace from this checkout using [.claude-plugin/marketplace.json](.claude-plugin/marketplace.json) and [.claude-plugin/plugin.json](.claude-plugin/plugin.json). Claude Code loads [hooks/hooks.json](hooks/hooks.json), which calls `recast hook session-start --host claude` and `recast hook stop --host claude`.

```text
/plugin marketplace add /path/to/recast
/plugin install recast@recast-marketplace
```

### Codex

Point Codex at the repository's [.agents/plugins/marketplace.json](.agents/plugins/marketplace.json) and [.codex-plugin/plugin.json](.codex-plugin/plugin.json). Codex reads `./skills/` and [hooks/codex-hooks.json](hooks/codex-hooks.json), which calls `recast hook session-start --host codex` and `recast hook stop --host codex`.

### OpenCode

Install or reference [.opencode-plugin](.opencode-plugin/package.json) in your OpenCode configuration and link `skills/` into your skills directory. The `recast-opencode-plugin` ES module registers `experimental.chat.system.transform` and injects `recast hook session-start --host opencode` into system context. OpenCode has no Stop hook, so the `recast` skill runs `recast status --json` explicitly before advancing phases or ending a turn.

### Antigravity

Point Antigravity CLI at this repository root. It reads [plugin.json](plugin.json), [hooks.json](hooks.json), and `skills/`. The hooks dispatch `recast hook session-start --host antigravity` and `recast hook stop --host antigravity`.

## Pilot quickstart

Both Stage 1 pilot targets live outside the `recast` git repository. Each `fetch_target.py` script rejects any `--dest` equal to or inside the `recast` repository with exit code `2`.

1. **PuTTYgen `0.83`, `desktop:native`, `clean-room`.** Fetch the SHA-256 verified binary and follow [pilots/puttygen/PLAYBOOK.md](pilots/puttygen/PLAYBOOK.md).

```powershell
python pilots/puttygen/fetch_target.py --dest C:\work\targets\puttygen-0.83
```

2. **OWASP Juice Shop `v17.1.1`, `web`, `legacy-port`.** Clone the pinned tag and follow [pilots/juice-shop/PLAYBOOK.md](pilots/juice-shop/PLAYBOOK.md).

```powershell
python pilots/juice-shop/fetch_target.py --dest C:\work\targets\juice-shop-v17.1.1
```

## Run the test suite

Run the Rust CLI tests, Python bridge tests, and OpenCode shim tests from the repository root.

```powershell
cargo test --manifest-path cli/Cargo.toml
$env:PYTHONPATH = "bridges"; python -m pytest -p no:cacheprovider bridges/tests -v
node --test .opencode-plugin/index.test.mjs
```

## Documentation

- [CONTEXT.md](CONTEXT.md): canonical domain vocabulary shared across the CLI, schemas, hooks, and skills.
- [docs/specs/recast-stage1.md](docs/specs/recast-stage1.md): as-built Stage 1 architecture, schemas, CLI commands, and gate rules.
- [docs/adr/](docs/adr/): accepted architecture decision records (`0001` single-authority Rust hooks, `0002` loopback PyGhidra daemon, `0003` file-based `ui_check_cmd` contract).
- [docs/pilot-stage1-report.md](docs/pilot-stage1-report.md): Phase 1B pilot execution report for PuTTYgen and OWASP Juice Shop.
