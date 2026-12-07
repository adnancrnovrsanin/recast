---
status: accepted
---

# Rust single-authority core for CLI and host hooks

All four AI hosts (Claude Code, Codex, OpenCode, and Antigravity CLI) invoke the compiled `recast` Rust binary (`recast hook session-start` and `recast hook stop`) rather than running standalone Node.js hook scripts that re-implement ledger parsing.

## Considered options

- **Node.js hook scripts mirroring Lucy**: Hooks would run before installing the Rust binary, but schema parsing, loop-guard hashing, and escalation rules would live in both Rust and JavaScript, risking silent drift and requiring Node on every host.
- **Python control plane**: Every SessionStart and Stop hook would pay Python interpreter startup and venv resolution overhead, and core workspace commands would break whenever the Python venv is incomplete.

## Consequences

- Ledger invariants, `migration` versus `study` gating, loop-guard hashing, and host dialect translation live in one Rust module.
- Host plugin directories contain only manifests, skills, and thin hook declarations, keeping Codex's per-hook bundle hash fast.
- Hooks fail open with a one-line diagnostic if `recast` is not installed on PATH.
