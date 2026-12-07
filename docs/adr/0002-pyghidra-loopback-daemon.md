---
status: accepted
---

# Persistent PyGhidra bridge over local loopback HTTP JSON-RPC

The per-project PyGhidra bridge runs as a local HTTP JSON-RPC daemon bound strictly to `127.0.0.1` on an ephemeral port, authenticated with a random per-session 256-bit bearer token stored in `.recast/runtime/ghidra.json` with user-only file permissions.

## Considered options

- **OS-native IPC (Windows Named Pipes and macOS Unix domain sockets)**: Avoids a local TCP port, but requires diverging Rust and Python transport implementations and runs into Windows `AF_UNIX` quirks across Python versions.
- **Cold-start PyGhidra process per CLI command**: Simpler lifecycle, but forces a 15 to 45 second JVM and Ghidra project startup on every agent query during Study.

## Consequences

- Windows and macOS share one transport implementation in both Rust and Python.
- Recon pays the Ghidra headless analysis cost once and caches the project by binary SHA-256; Study queries finish in milliseconds.
- The daemon enforces an idle auto-shutdown timeout (default 30 minutes) and supports explicit `recast ghidra stop` plus automatic stale-PID cleanup.
