---
status: accepted
---

# File-based `ui_check_cmd` contract separating Recast from Lucy's vision gate

Recast does not embed a vision model or screenshot critic. Instead, a project optionally configures `ui_check_cmd`, which Recast invokes as `<ui_check_cmd> --input <request.json>` and expects a single versioned JSON object on stdout plus exit code `0` (pass), `1` (visual mismatch), or `2` (tool or runtime error).

## Considered options

- **Positional CLI arguments (`<baseline> <candidate> <rubric>`)**: Harder to extend with viewport, slice context, isolation mode, or schema versioning without breaking existing commands.
- **JSON over stdin**: Harder to debug and replay manually on Windows and macOS shells compared to inspecting a concrete request JSON file written under the slice run directory.

## Consequences

- Lucy's two-layer UI vision gate (`skills/look/scripts/look-compare.mjs`, Lucy ADR-0028) implements this frozen version 1 contract in the `lucy` repository with zero code coupling to Recast.
- Tool errors (`exit 2`) stay distinct from parity mismatches (`exit 1`) so broken credentials or missing model providers never trigger a false Builder retry loop or a check-failure escalation.
