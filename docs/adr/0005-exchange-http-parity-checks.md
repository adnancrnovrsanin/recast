---
status: accepted
---

# Exchange-based HTTP Parity Checks with reasoned Masks

Recast checks web behavior by replaying recorded `Exchanges` (one HTTP request and its expected response, redacted) against the `Candidate` and comparing each response with the recording. Volatile values (ids, timestamps, tokens) are handled by `Masks`, and every `Mask` carries a reason. The check is an ordinary `CheckSpec`: `command` replays against the `Candidate` `Stack`, and `baseline_command` replays against the `Target` `Stack` and is compared with `baseline.golden`. No new `CheckKind` exists.

## Considered options

- **Adopt Keploy, GoReplay, or `replayer`**: Each ships its own capture format, runtime, and noise handling, and none can state why a value is excluded from comparison. Recast needs redaction, secret placeholders, and a reason on every weakened comparison in files that the Builder reads.
- **Compare whole responses exactly and re-record when they drift**: A single timestamp or generated id fails every run, so the check teaches the Analyst to stop trusting it.
- **Ignore lists and wildcards**: They hide what was weakened and why. A reviewer cannot tell a deliberate `Mask` from a gap.

## Decision

- **Masks.** A `Mask` is `{pointer, match, reason}`. Matchers are `type`, `present`, `unordered`, `date-shaped`, `any`, `regex:<pattern>`, and `approx:<epsilon>`. A `Mask` whose target is missing from the response reports a mismatch (`mask target missing`), except `present`, which requires the key. A missing key never passes silently. In transcripts (`--emit-transcript` / `baseline.golden`), every value matcher including `approx:<epsilon>` renders as `"<masked>"` so valid jitter never triggers `baseline_unstable`.
- **The `"<masked>"` rule.** Import writes the string `"<masked>"` for a masked string value, and the fixture loader requires a value `Mask` with a reason for every `"<masked>"`. Under a `type` `Mask`, `"<masked>"` means the actual value must be a JSON string. A masked number, boolean, or object keeps its recorded value in `expect`, and `type` takes its type from that value. The alternative, treating `"<masked>"` as "any type", would widen the check silently. The cost is that an Analyst who writes `"<masked>"` for a numeric id gets a type mismatch on the `Target` until the recorded value is restored.
- **Baseline stability.** When `baseline_command` output differs from `baseline.golden`, `check_runner` runs it once more. If the two runs differ from each other, the result is exit `2` (`baseline_unstable`) with no routing and no change to `consecutive_check_failures`. If both agree and differ from the golden, the Stage 1 drift rule routes to the Analyst. The baseline stability rule applies to every `baseline_command`, not only HTTP ones, so an unstable `Target` never blames the Builder.
- **Secret scrubbing at the output sinks.** Comparison runs on the raw response. Every string that reaches a mismatch report, transcript line, or error is scrubbed afterwards against every secret the run resolved, including percent-, JSON-, and HTML-escaped forms. The parity verdict never depends on scrubbing.
- **Integer precision limit.** Integers compare exactly only when both values fit a 64-bit integer (`i64` or `u64`). Recast does not enable `serde_json`'s `arbitrary_precision`, so an integer beyond `u64` is read as a floating-point number, and two such integers that differ only in low digits compare equal. The spec asked for arbitrary-precision decimal comparison; this ADR records the narrower behavior. A fixture that depends on larger integers uses a `regex` `Mask` or `text_contains`.

## Consequences

- Fixtures are reviewable: every weakened comparison has a pointer, a matcher, and a reason, and `http check-add --strict` refuses weak (HTML) Exchanges that lack `text_contains`.
- `http probe` replays twice against a reset `Target` `Stack` and reports the locations that differed, so Masks come from evidence and not from guesses.
- Recording and import are separate steps. The raw HAR stays in the `Vault` because it holds unredacted tokens, and the redacted Exchange file is the only copy the Builder sees.
- `http replay` exits `0` on a match, `1` on a mismatch or a `Candidate` that does not become healthy, and `2` on a transport, trust, or fixture error, following the three-code contract.
- Very large integer identifiers can hide a difference until the limit is lifted in a later release.
