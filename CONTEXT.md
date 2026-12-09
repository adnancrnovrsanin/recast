# Recast

Recast drives iterative software replacement and targeted analysis starting from an existing application rather than clean source code. This glossary defines the canonical language shared across the CLI, schemas, hooks, and host skills.

## Language

### Target and configuration

**Target**:
The existing software being studied or replaced, identified by a local binary or bundle path, or by a web application described through any of a URL, source directories, Compose files, a running Compose project, or container images.
_Avoid_: Legacy app, old system, source app

**Profile**:
The top-level technology family of a Target (`desktop`, `web`, or later `game`) that determines doctor checks, triage rules, and verification oracles.
_Avoid_: Mode, preset, plugin type

**Subprofile**:
The concrete runtime variant inside a Profile (`desktop:native`, `desktop:dotnet`, `desktop:java`, `desktop:electron`, `desktop:pyinstaller`, `web`, or the web variants `web:static`, `web:node`, `web:python`, `web:jvm`, `web:dotnet`, `web:native`, `web:source`, `web:datastore`, `web:proxy`) selected during triage to activate only relevant adapters. For web Targets, each Component binds its own Subprofile.
_Avoid_: Flavor, backend type

**Component**:
One separately running process or datastore behind a web Target, such as a frontend, an API, a background worker, a database, a cache, or a reverse proxy, studied with its own Subprofile.
_Avoid_: Service, container, module, microservice, subsystem

**Stack**:
A runnable instance of the Target or the Candidate, made of one or more Components, that Recast starts, resets, and stops to observe behavior and run Parity Checks. A Stack is managed when Recast created it and unmanaged when it already existed.
_Avoid_: Environment, deployment, cluster

**Snapshot**:
A captured data state of a Target Stack's datastores, used to start a managed Target Stack from realistic data and to reset it quickly.
_Avoid_: Backup, dump, seed

**Project Mode**:
Whether a workspace runs a full multi-slice replacement loop driven by Recast (`migration`) or a single targeted investigation invoked from Lucy (`study`).
_Avoid_: Workflow mode, run type

**Isolation Mode**:
The information rule governing what Builder may read: `legacy-port` permits raw analysis notes from the Vault, while `clean-room` restricts Builder to technology-neutral specifications and fixtures.
_Avoid_: Privacy mode, sandbox mode

**Trust Level**:
The execution safety policy set on a Target: `prompt` requires explicit confirmation before launching or instrumenting the Target, `trusted` permits autonomous execution, and `sandbox-only` blocks local execution.
_Avoid_: Safety flag, permission mode

### Workflow and verification

**Recon**:
The shallow opening pass that identifies Target technology, maps subsystems, dependencies, and Crown Jewels, and produces the ordered Slice Queue without full decompilation.
_Avoid_: Full scan, discovery, deep analysis

**Candidate**:
The replacement implementation that Builder produces and Parity Checks compare against the Target.
_Avoid_: New app, clone, port, rewrite

**Exchange**:
One recorded HTTP request and its expected response, redacted and normalized, replayed in order against the Candidate (and against the Target to detect baseline drift).
_Avoid_: Request, call, test case, HAR entry

**Mask**:
A declared, reasoned rule that replaces exact comparison of one volatile value in an Exchange with a weaker check, such as matching type, pattern, or set membership.
_Avoid_: Ignore rule, exclusion, wildcard

**Crown Jewel**:
A proprietary algorithm, formula, state machine, or binary or wire format inside the Target whose exact behavior must be extracted into a neutral specification and golden input-output vectors.
_Avoid_: Core logic, secret logic

**Slice**:
One vertical unit of Target behavior that progresses through `planned`, `study`, `decide`, `build`, `check`, `verified`, and `reopened`.
_Avoid_: Task, ticket, feature, module

**Slice Queue**:
The ordered list of Slices produced by Recon, grouped for Milestone pauses and dependency ordering.
_Avoid_: Backlog, roadmap

**Claim**:
A single falsifiable statement about Target behavior stored in the Ledger with status `proven`, `inferred`, `unknown`, `waived`, or `refuted`.
_Avoid_: Assumption, finding, fact, note

**Evidence**:
An immutable artifact stored in the Vault, such as a decompiled function excerpt with address, a Frida trace, a HAR capture, a database diff, or a golden input-output vector, linked to one or more Claims by hash.
_Avoid_: Proof, log, dump

**Decision**:
An explicit classification made during Decide for each behavior item in a Slice: `parity` for strict 1:1 reproduction, `improve` for intentional redesign, or `drop` for removal.
_Avoid_: Scope tag, spec choice

**Ledger**:
The canonical JSON record of Evidence, Claims, Decisions, and Slice states inside a workspace, from which Recast generates readable Markdown views.
_Avoid_: Log, report, gate file

**Vault**:
The isolated directory inside a workspace holding raw decompilations, traces, captures, and legacy snapshots that Builder may not read in `clean-room` Isolation Mode.
_Avoid_: Cache, dumps, raw artifacts

**Milestone**:
A planned human review pause (after Recon, after the first Slice, or at configured slice-group limits) or an automatic **Escalation** pause triggered by more than three consecutive Parity Check mismatches or by a refuted `proven` Claim.
_Avoid_: Phase, stage, checkpoint

**Parity Check**:
A declarative command and fixture set declared on a Slice (plus an optional external UI check command) that returns exit `0` for match, `1` for behavioral or visual mismatch, and `2` for tool or runtime error.
_Avoid_: Smoke test, unit test
