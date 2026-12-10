# Recast Stage 3 specification (Phase A as built; Phases B & C planned)

Date: 2026-12-10
Status: Phase A implemented (merged on `master`); Phases B and C planned
Builds on: [docs/specs/recast-stage1.md](recast-stage1.md), [docs/specs/recast-stage2.md](recast-stage2.md), [CONTEXT.md](../../CONTEXT.md)

## Problem statement

A Stage 2 web `Target` is a URL. Recast watches it from outside through Playwright CDP and mitmproxy HAR captures and has no model of what runs behind that URL. Real web applications are several processes: a frontend, one or more APIs, workers, a database, a cache, and a reverse proxy, often wired together with Docker Compose and sometimes started by hand (`npm run dev` against a locally installed Postgres).

Recast targets three situations, in priority order:

1. **Local app with source (Phase A — implemented).** The user owns the code, runs it locally, and wants it rebuilt in another stack or architecture under `Evidence` and `Ledger` discipline.
2. **Deployed Compose stack without source (Phase B — planned).** A stack runs on a server or workstation from built images, and the source is gone, unavailable, or untrusted. Each process is extracted, decompiled, and studied the way Stage 2 handles desktop binaries.
3. **Public URL (Phase C — planned).** A web app observed only from a browser.

Stage 2 already holds the per-runtime analysis machinery (ILSpy, CFR, `.pyc` inspection, Ghidra and `rea` for native code, JavaScript inspection, `tshark`). `rea` 7.x adds JavaScript application reconstruction, source recovery, Go and Rust binary metadata, managed PE member inspection, OpenAPI JSON and GraphQL contract inspection, HAR inspection, and static-versus-observed endpoint comparison. Stage 3 makes those tools reachable per `Component` behind a web `Target` and adds replayable HTTP `Parity Checks`, technology-neutral datastore schema checks, and isolated managed `Stacks`.

## Goals

- Accept a web `Target` described by any combination of a running URL, one or more source directories, Compose files, a running Compose project (Phase B), image references (Phase B), and image archives (Phase B).
- Model the processes behind a web `Target` as `Components`, each studied with a `Subprofile` that reuses the Stage 2 deep modules.
- Start the `Target` and the `Candidate` as managed `Stacks` in a known data state, whether they run under Compose or as plain commands, without ever touching the user's own running deployment.
- Record behavior once, replay it as HTTP `Parity Checks` built from `Exchanges`, and check data schemas in a technology-neutral model.
- Keep the Stage 1 and Stage 2 contracts intact: the `0`/`1`/`2` exit codes, `schema_version: 1` documents with additive optional fields only, the `trust_guard` gate, `Vault` isolation, and the `ui_check_cmd` contract.

## Non-goals

Kubernetes, Helm, Docker Swarm, serverless platforms, and mobile backends. Migrating production data from the `Target` database into the `Candidate` database (Stage 3 aligns both `Stacks` on the same logical seed data, which is a test fixture, not a migration). WebSocket, gRPC, and server-sent event replay (recorded as `Evidence` only). OAuth flows against external identity providers beyond replaying first-party sessions. Static schema extraction from imperative migration code (Alembic, Django, EF Core, Knex, TypeORM). OS-enforced clean-room sandboxing (still v2).

## Accepted decisions

1. **Delivery order: Phase A, then B, then C.** Phase A (implemented) covers source, running apps, `Stacks`, Snapshots, and HTTP and schema `Parity Checks`. Phase B (planned) covers deployed stacks and images without source. Phase C (planned) covers public URLs.
2. **Naming: keep the `desktop:*` keys.** Runtime-specific analysis for web `Components` uses new `web:*` `Subprofiles` that compose the Stage 2 deep modules (see [ADR-0006](../adr/0006-web-subprofiles-compose-stage2-modules.md)).
3. **Managed `Target` Compose Stacks layer an override file.** Instead of generating a full replacement Compose file (which would have to copy env values), `stack set target --kind compose` writes `.recast/stacks/target/override.yaml` using Compose `!reset`/`!override` tags (requiring Compose ≥ 2.24.4) layered over the user's Compose files (see [ADR-0007](../adr/0007-managed-stacks-and-snapshots.md)).
4. **Environment variables: names by default.** Values never reach `.recast/` outside raw HAR files in `.recast/vault/web_har/` (and, in Phase B, `.recast/vault/components/<id>/env.json` only with `--include-env-values`). Recast reads replay secrets in-process from `RECAST_SECRET_<NAME>` or `.recast/secrets.local.env`, or lets containers expand env vars internally without persisting them.
5. **Image extraction (Phase B):** Rust reads `docker save` and OCI archives and verifies every blob (`tar`, `flate2`, `ruzstd`), with `docker cp` as fallback (ADR-0004 reserved for Phase B).

Canonical glossary entries (`Component`, `Stack`, `Snapshot`, `Candidate`, `Exchange`, `Mask`, and amended `Target` and `Subprofile`) live in [CONTEXT.md](../../CONTEXT.md). `Subsystem` stays an analysis grouping inside one `Component`; Docker's word "service" appears only in Compose-referencing fields (`compose_service`).

## What the user does

The `/recast` intake asks web `Targets` which sources exist and maps answers to `recast init` flags. Any source flag (`--source-dir` or `--compose-file`) implies `--kind web`, and `--target` becomes optional when one is present.

| Situation | Typical answers | Resulting `init` |
|-----------|-----------------|------------------|
| Local app with source, Compose (Phase A) | URL, source folder, Compose file | `--target http://127.0.0.1:3000 --source-dir D:\code\shop --compose-file D:\code\shop\compose.yaml` |
| Local app with source, no Compose (Phase A) | URL, source folders, start command | `--target http://127.0.0.1:5173 --source-dir D:\code\shop-web --source-dir D:\code\shop-api`, then `recast stack set target --kind command ...` |
| Deployed stack on this machine (Phase B) | running Compose project | `--compose-project shop` (+ `--target <url>`) |
| Deployed stack on a server (Phase B) | image archives or Docker context | `--image-archive api.tar --image-archive web.tar` or `--docker-context prod-ssh --compose-project shop` |
| Public URL (Phase C) | URL only | `--target https://example.com` |

When the user supplies their own source, the intake recommends `legacy-port`, so the Builder may read that code, while still allowing `clean-room`.

## Architecture

Stage 3 keeps the single-authority Rust control plane ([ADR-0001](../adr/0001-rust-single-authority-hooks.md)). Docker, Compose, `rea`, `git`, and database clients run as external CLIs through the `CommandRunner` seam with explicit argument vectors (passing paths with spaces and Windows drive letters as single argv elements). Runtime detection, Exchange import and replay, Snapshot bookkeeping, and schema normalization run in Rust using `ureq` 2.x (`tls`, `cookies`). The existing Python bridges gain a headed HAR recording action (`web_cdp` `har_record`) and reverse-proxy mode (`web_proxy` `mode: "reverse:<url>"`, `parse_contracts: false`, and an in-process `recast_autoshutdown.py` addon so `mitmdump` flushes `hardump` cleanly on Windows and Unix). No new Python bridge module is added.

### Deep modules (Phase A as built)

- **`docker_io` (`cli/src/docker_io/`)**: the sole builder of `docker` argument vectors (`compose_version`, `compose_config`, `compose_up`, `compose_down`, `compose_exec`, `compose_cp`, `compose_logs`, `compose_ps`, `daemon_available`, plus `parse_compose_version`). Applies `--context` uniformly, maps non-timeout runner errors to `DockerUnavailable` (passing `Timeout` through), and returns an **allowlisted projection** (`ComposeModel`): env names, ports (`published` accepts string or integer), `depends_on`, `networks`, volume targets/kinds/sources, image refs, build contexts, profiles, `healthcheck` bool, and label keys, plus label values only for `com.docker.compose.*`, `traefik.*`, and `org.opencontainers.image.*` whose key does not contain `pass`, `token`, `secret`, `key`, `auth`, or `users` (case-insensitive). `command` and `entrypoint` arguments pass through `redact_args` (masking `://userinfo@`, inline secret flags, and space-separated secret flags). `url_host` strips `?`/`#` before authority parsing so path/query `@` tokens cannot bypass external-dependency gates.
- **`components` (`cli/src/components/`)**: `discover_components(&TargetSources, Option<&DockerCli>)`, `detect_runtime(&ArtifactView) -> RuntimeDetection`, `resolve_wrapper`, `scope::resolve_component` / `artifact_root`, `inventory` (`source_inventory`, `read_excerpt`, `find_api_contracts`, `build_inventory`, `python_inventory`, `package_inventory`), and `coverage` (`build_coverage`, `sensitive_files`).
- **`stacks` (`cli/src/stacks/`)**: `StackEnv`, override generation (`generate.rs`, `yaml.rs`), process launcher with Windows handle-inheritance suppression and `Some == Some` process identity verification (`process.rs`), health polling (`health.rs`), `command_stack.rs`, `compose_stack.rs` (gated by `StackOp`), and `snapshot.rs`.
- **`datastore` (`cli/src/datastore/`)**: neutral schema model (`model.rs`), static parsers for SQLite (`sqlite_schema.rs`), Prisma, Rails `schema.rb`, SQL DDL, and Flyway `V<n>__`/`R__` migrations (`declarative.rs`), schema diff (`diff.rs`), live Postgres/MySQL/SQLite dumps (`live.rs`), and filtered `seed_export` with a strict whitelisted `--where` grammar (`seed.rs`).
- **`http_parity` (`cli/src/http_parity/`)**: `Exchange`/`Mask`/`Body` model and loader (`model.rs`), comparison and canonical transcripts (`compare.rs`), `WorkspaceSecrets` (`secrets.rs`), sequential replay with cookie jar, origin rewriting, and compiled per-character-encoding output-sink `Scrubber` (`replay.rs`), HAR importer (`import.rs`), and volatility probe (`probe.rs`).
- **`profile_registry` additions**: `WebComponentAdapter` (`cli/src/profile_registry/web_components.rs`) registers the nine `web:*` keys. `ActionContext` keeps its Stage 2 fields; `web:*` actions resolve the `Component` from `params["component"]` (defaulting to the sole matching `Component`, failing exit `2` when omitted with zero or multiple candidates, and exit `1` `NotFound` for an unknown ID). Per-`Component` static Recon probes run through `component_recon_probe(ctx, component)`. `WebComponentAdapter::probe_tools` delegates directly to `run_doctor(self.key, ...)`. `WebAdapter` (`web.rs`) adds `har_record` (dynamic, trust-gated), `har_to_exchanges` (offline, enforcing `workspace_root` `PathTraversal` containment on `out`/`.report.json` and rejecting relative `..`/`.recast/secrets.local.env` on `har`), and `rea_har_inspect`, and gates `recon_probe` `web_cdp` on `target.sources.url`.
- **`rea` (`cli/src/profile_registry/rea.rs`)**: enforces `rea >= 7.0.0`, discovers `rea` via `ToolProbe::which` only, stores Evidence bundles under `.recast/vault/rea/`, and implements `api_contract_inspect`, `rea_js_analyze`, `rea_har_inspect`, and `rea_endpoints_compare`. `rea_endpoints_compare` extracts and splices raw `"records"` JSON slices byte-for-byte (without `f64` round-tripping) so `rea` 7.0.0 `evidence_id` hashes stay intact on high-precision HAR timing floats.
- **`check_runner` & `trust_guard` changes**:
  - `CommandRequest` adds `env: Vec<(String, String)>` layered via `Command::envs`.
  - `trust_guard::CONFIRM_TARGET_EXEC_ENV = "RECAST_CONFIRM_TARGET_EXEC"` (`"1"`), `confirmation_from`, and `confirmation_from_process` are used by every CLI command that accepts `--confirm-target-exec`. After `trust_guard` authorizes a `baseline_command`, `check_runner` passes `RECAST_CONFIRM_TARGET_EXEC=1` to that child.
  - **Baseline stability:** when baseline output differs from `baseline.golden`, `check_runner` runs `baseline_command` once more. If the second run errors or exits non-zero, it returns a `tool_error` (exit `2`). If the two runs differ after CRLF→LF normalization, it returns exit `2` (`error_code: "baseline_unstable"`) with no routing and no change to `consecutive_check_failures`. If both agree and differ from the golden, Stage 1 drift routing routes to `analyst`.
- **`spec_linter` & `cli/workflow.rs`**: in `clean-room`, `workflow_engine` rejects any absolute path under `target.sources.source_dirs` (`source_dir_path`), and `cli/workflow.rs` (`slice build`) rejects any ≥2-segment relative path from `source_inventory` `Evidence` (`source_file_path`), failing closed (`SchemaInvalid`, exit `2`) on unreadable inventory JSON.
- **`oci` (`cli/src/oci/`, Phase B — planned)**: pure-Rust `tar`/`flate2`/`ruzstd` archive reader, verifier, and layer flattener.

### Data flow

1. **Init.** `recast init` stores `target.sources` and writes `.recast/.gitignore` (`vault/\ncache/\nsecrets.local.env\n`). `target.location` holds explicit `--target` when given, else the first Compose file, else the first source directory.
2. **Triage preview.** `recast recon --triage-only` adds `components_preview` for web `Targets` from Compose config and source scans without writing `components.json` or starting containers. If Compose/Docker fails during preview, triage and auto-binding still succeed (exit `0`) with `components_preview` omitted and `components_preview_error: {code, message}`.
3. **Doctor.** `recast doctor --components` checks the union of tools required by the discovered (or previewed) `Components` according to their `Subprofile` and `origin.kind`.
4. **Component discovery & acquisition.** `recast component discover` writes `.recast/components.json` (preserving prior `role`, `subprofile`, and `datastore` edits from `component set` for existing IDs, refusing after Recon). `recast component acquire <id>` records Git commit (with `-c core.fsmonitor=false --no-optional-locks`), dirty flag, and SHA-256 file inventory as `source_inventory` `Evidence` without copying the tree. (Phase B adds image acquisition into `.recast/vault/components/<id>/rootfs/` and `--include-env-values`.)
5. **Stack setup.** `recast stack set target ...` writes `.recast/stacks/target/override.yaml` (Compose) or persists command config, showing the override path, `port_map`, `origins`, and `unacknowledged_external` before the first `up`.
6. **Record.** `recast http record --side target` resets the managed `Target` `Stack`, captures a HAR via headed Chromium (`browser`) or concurrent reverse proxies (`proxy`), saves the raw HAR under `.recast/vault/web_har/`, imports redacted Exchanges into `.recast/exchanges/<name>.json`, and runs a 2-run volatility probe.
7. **Survey and Recon.** `recast recon --input` validates draft `slices[].components` against known `Components`, commits `components.json` if not yet saved, runs static `component_recon_probe` per `Component`, builds the coverage table (`contract`, `frontend`, `observed`) and `sensitive_files`, writes `recon.json` and `recon.md`, and pauses at `after_recon`.
8. **Slices.** Study uses `web:*` actions, Exchanges, schemas, and `seed.json`. Build produces the `Candidate` and its `Stack` (`recast stack set candidate`). Check runs HTTP, schema, and UI `Parity Checks` against the `Candidate` `Stack`, with `baseline_command` replays against the `Target` `Stack` for drift and stability.

## Schemas

All documents stay on `schema_version: 1`. Every new field is optional with `#[serde(default)]` and `skip_serializing_if`, so Stage 1 and Stage 2 `project.json`, `slice.json`, and `recon.json` files load unchanged.

### `project.json` additions

```json
{
  "target": {
    "kind": "web",
    "location": "http://127.0.0.1:3000",
    "trust": "prompt",
    "sources": {
      "url": "http://127.0.0.1:3000",
      "source_dirs": ["D:/code/shop"],
      "compose_files": ["D:/code/shop/compose.yaml"],
      "compose_env_file": "D:/code/shop/.env"
    }
  },
  "stacks": {
    "target": {
      "kind": "compose",
      "compose_files": ["D:/code/shop/compose.yaml", ".recast/stacks/target/override.yaml"],
      "compose_env_file": "D:/code/shop/.env",
      "project_name": "recast-t-3f9a1c",
      "origins": { "api-8080": "http://127.0.0.1:41000" },
      "port_map": { "api:8080": 41000 },
      "reset": "restore",
      "snapshot": "baseline",
      "external_env": ["PAYMENTS_API_URL"],
      "acknowledged_external": ["PAYMENTS_API_URL"]
    },
    "candidate": {
      "kind": "compose",
      "compose_files": ["candidate/compose.yaml"],
      "project_name": "recast-c-3f9a1c",
      "origins": { "api-8080": "http://127.0.0.1:41100" },
      "reset": "recreate",
      "seed": { "component": "api", "argv": ["node", "scripts/seed.js", "/fixtures/seed.json"] },
      "borrowed": ["frontend"]
    }
  }
}
```

A `command`-kind `Stack` replaces the Compose fields with:

```json
{
  "kind": "command",
  "cwd": "D:/code/shop-api",
  "start": ["npm", "run", "start"],
  "stop": null,
  "reset_command": ["npm", "run", "db:reset"],
  "seed": { "argv": ["npm", "run", "db:seed"] },
  "env_file": null,
  "health_url": "http://127.0.0.1:3000/health",
  "origins": { "app": "http://127.0.0.1:3000" },
  "datastore_dsn_env": "DATABASE_URL",
  "wait_timeout_secs": 120
}
```

- `project_name` defaults to `recast-t-<id6>` / `recast-c-<id6>`, where `<id6>` is the first six hex characters of SHA-256 of the canonical workspace path string (with `/` separators).
- `managed` defaults to `true`; `managed: false` represents an unmanaged/attached Stack.
- `stop` accepts `null` or an argv array.
- `reset` defaults to `recreate`; `restore` loads the configured `snapshot`.

### `.recast/components.json`

```json
{
  "schema_version": 1,
  "components": [
    {
      "id": "api",
      "role": "api",
      "subprofile": "web:jvm",
      "runtime": { "language": "java", "framework": "spring-boot", "evidence": ["file:pom.xml"] },
      "origin": { "kind": "compose_build", "compose_service": "api", "source_dir": "D:/code/shop/api" },
      "artifact_root": "D:/code/shop/api",
      "ports": [{ "container": 8080, "published": 8081, "protocol": "tcp" }],
      "depends_on": ["db"],
      "env_names": ["SPRING_DATASOURCE_URL", "JWT_SECRET"],
      "volumes": [{ "target": "/data", "kind": "volume" }],
      "healthcheck": true
    }
  ]
}
```

- `role`: `frontend`, `api`, `worker`, `datastore`, `broker`, `proxy`, `job`, or `unknown`.
- `origin.kind`: `source_dir`, `compose_build`, `image`, `image_archive`, `container`, or `url`.
- `datastore`: `{ "engine": "postgres", "version": "17", "path": null }` (`path` holds the SQLite host path for `command` Stacks / source origins or container path for Compose Stacks). Adjustable via `recast component set <id> --role ... --subprofile ... --datastore-engine <engine> --sqlite-path <path>`.
- `env_names` never carries values.

### `slice.json`, Recon draft, and `recon.json`

- `SliceRecord` adds `components: Vec<String>` (serde default, omitted when empty).
- Recon draft `slices[]` accept `components` on web `Targets`; unknown `Component` IDs fail Recon with exit `2` (`schema_invalid`).
- `recon.json` adds optional `components` (`id`, `role`, `subprofile`, `origin`), `component_subsystems: BTreeMap<String, Vec<SubsystemSummary>>` (`SubsystemSummary` unchanged), `topology` (`depends_on` edges in Phase A; proxy routes in Phase B), `coverage`, `coverage_note`, and `sensitive_files`.

### Exchange fixture (`exchanges.json`)

```json
{
  "schema_version": 1,
  "recorded_origins": { "app": "http://127.0.0.1:41000", "api": "http://127.0.0.1:41001" },
  "exchanges": [
    {
      "id": "x001-login",
      "origin": "api",
      "request": {
        "method": "POST",
        "path": "/auth/login",
        "headers": { "content-type": "application/json" },
        "body": { "json": { "email": "demo@shop.test", "password": "${secret:DEMO_PASSWORD}" } }
      },
      "captures": [{ "name": "token", "from": "body", "pointer": "/accessToken" }],
      "expect": {
        "status": 200,
        "headers": { "content-type": "application/json" },
        "body": { "json": { "accessToken": "<masked>", "user": { "id": 42, "email": "demo@shop.test" } } }
      },
      "masks": [
        { "pointer": "/accessToken", "match": "type", "reason": "Correlated value reused by x002-create-order" },
        { "pointer": "/user/id", "match": "type", "reason": "Server-generated identifier" }
      ],
      "weak": false
    }
  ]
}
```

- `origin` selects a key from the `Stack`'s `origins`. Absolute URLs in request bodies and in `Location`, `Origin`, and `Referer` headers are rewritten through the origin map.
- `body` is `{ "json": ... }`, `{ "text": "..." }`, `{ "form": [[k, v], ...] }`, `{ "base64": "...", "sha256": "..." }` (flat representation), or absent.
- `${name}` substitutes captures in path, query values, headers, form values, text bodies, and JSON string leaves. `${secret:NAME}` resolves at replay time from `RECAST_SECRET_<NAME>`, then `.recast/secrets.local.env`, and is never written to the `Vault`, `Ledger`, transcripts, or reports. An unresolved reference fails with exit `2` (`exchange_unresolved`).
- `captures[].from`: `body` (JSON pointer), `header`, `cookie`, or `text` (regex with one capture group). Each replay run keeps one cookie jar.
- `masks[].match`: `type`, `regex:<pattern>`, `present`, `unordered`, `approx:<epsilon>`, `date-shaped`, or `any` (discouraged; listed in replay reports). `reason` is required and non-empty; `pointer` starts with `/` and accepts `*` for array-index segments.
- **The `"<masked>"` rule (ADR-0005):** every `"<masked>"` leaf in `expect.body.json` must be covered by a reasoned value-matcher Mask. Under `type`, `"<masked>"` requires a JSON string; non-string values (like numeric IDs) keep their recorded value in `expect` so `type` checks their JSON type. A Mask pointer missing from the response always reports `mask target missing` (including when absent on both sides), except `present`, which requires the key.
- `weak: true` marks thin Exchanges (such as `text/html` without `text_contains`). Non-weak `text/html` expectations require `text_contains`. `http check-add` warns on weak Exchanges and refuses them under `--strict`.

## Component discovery and runtime detection

### Discovery sources

- **Compose files (Phase A):** `docker compose --profile "*" -f <files...> [--env-file <f>] config --format json` (works without a running daemon). Services whose `build.context` lies inside a source directory get `origin.kind: compose_build`; image-only services get `origin.kind: image` (acquired in Phase B). Missing interpolation variables become `compose_invalid` naming the variable and suggesting `--compose-env-file`.
- **Source directories (Phase A):** reads workspace manifests (`package.json` `workspaces`, `pnpm-workspace.yaml`, `nx.json`, `turbo.json`, `go.work`, Cargo `[workspace]`, Maven `<modules>`, Gradle `settings.gradle*`, `*.sln`) to enumerate app roots; without a manifest, scans to depth 4 for app-root markers (`pom.xml`, `build.gradle*`, `*.csproj`, `*.sln`, `package.json`, `pyproject.toml`, `requirements*.txt`, `setup.py`, `go.mod`, `Cargo.toml`, `composer.json`, `Gemfile`, `mix.exs`, `index.html`), skipping `node_modules`, `.git`, `vendor`, `target`, `bin`, `obj`, `.venv`, and `dist`/`build` when a sibling `src` exists. Missing or unreadable source dirs yield no roots (discovery continues; `init` validates existence). Multiple `source_dirs` merge into one sorted `Component` list.
- **Running Compose project (Phase B)** and **image references/archives (Phase B):** planned.

### Runtime detection

`detect_runtime` reads an `ArtifactView` (optional source/rootfs tree + optional image config), resolves one level of wrapper (`tini --`, `dumb-init`, `sh`/`bash -c`, entrypoint script final `exec`), and evaluates rules in priority order (recording fired evidence):

1. **Datastore or broker (`web:datastore`)**: image repository basename in `postgres`, `postgis`, `mysql`, `mariadb`, `mongo`, `redis`, `valkey`, `memcached`, `elasticsearch`, `opensearch`, `rabbitmq`, `kafka`, `nats`, `minio`.
2. **Proxy (`web:proxy`)**: `nginx`, `traefik`, `caddy`, `haproxy`, or `envoy` images (`web:static` with role `frontend` when `*.js` exists in the tree).
3. **JVM (`web:jvm`)**: `pom.xml`, `build.gradle*`, `*.jar`/`*.war`, `BOOT-INF/`/`WEB-INF/`, or `java` entrypoint (`spring-boot` detected from `spring-boot` or `org.springframework.boot`).
4. **.NET (`web:dotnet`)**: `*.csproj`, `*.sln`, `*.runtimeconfig.json`, or `dotnet <x>.dll` entrypoint (`aspnetcore` from Web/AspNetCore SDK).
5. **JS/TS (`web:node`)**: `package.json` or `node`/`npm`/`pnpm`/`yarn`/`bun`/`next` entrypoint; framework matched across `dependencies` and `devDependencies` (Vite/Next/Angular/CRA -> `frontend`).
6. **Python (`web:python`)**: `pyproject.toml`, `requirements*.txt`, `setup.py`, `*.py`, or Python/WSGI/ASGI/Celery entrypoint.
7. **Native (`web:native`)**: `go.mod` or `Cargo.toml` (Phase A); ELF/PE entrypoint binary markers in Phase B.
8. **Other interpreted source (`web:source`)**: `composer.json`/`*.php`, `Gemfile`, `mix.exs`.
9. **Static frontend (`web:static`)**: `index.html` plus `*.js` without a server runtime.
10. **Dockerfile `FROM` fallback**: if Rules 1–9 did not match and a root-level `Dockerfile` or `Containerfile` has a final `FROM <image>` matching a datastore, broker, or proxy image (e.g., custom-built `FROM postgres:17-alpine`), classifies it with `dockerfile:from:<base>` without hijacking multi-stage app source trees.
11. **Unknown**: `web:source` with role `unknown`.

## Component Subprofiles

Every `web:*` adapter implements `ProfileAdapter`, resolves `component` from `--params`, omits desktop-only actions (`ui_tree*`), and delegates `probe_tools` to `run_doctor(self.key, ...)`.

**Shared source actions on every `web:*` adapter (Phase A):**

- `source_inventory`: file list with sizes and SHA-256 hashes (skipping dependency directories and `.recast`).
- `source_read`: bounded excerpts (default 400 lines, clamped 1..=2000, capped 64 KiB) with path, line range, and SHA-256, stored in the `Vault`. Rejects paths outside `artifact_root` and rejects `.recast` case-insensitively and through links/junctions (`PathTraversal`, exit `2`).
- `api_contract_inspect`: `rea inspect-api-contract` on OpenAPI JSON (`openapi.json`, `swagger.json`, `*.openapi.json`) or GraphQL SDL (`*.graphql`) files.

**Runtime-specific actions:**

| Subprofile | Phase A (implemented) | Phase B (planned) | Phase C (planned) | Reuses |
|------------|-----------------------|-------------------|-------------------|--------|
| `web:node` | `package_inventory`, `rea_js_analyze`, `rea_endpoints_compare` | `js_recover` on built server bundles | `node_inspect` (dynamic) | `rea` |
| `web:python` | `python_inventory` | `pyc_inspect` | none | `pyinstaller` inspector |
| `web:jvm` | `build_inventory` (Maven/Gradle) | `jar_list`, `jar_manifest`, `jar_extract`, `cfr_decompile`, `classes_jar_synthesize` | none | `java_cfr` |
| `web:dotnet` | `build_inventory` (`*.csproj`) | `ilspy_list_types`, `ilspy_decompile`, `ilspy_il`, `rea_managed_inspect` | none | `dotnet_ilspy`, `rea` |
| `web:native` | `build_inventory` (`go.mod`, `Cargo.toml`) | `rea_go_inspect`, `rea_rust_inspect`, `rea_analyze`, `recast ghidra`, container `frida_runner` | none | `desktop_native`, `rea` |
| `web:source` | (shared actions only) | none | none | none |
| `web:static` | (shared actions only) | `bundle_list`, `sourcemap_unpack`, `js_recover`, `rea_js_analyze` | same, on captured scripts | `rea` |
| `web:datastore` | `schema_from_declarative` (static), `sqlite_schema` (static), `schema_dump` (dynamic), `seed_export` (dynamic) | Mongo and Redis sampling | none | `datastore`, `rusqlite` |
| `web:proxy` | (shared actions only) | `proxy_routes` | none | none |
| `web` | `har_to_exchanges`, `rea_har_inspect`, `web_proxy_parse_har`; `web_cdp`, `web_proxy_record`, `har_record` (dynamic) | `component_capture` (dynamic) | `web_bundle_analyze` (dynamic), `web_scripts_export` | `web_cdp`, `web_proxy`, `tshark` |

## `rea` integration

`rea` flags differ per command; the runner requires `rea >= 7.0.0`, passes `--json` everywhere, and passes `--evidence_output` (into `.recast/vault/rea/`) and `--detail summary` where accepted:

| Action | `rea` command | Phase / Notes |
|--------|---------------|---------------|
| `api_contract_inspect` | `inspect-api-contract <path> --json` | Phase A; OpenAPI JSON or GraphQL SDL |
| `rea_js_analyze` | `analyze-javascript-application <dir> --semantic-analysis structure-only\|complete --detail summary --evidence_output <vault> --json` | Phase A |
| `rea_har_inspect` | `inspect-web-network-capture <har> har --detail summary --evidence_output <vault> --json` | Phase A |
| `rea_endpoints_compare` | `compare-static-and-observed-endpoints <input.json> --detail summary --evidence_output <vault> --json` | Phase A; splices raw JSON records byte-for-byte to preserve `evidence_id` hashes |
| `js_recover`, `pyc_inspect`, `rea_go_inspect`, `rea_rust_inspect`, `rea_managed_inspect`, OCI cross-check | see Phase B plan | Phase B |
| `web_bundle_analyze`, `web_scripts_export` | see Phase C plan | Phase C |

## Stacks

### Commands (Phase A as built)

- `recast stack set <side> --kind compose --compose-file <f>... [--compose-env-file <f>] [--origin key=url]... [--seed-component <svc>] [--seed-cmd <arg>]... [--reset recreate|restore] [--snapshot <name>] [--ack-external <name>]... [--borrowed <id>]...`
- `recast stack set <side> --kind command --cwd <dir> [--health-url <url>] [--origin key=url]... [--env-file <f>] [--datastore-dsn-env <name>] [--reset-command <arg>]... [--seed-cmd <arg>]... [--stop <arg>]... [--reset recreate|restore] [--snapshot <name>] [--ack-external <name>]... [--borrowed <id>]... -- <start-argv...>`
- `recast stack up|reset|down|status|logs|seed <side>`
- `recast stack snapshot target --name <n> --from stack|dump:<file> [--component <id>] [--consent-data]` (`running:<project>` arrives in Phase B)
- `recast stack restore <side> --snapshot <n>`

### Managed Target Stacks

Recast never runs the user's own deployment for testing. For Compose, `stack set target` writes `.recast/stacks/target/override.yaml` layered after the user's Compose files:

- Removes `container_name` (`container_name: !reset null`).
- Resets `image:` on `build` services (`image: !reset null`) so `up --build` never retags user images.
- Resets non-external top-level volume and network `name:` fields (`name: !reset null`) so `down --volumes` only touches Recast's project.
- Remaps every published port to a free loopback port (`127.0.0.1:<free>:<target>`), probing `127.0.0.1`, `0.0.0.0`, and `::` (shared with `compose_stack::port_free`), keeping previously assigned ports from `port_map` while still free.
- Replaces bind mounts outside `source_dirs` or targeting data-like paths (`/var/lib/*`, `/data`, `uploads`, `storage`) with project-owned named volumes; mounts source-directory binds read-only.
- Refuses `external: true` volumes/networks, shared host namespaces (`network_mode: host`, `pid: host`, `ipc: host`), and `npipe`/`cluster` host mounts with exit `1` (`gate_blocked`).
- Flags environment values pointing to non-loopback external hosts (`external_env`) on both Compose and `command` Stacks; `up`/`reset` refuse with exit `1` (`gate_blocked`) until each name is in `acknowledged_external` or overridden.

### Unmanaged Stacks, Reset, Seed, and Snapshots

- **Unmanaged (`managed: false`):** `up`, `reset`, `down`, `restore`, and `seed` fail with exit `1` (`gate_blocked`). Snapshots from `managed: false` Stacks require `--consent-data`. Mutating HTTP methods against an unmanaged Stack require `--allow-mutating` under `trusted`. (`--attach <project>` arrives in Phase B.)
- **Reset:** `recreate` stops and removes only the managed project's volumes (`down --volumes`), runs `up -d --build --wait`, and runs `seed` when configured (for `command` Stacks: stops the verified process tree, runs optional `reset_command`, spawns `start`, waits on `health_url`, runs optional `seed`). `restore` loads the configured Snapshot into the running datastores.
- **Snapshots:** Postgres (`pg_dump -Fc` / `pg_restore --clean --if-exists`), MySQL/MariaDB (`mysqldump --single-transaction --routines`), and SQLite (`compose_cp` for Compose; host file copy for `command` Stacks, clearing stale `-wal`/`-shm` sidecars on host restore). Stored under `.recast/cache/snapshots/<name>/` with SHA-256 verification before restore. Host-DSN Postgres/MySQL Snapshots on `command` Stacks and Candidate host-path SQLite are refused (`gate_blocked`) in Phase A (Mongo/Redis Snapshots arrive in Phase B).
- **Seed equivalence:** `recast db seed-export --side <side> --component <id> --entities <list> [--limit N] [--where entity:filter]... [--allow-field name]... --out seed.json` exports engine-neutral JSON, refusing secret-looking fields unless named by `--allow-field` and validating `--where` against a strict whitelist grammar on the entity's columns (re-emitted quoted per engine).
- **Trust & health:** On `target` (and `candidate` with `borrowed` `Components`), `up`, `reset`, `restore`, `seed`, `logs`, and `snapshot` go through `trust_guard`. `stack status` and `stack down` are not trust-gated; `down` exits `0` idempotently and clears runtime state even after a crash. Live `command` Stack logs live under gitignored `.recast/cache/stacks/<side>.log`; unhealthy starts kill the process/containers and save the last 50 log lines to `.recast/vault/stacks/<side>-unhealthy.log`. `compose_stack::status` reports boolean `running` and per-service states.

## HTTP Parity Checks

### Record, Import, Probe, Replay, and Slice Wiring

- **Record (`recast http record --side target [--mode browser|proxy] [--name <session>] [--duration-secs N] [--origin-key <k>]`):** resets the managed `Target` `Stack`, captures a HAR into `.recast/vault/web_har/` via headed Playwright Chromium (`browser`, defaulting to `app` or the sole origin) or concurrent `mitmdump --mode reverse:<url>` processes (`proxy`, passing `parse_contracts: false` so unredacted secrets never land in `web_fixtures/`/`web_contracts/`, and using an in-process `ctx.master.shutdown()` addon for reliable flush on Windows/Unix), imports into `.recast/exchanges/<name>.json`, and runs a 2-run volatility probe.
- **Import (`recast http import-har` / `har_to_exchanges`):** filters origins, drops static assets/preflights unless requested, correlates 16+ char response values and 4+ char credential-named leaves across all request sinks (plus HTML CSRF hidden-input `text` captures), joins repeated HTTP/2 `cookie` headers with `"; "`, drops jar-managed cookies, replaces remaining credentials with `${secret:...}` placeholders (with unresolved hints), scrubs replaced values across all sinks (including percent-encoded forms and Exchange ID slugs), proposes Masks for date-shaped/volatile fields, marks thin HTML Exchanges `weak`, keeps multipart parts ≤ 1 MiB as flat `base64`+`sha256` (dropping larger or secret-bearing multipart Exchanges with warnings).
- **Probe (`recast http probe --exchanges <f> --side target [--runs 2]`):** resets before each run and reports differing JSON pointers (sorted) and headers (sorted).
- **Replay (`recast http replay --exchanges <f> (--side target|candidate | --base-url key=url...) [--reset] [--emit-transcript] [--report <path>] [--allow-mutating]`):**
  - Fails closed (`schema_invalid`, exit `2`) if `.recast/project.json` exists and is corrupt.
  - `--base-url` and borrowed-`Candidate` replays are trust-gated like `--side target`.
  - Runs raw comparison (exact integers within `i64`/`u64`, `f64` beyond `u64` per ADR-0005; non-UTF-8/invalid JSON under JSON content-type -> `body not valid JSON` mismatch without panic; `approx:<epsilon>` rendered as `"<masked>"` in transcripts/`baseline.golden`).
  - Scrubs every resolved secret (including percent-, JSON-, and HTML-escaped forms) at every output sink (mismatches, transcripts, reports, stdout, stderr).
  - Exit codes: compare on `candidate` (`0` match, `1` mismatch / unhealthy `Candidate` / per-Exchange transport failure, `2` Docker/fixture/unresolved/trust); compare on `target` (`0` match, `1` mismatch, `2` stack/transport/trust); `--emit-transcript` (`0` written, `2` error).
- **Slice wiring (`recast http check-add` & `recast db check-add`):** writes per-check `fixtures_dir` (`.recast/slices/<slice>/checks/<id>/`), `baseline_command`, `command`, timeout formula `2 × (reset budget + wait_timeout_secs) + 2 × exchanges + 60`, and `baseline.golden` (written from memory via canonical formatter so same-path refresh never truncates and `db check-add` strips `engine_detail`).

## Coverage

`Recon` builds a coverage table merging:

- `contract`: `api_contract_inspect` on OpenAPI JSON / GraphQL SDL files;
- `frontend`: `rea_js_analyze` + `rea_endpoints_compare` against the newest `har_capture` `Evidence` (resolving origin `app`, falling back to the sole recorded Exchange origin or sole non-datastore/non-broker Target Stack origin);
- `observed`: recorded Exchanges in `.recast/exchanges/*.json` (always runs, even with `--skip-bridges`).

Unexercised endpoints are shown as `not recorded` in `recon.md`; non-`rea` server languages are covered via `source_read`.

## Datastore schema

- **`schema_dump`** (dynamic):
  - *container*: `docker compose exec -T <db> sh -c '...'` expanding credentials inside the container (including `*_FILE` variants); stores raw `pg_dump --schema-only --no-owner --no-privileges` or `mysqldump --no-data --routines --triggers` in `.recast/vault/schema/`.
  - *host*: passes parsed DSN credentials strictly via `CommandRequest.env` (`PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD`/`PGDATABASE` or `MYSQL_PWD`), never on argv, and redacts DSNs from error messages.
  - *SQLite*: reads host path with `rusqlite` (static) for `command` Stacks / source origins, or copies container `datastore.path` out via `compose_cp` (trust-gated on Target) into `.recast/cache/sqlite/`.
- **Declarative (`schema_from_declarative`, static):** Prisma `schema.prisma`, Rails `db/schema.rb`, SQL DDL, and Flyway `V<n>__`/`R__` migrations (applying drops, renames, alters, and `ALTER TYPE` enum changes; failing `SchemaInvalid` on unhandled schema-changing statements).
- **CLI:** `recast db schema --side <side> --component <id> [--out <f>] [--emit]`, `recast db schema-diff --golden <f> --side <side> --component <id> [--level full|structure] [--report <f>]`, `recast db check-add`, `recast db seed-export`.

## Image acquisition, inter-Component capture, and public URL (Phases B & C — planned)

- **Phase B — Image acquisition (`cli/src/oci/`):** `docker [--context C] image save --platform <os/arch>` cached by image ID in `.recast/cache/images/`; Engine 25+, legacy, and OCI layout verification failing closed (`image_incomplete`, `image_platform_ambiguous`, `image_budget_exceeded`); whiteout/opaque-whiteout flattening with NTFS-safe encoding and no host symlinks/hardlinks; `extraction.json` + `image-config.json`; `component acquire --include-env-values` (`env.json`); remote `--docker-context`; running-project discovery and read-only `--attach`; `web:proxy` route parsing (nginx/Traefik/Caddy); Mongo/Redis sampling and Snapshots; `component_capture` tcpdump sidecar with digest-pinned `UserConfig.capture_image`; runtime decompilation actions (`jar_*`, `cfr_decompile`, `classes_jar_synthesize`, `ilspy_*`, `pyc_inspect`, `rea_go_inspect`, `rea_rust_inspect`, `rea_managed_inspect`, `sourcemap_unpack`, `js_recover`, OCI cross-check); ADR-0004.
- **Phase C — Public URL:** `web_bundle_analyze`, `web_scripts_export`, `sourcemap_unpack`, and `js_recover` on captured scripts; frontend coverage with black-box backend limit noted in `recon.md`.

## Trust Level matrix

| Action | `sandbox-only` | `prompt` | `trusted` |
|--------|----------------|----------|-----------|
| Compose config parse, source scans, `stack status`, `stack down`, static `web:*` actions, `http import-har`, `db schema-diff` on stored models, Phase B image save/extraction | allowed | allowed | allowed |
| `target`-side `stack up/reset/restore/seed/logs/snapshot`, `http record`, `http probe`, `http replay --side target`, `http replay --base-url`, `baseline_command`, `schema_dump` (container/host/Compose SQLite), `seed_export` on `target`, `web_cdp`, `web_proxy_record`, `har_record`, any `Candidate` `Stack` with `borrowed` `Components`, Phase B/C dynamic capture/inspect actions | denied (exit `2`, `trust_denied`) | needs `--confirm-target-exec` or `RECAST_CONFIRM_TARGET_EXEC=1` | allowed |
| `Candidate` `Stack` without `borrowed` `Components` | allowed | allowed | allowed |
| Snapshot from a `managed: false` / attached Stack | denied | needs `--confirm-target-exec` and `--consent-data` | needs `--consent-data` |
| Mutating HTTP methods against an unmanaged `Stack` | denied | denied | needs `--allow-mutating` |

## Secrets, data handling, and Isolation Mode

- `.recast/.gitignore` contains exactly `vault/\ncache/\nsecrets.local.env\n`.
- Environment values stay out of `.recast/` (only env names in `components.json` and `project.json`); raw unredacted HAR files stay in `.recast/vault/web_har/` (and `rea` HAR evidence bundles in `.recast/vault/rea/`). Snapshots stay in `.recast/cache/snapshots/`. Exchange fixtures, transcripts, reports, `schema.json` fixtures, and `seed.json` are redacted / engine-neutral.
- **`clean-room` Builder** reads `spec.md`, Slice fixtures (`exchanges.json`, `schema.json` without `engine_detail`, `seed.json`, UI rubric/baseline), and `.recast/brief.md`. It never reads `target.sources.source_dirs`, `.recast/vault/`, `.recast/cache/`, `components.json`, or `secrets.local.env`.
- **`legacy-port` Builder** may also read `source_dirs`, `.recast/vault/`, and `components.json`, but never `secrets.local.env` or Snapshots.

## `doctor` and `setup`

- New scopes: `web:static`, `web:node`, `web:python`, `web:jvm`, `web:dotnet`, `web:native`, `web:source`, `web:datastore`, `web:proxy`, `web:stack`. `all` includes `web:stack`.
- `web:stack` and `all` require `docker` CLI and `docker compose >= 2.24.4`; daemon reachability (`docker_daemon`) is a separate non-required status.
- `web:node` requires `rea >= 7.0.0` (parsed from `rea --version`).
- `recast doctor --components` computes the union from `components.json` or from the triage preview, adapting requirements to `origin.kind`.

## Error handling

The three-code contract (`0`/`1`/`2`) holds. Exit-`2` `error_code` values:

- Implemented (Phase A): `docker_unavailable`, `compose_invalid`, `stack_port_conflict`, `stack_unhealthy` (`Target` side), `exchange_unresolved`, `http_transport` (`Target` side), `baseline_unstable`.
- Planned (Phase B): `image_incomplete`, `image_platform_ambiguous`, `image_budget_exceeded`.

Exit-`1` `gate_blocked` reasons: unmanaged `Stack` mutations, `external: true` resources, shared host namespaces, `npipe`/`cluster` host mounts, unacknowledged external dependencies, missing `--consent-data`, host-DSN Snapshots on `command` Stacks, and Candidate host-path SQLite. Parity mismatches and unhealthy `Candidate` `Stacks` exit `1` and route to `builder`.

## Verification and known limits

- **Automated coverage:** pure-text fixtures under `fixtures/stage3_samples/`, 41 Rust test targets (`493` passing tests), `cargo clippy --all-targets -- -D warnings` clean, `bridges/tests` pytest (`36` passed), OpenCode plugin tests, workspace-wide secret-hygiene tests (including proxy mode), and live Windows end-to-end verification against Docker Compose 5.8.1, Postgres 17, `mitmdump`, Playwright Chromium, and `rea` 7.0.0.
- **Known limits (Phase A):**
  - Integers larger than `u64` compare as `f64` in HTTP JSON comparison (see [ADR-0005](../adr/0005-exchange-http-parity-checks.md)).
  - Host-DSN Postgres/MySQL Snapshots on `command` Stacks and Candidate host-path SQLite are refused with `gate_blocked` (use `reset: recreate` or a Compose Candidate Stack).
  - `db seed-export --where` accepts only the whitelisted simple predicate grammar on the entity's own non-secret columns (unless `--allow-field` is passed).
  - `component acquire --include-env-values` is deferred to Phase B.
  - Live MySQL `information_schema` SQL has been tested against fixture outputs rather than a live MySQL server.
