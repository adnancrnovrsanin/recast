---
status: accepted
---

# Managed Stacks layered over the user's Compose files, with Snapshots outside the Vault

Parity Checks need a `Target` that starts from known data and resets in seconds. Recast therefore runs a managed `Stack`: a separate Compose project (`recast-t-<id6>` for the `Target`, `recast-c-<id6>` for the `Candidate`, where `<id6>` is the first six hex digits of the SHA-256 of the workspace path) that never touches the user's own deployment. Data states are kept as Snapshots under `.recast/cache/snapshots/`, outside the `Vault` and outside every fixture, because they can hold personal data.

## Considered options

- **Run the user's deployment for testing**: Fixed container names, published ports, and bind mounts collide with the real stack, and a reset would delete real data.
- **Generate a full replacement Compose file**: It has to copy every service, including environment values, into `.recast/`, which breaks the rule that env values never land in the workspace.
- **Attach to an existing project and reset it**: Resets are destructive. Attaching stays read-only and is planned for a later phase.
- **Store Snapshots in the `Vault`**: The `Vault` is already treated as sensitive but is read by `legacy-port` Builders and indexed as `Evidence`. A Snapshot is neither.

## Decision

- **Override file instead of a generated Compose file.** `recast stack set target --kind compose` writes `.recast/stacks/target/override.yaml` and runs Compose with the user's files first and the override last (`-f user... -f override.yaml`, plus `--env-file` when given). The override carries only changes: it drops `container_name`, resets `image:` on `build` services and non-external volume/network `name:` fields, remaps every published port to a free loopback port (checked across `127.0.0.1`, `0.0.0.0`, and `::`, and kept stable across re-runs while still free), replaces bind mounts that point outside the source directories or at data-like targets with named volumes owned by the project, and mounts source-directory binds read-only. It refuses `external: true` volumes and networks, shared host namespaces, and `npipe`/`cluster` host mounts with exit `1` (`gate_blocked`). No environment value is copied. The override replaces the `ports` and `volumes` lists with the `!override` tag, so Compose 2.24.4 or newer is required, and `doctor` checks it.
- **External dependencies are acknowledged, not guessed.** Environment names whose values point at a host that is not a `Component` (a URL, host, DSN, or endpoint) are listed by `stack set`. `stack up` refuses until the user adds `--ack-external NAME` for each or overrides it in `--compose-env-file`.
- **Seed command spelling.** The seed command is `--seed-cmd <ARG>`, repeated once per argument, with `--seed-component <service>` naming the Compose service that runs it. `stack set` already takes one trailing `-- <argv>` for the `start` command of a `command` Stack, and clap allows a single trailing positional, so the spec's `--seed -- <argv>` could not coexist with it. `--seed-cmd` is used for both `Stack` kinds.
- **Reset.** `recreate` runs `down -v` on the managed project, then `up --wait`, then seeds. `restore` loads the Snapshot named by `--snapshot` into the running datastores.
- **Snapshots.** `recast stack snapshot target --name <n> --from stack|dump:<file>` captures every datastore `Component` (Postgres `pg_dump -Fc`, MySQL and MariaDB `mysqldump --single-transaction`, SQLite file copy). A Snapshot taken from a `Stack` with `managed: false` needs `--consent-data` as well as the trust rules. Taking one from a running project (`running:<project>`) arrives with attached Stacks.
- **Trust.** `up`, `reset`, `restore`, `seed`, `logs`, and `snapshot` on the `target` side are dynamic `Target` execution and go through `trust_guard`. `stack status` and `stack down` are not gated: `down` only stops what Recast started and must exit `0` when nothing runs. The `candidate` side needs no gate unless it lists borrowed `Components`, which run `Target` code.

## Consequences

- The user's Compose files stay the source of truth. A change to them shows up on the next `stack set`, and the override is regenerated and shown for review.
- `.recast/.gitignore` contains exactly `vault/`, `cache/`, and `secrets.local.env`, so Snapshots, logs, and replay secrets stay out of Git.
- Not supported yet, with an explicit `gate_blocked` message instead of a silent fallback: host-DSN Postgres and MySQL Snapshots for `command` Stacks (use `reset: recreate`), and a `Candidate` SQLite datastore on a `command` Stack (a SQLite `Candidate` needs a Compose `Stack`, because the file is copied out of the container).
- Moving production data into the `Candidate` remains a non-goal. The `Candidate` starts from `seed.json`, which `recast db seed-export` writes from the `Target` `Stack` with secret-looking fields refused unless named.
