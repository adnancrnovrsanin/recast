# Phase 1B Stage 1 pilot acceptance report

Both Stage 1 pilot migrations ran against external target checkouts in `D:\Projects - Current\recast-pilots\` while keeping the `recast` repository free of third-party binaries and pilot artifacts. Pilot 1 migrated PuTTYgen `0.83` (`desktop:native`, `clean-room`) to a compiled Rust crate (`puttygen-recast`) across 8 verified slices. Pilot 2 migrated OWASP Juice Shop `v17.1.1` (`web`, `legacy-port`) to a runnable Node 26 TypeScript and `node:sqlite` application across 8 verified slices.

Executing both pilots uncovered 4 defects in the Recast CLI and Python bridges on Windows. Each defect received a failing regression test first, a minimal fix, a green verification run, and its own commit on `feat/recast-stage1`.

## Environment and tool availability

Machine probing via `recast doctor --profile all --json` on Windows reported the following tool states after fixing Defect #1:

| Tool | Category | Status | Path or fallback | Version |
| :--- | :--- | :--- | :--- | :--- |
| `python` | core | Installed | `C:\Python313\python.exe` | `Python 3.13.3` |
| `jdk` | desktop | Installed | `C:\Program Files\Common Files\Oracle\Java\javapath\java.exe` | `java version "21.0.10" 2026-01-20 LTS` |
| `node` | web | Installed | `C:\nvm4w\nodejs\node.exe` | `v26.13.1` |
| `npm` | web | Installed | `C:\nvm4w\nodejs\npm.cmd` | `11.20.0` |
| `diec` | desktop | Not installed | Built-in Rust PE64 header triage (`rust-headers`) | N/A |
| `ghidra` | desktop | Not installed | `pyghidra_daemon --backend stub` inspecting real `puttygen.exe` | N/A |
| `playwright` | web | Not installed | `web_cdp` automatic `http` fallback (`backend="auto"`) | N/A |
| `mitmdump` | web | Not installed | `web_proxy` `parse_har` against captured HAR traffic | N/A |

Cargo `1.100.1`, `rustc 1.100.1`, and `git` were also present in the environment. No global packages were installed (`winget` and `npm install -g` were not invoked). Cargo builds and test runs on Windows required `RUSTFLAGS="-C link-self-contained=yes"`.

## Pinned external targets

| Pilot | Target | Source pinning and verification | External workspace |
| :--- | :--- | :--- | :--- |
| PuTTYgen (`desktop:native`) | PuTTY `0.83` `w64/puttygen.exe` | Verified SHA-256 `b7d3b317e623948a735e01a495be16df20badeab62d7bf3cf1ba61367a92da86` | `D:\Projects - Current\recast-pilots\puttygen` |
| OWASP Juice Shop (`web`) | Tag `v17.1.1` (`package.json` `17.1.1`) | Verified git commit `39b46860612990ae18d499a20472172839fe8c77` | `D:\Projects - Current\recast-pilots\juice-shop` |

Both targets were fetched using `pilots/puttygen/fetch_target.py` and `pilots/juice-shop/fetch_target.py` into paths outside the `recast` git worktree.

## Slice taxonomy mapping

Both pilots followed the canonical slice IDs defined in `pilots/puttygen/PLAYBOOK.md`, `pilots/puttygen/acceptance_checklist.json`, `pilots/juice-shop/PLAYBOOK.md`, and `pilots/juice-shop/acceptance_checklist.json`:

- PuTTYgen `keygen` scope maps to `keygen-rsa`, `keygen-ed25519`, and `keygen-ecdsa`; `desktop-gui` maps to `gui-workbench`.
- Juice Shop `checkout-orders` scope maps to `checkout` and `order-history`.

## Pilot 1: PuTTYgen 0.83 (`desktop:native`, `clean-room`)

Recon ran with `recast recon --input recon-draft.json` (`rust-headers` PE64 `x86_64` triage), followed by `recast ghidra start --backend stub` against the fetched `puttygen.exe`. Daemon queries extracted embedded binary data including a PPK v3 `ssh-ed25519` vector at offset `0x82637` and Argon2 KDF strings at `0x82200`, saving Vault strings JSON and a decompilation artifact under `.recast/vault/decompilations/`.

Clean-room isolation gating was exercised directly on `ppk-format`: a leaky `spec.md` draft referencing binary details failed `recast slice build` (`exit 1`, 4 rule violations) before a clean-room `spec.md` passed (`exit 0`). UI tooling captured a PNG screenshot, normalized the raw UI tree via `ui_tree`, and registered `ui_check.py` (Pillow visual rubric checker) via `recast project ui-check`.

Final Pilot 1 ledger and slice state (`recast status`): 8 verified slices, 9 claims (8 `proven`, 1 `refuted`), 9 evidence records, `checks_locked: true` on all 8 slices, and 9 passing integration tests across `candidate/Cargo.toml`:

| Order | Slice ID | Group | Decisions | Checks | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `ppk-format` | `crown-jewel` | `parity` | `chk-ppk`, `chk-ppk-counter` | Verified, `checks_locked: true` |
| 2 | `keygen-rsa` | `crypto` | `parity` | `chk-rsa` | Verified, `checks_locked: true` |
| 3 | `keygen-ed25519` | `crypto` | `parity` | `chk-ed25519` | Verified, `checks_locked: true` |
| 4 | `keygen-ecdsa` | `crypto` | `parity` | `chk-ecdsa` | Verified, `checks_locked: true` |
| 5 | `fingerprints` | `crypto` | `parity` | `chk-fingerprints` | Verified, `checks_locked: true` |
| 6 | `passphrase-crypto` | `crypto` | `parity` | `chk-passphrase` | Verified, `checks_locked: true` |
| 7 | `openssh-interop` | `interop` | `parity` | `chk-openssh` | Verified, `checks_locked: true` |
| 8 | `gui-workbench` | `ui` | `parity`, `improve` | `chk-gui-tree`, `chk-gui-ui` | Verified, `checks_locked: true` |

The compiled binary `puttygen-recast.exe` exposes `generate`, `inspect-ppk`, `fingerprint`, `export-openssh`, and `gui-tree`. Vault artifacts include `.recast/vault/decompilations/5bee19b98b5c-entry.c`, `.recast/vault/screenshots/43739c566e26-PuTTY_Key_Generator.png`, two normalized UI tree JSON files under `.recast/vault/ui_trees/`, and 10 evidence artifacts under `.recast/vault/evidence/`. Note that `puttygen-recast`'s `launch_native_win32_window()` is a stub returning `Ok(())`, and `gui-workbench` parity was verified via `gui-tree` JSON + synthetic wireframe PNG (`render_workbench_png`) + `ui_check_cmd` (`ui_check.py`) rather than live Win32 window capture via `ui_tree`.

### Live `claim refute` cascade exercise

1. While working on `openssh-interop`, `claim refute` refuted the `proven` claim `c-ppk-mac` on `ppk-format` using edge-case Argon2id/Argon2i/CRLF evidence (`ev-ppk-counter`).
2. `ppk-format` and its 5 transitive verified dependents (`keygen-rsa`, `keygen-ed25519`, `keygen-ecdsa`, `fingerprints`, `passphrase-crypto`) transitioned from `verified` to `reopened` while retaining `checks_locked: true`.
3. `recast pause status --json` reported an `escalation` pause with `reason_code: "claim_refuted"`.
4. `recast pause resume` without `--strategy` exited `1` (`gate_blocked`). Running `recast pause resume --strategy reopened-first` exited `0`.
5. Attempting to overwrite the locked check `chk-ppk` failed with `exit 1` (`gate_blocked`), confirming `checks_locked` enforcement. Adding a separate regression check `chk-ppk-counter` (`kind: regression`) succeeded cleanly, `c-ppk-mac-v2` was proven, and all 6 reopened slices were re-verified in dependency order before verifying `openssh-interop` and `gui-workbench`.

## Pilot 2: OWASP Juice Shop v17.1.1 (`web`, `legacy-port`)

Recon ran against a transient local HTTP reference server seeded from `target/config/default.yml` using `recast recon --input recon-draft.json --json` without `--skip-bridges`. Because Playwright was absent, `web_cdp` fell back to its `http` backend cleanly (`exit 0`) and populated `web_surface`. Additional `recast tool web web_cdp` and `recast tool web web_proxy` (`parse_har` on `artifacts/juice_shop_capture.har`) invocations populated `.recast/vault/web_dom/`, `.recast/vault/web_ax/`, `.recast/vault/web_storage/`, `.recast/vault/web_contracts/`, and `.recast/vault/web_fixtures/`.

The candidate application in `D:\Projects - Current\recast-pilots\juice-shop\candidate` uses Node.js `v26.13.1` native TypeScript execution and built-in `node:sqlite` (`DatabaseSync`), requiring no third-party native SQLite addons. During `catalog-search`, the initial `chk-catalog` run surfaced a real `ENOENT` bug from percent-encoded spaces in `fileURLToPath` handling (`consecutive_check_failures: 1`, routed to `builder`), which was fixed and re-verified.

Final Pilot 2 ledger and slice state (`recast status`): 8 verified slices, 8 claims (`8 proven`, `0 refuted`), 15 evidence records, `checks_locked: true` on all 8 slices, and `npm --prefix candidate test` passing `8/8` tests (`0` failed). A live HTTP smoke test of `candidate/src/server.ts` confirmed `GET /rest/admin/application-version` returning `{"version":"17.1.1"}` and `GET /rest/products/search?q=Apple` returning `Apple Juice (1000ml)`.

| Order | Slice ID | Group | Parity / Improve / Drop breakdown | Checks | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `catalog-search` | `storefront` | `parity`: search schema and sort; `improve`: parameterized SQL; `drop`: `unionSqlInjectionChallenge`, `dbSchemaChallenge` | `chk-catalog` | Verified, `checks_locked: true` |
| 2 | `auth-profile` | `identity` | `parity`: login/whoami/profile API; `improve`: scrypt passwords, parameterized SQL, HS256 JWT, HTML escaping; `drop`: `loginAdminChallenge`, `usernameXssChallenge` | `chk-auth` | Verified, `checks_locked: true` |
| 3 | `basket-pricing` | `crown-jewel` | `parity`: basket limits, Z85 `MMMYY-NN` coupons, deluxe prices, fees, bonus points; `improve`: strict JSON + basket ownership; `drop`: `basketAccessChallenge`, `basketManipulateChallenge`, `forgedCouponChallenge` | `chk-basket`, `chk-sqlite-diff` (`recast diff sqlite`) | Verified, `checks_locked: true` |
| 4 | `reviews` | `storefront` | `parity`: review CRUD shapes; `improve`: parameterized SQL, bound author, HTML escape, atomic likes; `drop`: NoSQL sleep DoS and review CTF unlocks | `chk-reviews` | Verified, `checks_locked: true` |
| 5 | `addresses` | `checkout` | `parity`: `/api/Addresss` endpoints; `improve`: session `UserId` enforcement blocking IDOR | `chk-addresses` | Verified, `checks_locked: true` |
| 6 | `checkout` | `checkout` | `parity`: deliveries, masked PAN cards (`************XXXX`), wallet and bonus updates; `improve`: atomic stock/wallet transaction; `drop`: `negativeOrderChallenge`, `christmasSpecialChallenge`, `manipulateClockChallenge` | `chk-checkout` | Verified, `checks_locked: true` |
| 7 | `order-history` | `checkout` | `parity`: user orders with vowel-masked email; `improve`: allowlisted `orderId` + parameterized SQL; `drop`: `reflectedXssChallenge`, `noSqlOrdersChallenge` | `chk-order-history` | Verified, `checks_locked: true` |
| 8 | `admin-views` | `admin` | `parity`: app version, admin orders, delivery toggle, feedback; `improve`: admin/accounting RBAC, `passwordHash` omitted, HTML escape; `drop`: `/api/Challenges`, scoreboard, feedback CTF triggers | `chk-admin-views` | Verified, `checks_locked: true` |

### Live `> 3` check-failure escalation exercise

1. An initial run on `basket-pricing` where `chk-sqlite-diff` hit a missing file (`exit 2`, `io_error`) confirmed that tool errors (`exit 2`) do not increment `consecutive_check_failures` (count remained `0`).
2. Next, `candidate/src/pricing.ts` carried a real coupon rounding bug (`Math.floor(subtotal * (discount / 100))` instead of 2-decimal `.toFixed(2)` rounding). Running `recast slice check basket-pricing --json` failed both `chk-basket` (`3 !== 3.14`) and `chk-sqlite-diff` (`recast diff sqlite` showing `promotional_amount` `3.0` vs `3.14` and `5.0` vs `5.53`) with `exit 1` (`parity_mismatch`), routing to `builder`.
3. Repeating `recast slice check basket-pricing --json` 4 consecutive times incremented `consecutive_check_failures` `1 -> 2 -> 3 -> 4`. On attempt 4, `recast` created an `escalation` pause with `reason_code: "check_failures_exceeded"`.
4. Attempt 5 failed immediately with `exit 1` and `"error_code": "paused"`. `recast pause status --json` confirmed `paused: true` and `check_failures_exceeded`.
5. Running `recast pause resume --json` cleared the pause. Fixing `candidate/src/pricing.ts` to match Juice Shop `v17.1.1` `.toFixed(2)` discount rounding and running `recast slice check basket-pricing --json` passed both `chk-basket` and `chk-sqlite-diff` (`identical: true`) with `exit 0`, reset `consecutive_check_failures` to `0`, and allowed `recast slice verify basket-pricing --json` to lock checks (`checks_locked: true`).

## Recast defects uncovered and fixed via TDD

Every Recast defect found during the pilots received a failing test first, a fix, passing checks, and a commit on `feat/recast-stage1`:

| # | Defect and root cause | Regression test | Fix files | Commit |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `OsToolProbe::which` on Windows selected extensionless POSIX `npm` shim over `npm.cmd`, and `OsToolProbe::version_output` invoked `Command::new(bin)` without `cmd /C`, omitting `npm`'s version in `recast doctor` and failing `setup --profile web`. | `cli/tests/triage_diff_setup_tests.rs` (`doctor_and_setup_prefer_windows_cmd_shim_over_extensionless_posix_shim`) | `cli/src/setup_doctor/mod.rs` | `57a1450` |
| 2 | `OsCommandRunner::run` invoked check programs via `Command::new(&req.program)` without resolving `.cmd`/`.bat` shims via `cmd /C`, breaking `npm` parity checks on Windows with exit `2` (`tool_error`). | `cli/tests/check_runner_tests.rs` (`os_command_runner_resolves_windows_cmd_shim_and_preserves_exit_codes`) | `cli/src/check_runner/mod.rs` | `65cd553` |
| 3 | No CLI subcommand existed to register `CheckSpec` entries or configure `ui_check_cmd` without editing `.recast/slices/<id>.json` manually and risking bypass of `checks_locked`. Added `recast slice check-add` and `recast project ui-check` with `checks_locked` protection against overwriting existing check IDs. | `cli/tests/cli_workflow_tests.rs` (`cli_slice_check_add_and_project_ui_check_enforce_locks_and_run_real_checks`) | `cli/src/workflow_engine/mod.rs`, `cli/src/cli/mod.rs`, `cli/src/cli/workflow.rs`, `cli/src/cli/workspace.rs`, `skills/recast/SKILL.md`, `skills/recast/references/builder-brief.md` | `b6615f8` |
| 4 | `web_cdp.inspect_page` defaulted to `backend="playwright"`, causing `recast recon` without `--skip-bridges` to exit `2` when optional Playwright was not installed. Defaulted to `backend="auto"` with fallback to `http` on `missing_dependency`, preserving explicit `playwright` strictness. | `bridges/tests/test_web_cdp.py` (`test_web_cdp_defaults_to_auto_and_falls_back_to_http_when_playwright_missing`), `cli/tests/bridge_integration_tests.rs` (`web_recon_without_skip_bridges_falls_back_to_http_when_playwright_absent`) | `bridges/recast_bridges/web_cdp.py` | `46e2a57` |

## Stage 1 pilot caveats and final-review fix wave

1. **Pilot 1 GUI candidate stub caveat:** In the external Pilot 1 candidate (`D:\Projects - Current\recast-pilots\puttygen\candidate\src\gui.rs`), `launch_native_win32_window()` is a stub returning `Ok(())`. Consequently, `gui-workbench` parity was verified using `puttygen-recast gui-tree` JSON (`build_workbench_ui_tree`) and synthetic wireframe PNG rendering (`render_workbench_png`) evaluated by `ui_check_cmd` (`ui_check.py`), rather than capturing a live Win32 candidate window through `ui_tree`.
2. **Global tool coverage during live Phase 1B:** Live Phase 1B ran on a Windows host without `diec`, `ghidra`, `playwright`, and `mitmdump` installed globally (`winget` and `npm install -g` were not invoked). Pilot 1 exercised built-in `rust-headers` triage and `pyghidra_daemon --backend stub`, and Pilot 2 exercised `web_cdp` `http` fallback and `web_proxy` `parse_har` over a pre-captured HAR rather than live `PyGhidraBackend`, Playwright Chromium, or live `mitmdump` recording.
3. **Final-review fix wave (`feat/recast-stage1`, following baseline `141424e`):** Closed all 9 code/spec findings and 3 documentation items surfaced in `.lucy/runs/2026-12-08-recast-stage1/final-review.md` with TDD regressions:
   - `GhidraClient::startup_poll_timeout`: `120s` startup poll timeout for `--backend pyghidra` (`10s` for `--backend stub`).
   - `web_proxy.py`: resolves `mitmdump`/`mitmdump.exe` sibling to `sys.executable` (`~/.recast/venv`) before `shutil.which`.
   - `setup_doctor`: installs profile-matched `bridges` optional extras (`[desktop]`, `[web]`, `[desktop,web]`), installs Python `playwright` plus Chromium binaries (`<venv_python> -m playwright install chromium`) autonomously in `~/.recast/venv` without scheduling `npm install -g playwright`, probes `venv_python` for `import playwright` in `run_doctor`, and maps missing Chromium launch errors in `web_cdp` to `missing_dependency` so `backend="auto"` falls back cleanly to `"http"`.
   - `DesktopNativeAdapter`: gates `screenshot` strictly on `!is_stub` and restricts the `raw_tree` offline trust exemption to `snapshot` when `raw_tree` is a JSON object.
   - `OsCommandRunner`: attaches Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`, `taskkill /F /T` fallback) on Windows and `process_group(0)` + `SIGKILL` to `-pid` on Unix, with bounded pipe-drain joins on timeout.
   - `recast setup`: adds `--bridges-dir <path>` (exit `2` if missing) and falls back to `store.root()/bridges`, `current_exe()` ancestors, and compile-time `CARGO_MANIFEST_DIR` parent `bridges/`.
   - `claim add` & `verify`: requires non-empty `--evidence` for `claim add --status proven`, rejects direct `waived`/`refuted` creation in `claim add`, and requires non-empty `evidence_ids` on `Proven` parity claims at `Verify`.
   - `Study -> Decide`: adds additive `SliceRecord::no_target_claim` and `recast slice decide --no-target-claim` for purely net-new `improve`/`drop` slices.
   - CLI ID safety: enforces `validate_safe_id` (exit `2`, `path_traversal`) across all slice, claim, decision, check, evidence, and study ID arguments before `NotFound` lookups.
   - Doc polish: updated `skills/recast/SKILL.md`, `pilots/puttygen/PLAYBOOK.md`, `pilots/juice-shop/PLAYBOOK.md`, and `README.md`.

## Verification gate

The full repository verification suite passes on `feat/recast-stage1` after the final-review fix wave:

- `cargo test --manifest-path cli/Cargo.toml`: 61 passed, 0 failed across unit tests (`16`) and 10 integration test suites (`bridge_integration_tests`: `4`, `check_runner_tests`: `4`, `cli_workflow_tests`: `6`, `hook_dispatcher_tests`: `4`, `host_manifests_tests`: `1`, `pilot_playbooks_tests`: `1`, `spec_linter_trust_tests`: `3`, `state_store_tests`: `6`, `triage_diff_setup_tests`: `8`, `workflow_engine_tests`: `8`).
- `cargo clippy --manifest-path cli/Cargo.toml --all-targets -- -D warnings`: 0 warnings, exit `0`.
- `python -m pytest -p no:cacheprovider bridges/tests -v`: 19 passed, 0 failed.
- `node --test .opencode-plugin/index.test.mjs`: 1 passed, 0 failed.
- Pilot candidate suites (unchanged from Phase 1B): `cargo test --manifest-path "D:\Projects - Current\recast-pilots\puttygen\candidate\Cargo.toml"` passed 9/9 integration tests; `npm --prefix "D:\Projects - Current\recast-pilots\juice-shop\candidate" test` passed 8/8 integration tests.
- `git status --short`: zero third-party pilot binaries or pilot directories tracked or untracked in the `recast` repository (only pre-existing untracked `cli/Cargo.lock`).
