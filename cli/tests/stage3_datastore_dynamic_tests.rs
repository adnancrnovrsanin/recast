mod common;

use common::stage3::{
    command_ws_with_db, compose_ws_with_db, datastore_component, fail, ok, schema_fixture, sqlite_ws, vault_contains,
    DbWs, DockerScript,
};
use recast::datastore::diff::{diff_schema, DiffLevel};
use recast::datastore::live::{model_from_mysql, model_from_psql, schema_dump};
use recast::datastore::model::{canonical_text, SchemaModel, TypeFamily};
use recast::datastore::seed::seed_export;
use recast::schema::project::TrustLevel;
use recast::schema::slice::SliceRecord;
use recast::schema::stack::StackSide;
use recast::state_store::StateStore;
use recast::trust_guard::Confirmation;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

fn read(name: &str) -> String {
    schema_fixture(name)
}

#[test]
fn psql_sections_become_a_live_model() {
    let m = model_from_psql(&read("psql-dump.txt")).unwrap();
    assert_eq!(m.confidence, "live");
    let orders = m.entities.iter().find(|e| e.name == "orders").unwrap();
    let status = orders.fields.iter().find(|f| f.name == "status").unwrap();
    assert_eq!(status.type_family, TypeFamily::Enum);
    assert_eq!(status.enum_values, vec!["open", "closed"]);
    assert_eq!(orders.references[0].to_entity, "users");
    assert_eq!(orders.references[0].to_fields, vec!["id"]);
    assert!(m.entities.iter().any(|e| e.name == "order_totals" && e.kind == "view"));
    let users = m.entities.iter().find(|e| e.name == "users").unwrap();
    assert_eq!(users.primary_key, vec!["id"]);
    assert_eq!(users.unique, vec![vec!["email".to_string()]]);
    assert!(users.indexes.is_empty(), "key indexes are not plain indexes");
    assert_eq!(orders.indexes.len(), 1);
    assert_eq!(orders.indexes[0].name, "idx_orders_user");
    assert!(m.engine_detail.is_some());
}

#[test]
fn missing_section_is_schema_invalid() {
    let text = read("psql-dump.txt").replace("@@views\n", "").replace("@@views\r\n", "");
    let err = model_from_psql(&text).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("@@views"), "{err}");
}

#[test]
fn non_public_schemas_are_qualified_for_postgres_only() {
    let text = read("psql-dump.txt").replace("public\torders\t", "sales\torders\t");
    let m = model_from_psql(&text).unwrap();
    assert!(m.entities.iter().any(|e| e.name == "sales.orders"));
    let my = model_from_mysql(&read("mysql-dump.txt")).unwrap();
    assert!(my.entities.iter().all(|e| !e.name.contains('.')), "MySQL names are never qualified");
}

#[test]
fn mysql_and_psql_models_agree_structurally() {
    let pg = model_from_psql(&read("psql-dump.txt")).unwrap();
    let my = model_from_mysql(&read("mysql-dump.txt")).unwrap();
    let only_tables = |m: &SchemaModel| SchemaModel {
        entities: m.entities.iter().filter(|e| e.kind == "table").cloned().collect(),
        ..m.clone()
    };
    assert!(diff_schema(&only_tables(&pg), &only_tables(&my), DiffLevel::Structure).is_empty());
}

#[test]
fn container_dump_expands_credentials_inside_container() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&read("psql-dump.txt")), ok("CREATE TABLE users ();")]);
    let model = schema_dump(&t.env(&runner), StackSide::Target, &t.db_component()).unwrap();
    assert_eq!(model.confidence, "live");
    let exec = runner.find_args("exec");
    let script = exec.last().unwrap();
    assert!(script.contains("${POSTGRES_USER:-postgres}"));
    assert!(script.contains("${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"));
    assert!(!runner.all_args_text().contains("SENTINEL_9F3A"), "no credential values on argv");
    assert!(!runner.all_env_text().contains("SENTINEL_9F3A"), "no credential values in the env either");
    assert!(runner.stdins().iter().any(|s| s.contains("@@columns")), "the section queries travel on stdin");
    assert!(vault_contains(&t.ws, "schema", "@@columns"), "raw section output is stored in the Vault");
    assert!(vault_contains(&t.ws, "schema", "CREATE TABLE users"), "raw pg_dump output is stored in the Vault");
    let dump_call = runner.calls().into_iter().filter(|c| c.iter().any(|a| a == "exec")).nth(1).unwrap();
    assert!(dump_call.last().unwrap().contains("pg_dump"));
    assert!(dump_call.last().unwrap().contains("--schema-only --no-owner --no-privileges"));
}

#[test]
fn container_dump_for_mysql_reads_password_files_and_falls_back_to_mariadb() {
    let mut t = compose_ws_with_db(TrustLevel::Trusted);
    t.component = datastore_component("mariadb", None);
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&read("mysql-dump.txt")), ok("-- dump")]);
    schema_dump(&t.env(&runner), StackSide::Target, &t.component).unwrap();
    let script = runner.find_args("exec").last().unwrap().clone();
    assert!(script.contains("${MYSQL_PASSWORD:-${MARIADB_PASSWORD:-$MYSQL_ROOT_PASSWORD}}"));
    assert!(script.contains("${MYSQL_USER:-${MARIADB_USER:-root}}"));
    assert!(script.contains("MYSQL_PASSWORD_FILE"));
    assert!(script.contains("MYSQL_PWD"));
    assert!(script.contains("mariadb"));
    let calls = runner.calls();
    let dump = calls.iter().filter(|c| c.iter().any(|a| a == "exec")).nth(1).unwrap();
    assert!(dump.last().unwrap().contains("--no-data --routines --triggers"));
}

#[test]
fn target_schema_dump_is_trust_gated_before_any_docker_call() {
    let t = compose_ws_with_db(TrustLevel::Prompt);
    let runner = DockerScript::new(vec![]);
    let err = schema_dump(&t.env(&runner), StackSide::Target, &t.db_component()).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(runner.calls().is_empty());
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&read("psql-dump.txt")), ok("-- dump")]);
    schema_dump(&t.env_with(&runner, Confirmation::ExplicitFlag), StackSide::Target, &t.db_component()).unwrap();
}

#[test]
fn host_dsn_dump_passes_credentials_in_env_never_on_argv() {
    let var = "RECAST_TEST_DSN_PG_HOST_PATH";
    std::env::set_var(var, "postgres://app:s3cr3t%21@db.internal:5433/shop");
    let t = command_ws_with_db(TrustLevel::Trusted, "postgres", var);
    let runner = DockerScript::new(vec![ok(&read("psql-dump.txt")), ok("-- dump")]);
    schema_dump(&t.env(&runner), StackSide::Target, &t.db_component()).unwrap();
    let args = runner.all_args_text();
    for leaked in ["s3cr3t", "app:", "postgres://", "db.internal"] {
        assert!(!args.contains(leaked), "argv leaked {leaked}: {args}");
    }
    let env = runner.all_env_text();
    for expected in ["PGHOST=db.internal", "PGPORT=5433", "PGUSER=app", "PGPASSWORD=s3cr3t!", "PGDATABASE=shop"] {
        assert!(env.contains(expected), "missing {expected} in {env}");
    }
    assert_eq!(runner.programs(), vec!["psql", "pg_dump"]);
}

#[test]
fn host_dsn_mysql_uses_flags_and_mysql_pwd() {
    let var = "RECAST_TEST_DSN_MYSQL_HOST_PATH";
    std::env::set_var(var, "mysql://root:hunter2@127.0.0.1:3307/shop");
    let t = command_ws_with_db(TrustLevel::Trusted, "mysql", var);
    let runner = DockerScript::new(vec![ok(&read("mysql-dump.txt")), ok("-- dump")]);
    schema_dump(&t.env(&runner), StackSide::Target, &t.db_component()).unwrap();
    let first = &runner.calls()[0];
    for (flag, value) in [("-h", "127.0.0.1"), ("-P", "3307"), ("-u", "root")] {
        let at = first.iter().position(|a| a == flag).unwrap_or_else(|| panic!("no {flag} in {first:?}"));
        assert_eq!(first[at + 1], value);
    }
    assert_eq!(first.last().unwrap(), "shop");
    assert!(!runner.all_args_text().contains("hunter2"));
    assert!(runner.all_env_text().contains("MYSQL_PWD=hunter2"));
    assert_eq!(runner.programs(), vec!["mysql", "mysqldump"]);
}

#[test]
fn host_dsn_errors_name_the_variable_and_redact_the_value() {
    let missing = "RECAST_TEST_DSN_NEVER_SET";
    std::env::remove_var(missing);
    let t = command_ws_with_db(TrustLevel::Trusted, "postgres", missing);
    let runner = DockerScript::new(vec![]);
    let err = schema_dump(&t.env(&runner), StackSide::Target, &t.db_component()).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains(missing), "{err}");
    assert!(runner.calls().is_empty());

    let var = "RECAST_TEST_DSN_REDACT";
    std::env::set_var(var, "postgres://app:topsecret@db:5432/shop");
    let t = command_ws_with_db(TrustLevel::Trusted, "postgres", var);
    let runner = DockerScript::new(vec![fail(2, "connection to postgres://app:topsecret@db:5432/shop failed: topsecret")]);
    let err = schema_dump(&t.env(&runner), StackSide::Target, &t.db_component()).unwrap_err();
    assert!(!err.to_string().contains("topsecret"), "{err}");

    std::env::set_var(var, "not a url topsecret");
    let err = schema_dump(&t.env(&DockerScript::new(vec![])), StackSide::Target, &t.db_component()).unwrap_err();
    assert!(!err.to_string().contains("topsecret"), "{err}");
}

fn sqlite_ws_with_rows() -> DbWs {
    let t = sqlite_ws();
    let path = t.ws.join("app.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT NOT NULL, password_hash TEXT, session_id TEXT);
         INSERT INTO users VALUES (1, 'a@x.io', 'h1', 's1'), (2, 'b@x.io', 'h2', 's2'), (3, 'c@x.io', 'h3', 's3');
         CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT, score REAL, raw BLOB);
         INSERT INTO notes VALUES (1, 'hi', 1.5, x'ff00'), (2, NULL, 2.0, NULL);",
    )
    .unwrap();
    drop(conn);
    t
}

#[test]
fn seed_export_rejects_injection_and_secret_fields_until_allowed() {
    let t = sqlite_ws_with_rows(); // users(id, email, password_hash, session_id), 3 rows
    let runner = DockerScript::new(vec![]);
    let comp = t.db_component();
    let bad = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users;drop".into()], 10, &BTreeMap::new(), &[]);
    assert_eq!(bad.unwrap_err().exit_code(), 2);
    let gated = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users".into()], 2, &BTreeMap::new(), &[])
        .unwrap_err();
    assert_eq!(gated.exit_code(), 1);
    assert!(gated.to_string().contains("users.password_hash") && gated.to_string().contains("users.session_id"));
    let allow = ["password_hash".to_string(), "session_id".to_string()];
    let out = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users".into()], 2, &BTreeMap::new(), &allow)
        .unwrap();
    assert_eq!(out["schema_version"], 1);
    let rows = out["entities"]["users"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].get("password_hash").is_some() && rows[0].get("email").is_some());
    assert!(runner.calls().is_empty(), "SQLite needs no process");
}

#[test]
fn seed_export_applies_filters_and_rejects_semicolons_and_unknown_entities() {
    let t = sqlite_ws_with_rows();
    let runner = DockerScript::new(vec![]);
    let comp = t.db_component();
    let allow = ["password_hash".to_string(), "session_id".to_string()];
    let filters = BTreeMap::from([("users".to_string(), "id >= 2".to_string())]);
    let out = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users".into()], 10, &filters, &allow).unwrap();
    let ids: Vec<i64> = out["entities"]["users"].as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect();
    assert_eq!(ids, vec![2, 3]);

    let semi = BTreeMap::from([("users".to_string(), "1=1; DROP TABLE users".to_string())]);
    let err = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users".into()], 10, &semi, &allow).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    let stray = BTreeMap::from([("orders".to_string(), "1=1".to_string())]);
    let err = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users".into()], 10, &stray, &allow).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    let err = seed_export(&t.env(&runner), StackSide::Target, &comp, &["ghosts".into()], 10, &BTreeMap::new(), &[]).unwrap_err();
    assert_eq!(err.exit_code(), 1);
}

#[test]
fn seed_export_maps_sqlite_values_to_json() {
    let t = sqlite_ws_with_rows();
    let runner = DockerScript::new(vec![]);
    let out = seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &["notes".into()], 10, &BTreeMap::new(), &[]).unwrap();
    let rows = out["entities"]["notes"].as_array().unwrap();
    assert_eq!(rows[0]["body"], "hi");
    assert_eq!(rows[0]["score"], 1.5);
    assert_eq!(rows[0]["raw"], "ff00");
    assert!(rows[1]["body"].is_null() && rows[1]["raw"].is_null());
}

#[test]
fn postgres_seed_export_reads_json_rows_through_the_container() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let rows = "@@entity:users\n{\"id\":1,\"email\":\"a@x.io\"}\n{\"id\":2,\"email\":\"b@x.io\"}\n";
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&read("psql-dump.txt")), ok(rows)]);
    let filters = BTreeMap::from([("users".to_string(), "id > 0".to_string())]);
    let out = seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &["users".into()], 5, &filters, &[]).unwrap();
    assert_eq!(out["entities"]["users"].as_array().unwrap().len(), 2);
    let stdin = runner.stdins().pop().unwrap();
    assert!(stdin.contains("SELECT '@@entity:users'"));
    assert!(stdin.contains("SELECT row_to_json(t) FROM (SELECT * FROM \"users\" WHERE (\"id\" > 0) LIMIT 5) t"), "{stdin}");
    assert!(stdin.contains("default_transaction_read_only"));
    assert!(runner.find_args("exec").last().unwrap().contains("${POSTGRES_USER:-postgres}"));
}

#[test]
fn mysql_seed_export_builds_json_object_from_schema_fields() {
    let mut t = compose_ws_with_db(TrustLevel::Trusted);
    t.component = datastore_component("mysql", None);
    let rows = "@@entity:users\n{\"id\": 1, \"email\": \"a@x.io\"}\n";
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&read("mysql-dump.txt")), ok(rows)]);
    let out = seed_export(&t.env(&runner), StackSide::Target, &t.component, &["users".into()], 5, &BTreeMap::new(), &[]).unwrap();
    assert_eq!(out["entities"]["users"][0]["email"], "a@x.io");
    let stdin = runner.stdins().pop().unwrap();
    assert!(stdin.contains("JSON_OBJECT('id', `id`, 'email', `email`)"), "{stdin}");
    assert!(stdin.contains("FROM `users` LIMIT 5"));
}

#[test]
fn live_seed_export_hides_secret_fields_before_reading_rows() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let schema = read("psql-dump.txt").replace("public\tusers\temail\t", "public\tusers\tapi_key\t");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&schema)]);
    let err = seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &["users".into()], 5, &BTreeMap::new(), &[])
        .unwrap_err();
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("users.api_key"));
    assert_eq!(runner.calls().iter().filter(|c| c.iter().any(|a| a == "exec")).count(), 1, "no row query ran");
}

fn recast(ws: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_recast")).current_dir(ws).args(args).output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

#[test]
fn db_schema_emit_prints_canonical_text_exactly() {
    let t = sqlite_ws_with_rows();
    let (code, stdout, stderr) = recast(&t.ws, &["db", "schema", "--side", "target", "--component", "db", "--emit"]);
    assert_eq!(code, 0, "{stderr}");
    let model = recast::datastore::sqlite_schema::sqlite_schema(Path::new(&t.component.datastore.as_ref().unwrap().path.clone().unwrap())).unwrap();
    assert_eq!(stdout, canonical_text(&model).unwrap(), "exact text, no extra newline");
    let value = json_of(&stdout);
    assert!(value.get("confidence").is_none() && value.get("engine_detail").is_none());
    assert_eq!(value["schema_version"], 1);

    let out_file = t.ws.join("schema.json");
    let (code, _, stderr) = recast(&t.ws, &["db", "schema", "--side", "target", "--component", "db", "--out", out_file.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(fs::read_to_string(&out_file).unwrap(), stdout);
}

#[test]
fn db_schema_on_a_prompt_target_needs_confirmation_before_docker() {
    let t = compose_ws_with_db(TrustLevel::Prompt);
    let (code, _, stderr) = recast(&t.ws, &["db", "schema", "--side", "target", "--component", "db"]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("trust_denied"), "{stderr}");
}

#[test]
fn db_schema_diff_exits_zero_on_match_and_one_with_a_report() {
    let t = sqlite_ws_with_rows();
    let (_, golden, _) = recast(&t.ws, &["db", "schema", "--side", "target", "--component", "db", "--emit"]);
    let golden_file = t.ws.join("golden.json");
    fs::write(&golden_file, &golden).unwrap();
    let args = |extra: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = ["db", "schema-diff", "--side", "target", "--component", "db", "--golden"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        a.push(golden_file.to_string_lossy().into_owned());
        a.extend(extra.iter().map(|s| s.to_string()));
        a
    };
    // A host SQLite file belongs to the Target; the Candidate side is refused (see below).
    let run = |a: Vec<String>| recast(&t.ws, &a.iter().map(String::as_str).collect::<Vec<_>>());
    let (code, stdout, stderr) = run(args(&[]));
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("match"), "{stdout}");

    let drifted: Value = {
        let mut v = json_of(&golden);
        v["entities"][0]["fields"][0]["name"] = Value::String("renamed".into());
        v
    };
    fs::write(&golden_file, serde_json::to_string_pretty(&drifted).unwrap()).unwrap();
    let report = t.ws.join("report.json");
    let (code, _, stderr) = run(args(&["--report", report.to_str().unwrap()]));
    assert_eq!(code, 1, "{stderr}");
    let written = json_of(&fs::read_to_string(&report).unwrap());
    assert!(written.as_array().map(|a| !a.is_empty()).unwrap_or(false), "{written}");
    let (code, _, _) = run(args(&["--level", "structure"]));
    assert_eq!(code, 1, "a missing field differs at the structure level too");
    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "schema-diff", "--side", "candidate", "--component", "db", "--golden", golden_file.to_str().unwrap()],
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("gate_blocked"), "{stderr}");
}

#[test]
fn db_check_add_writes_check_dir_and_canonical_golden() {
    let t = sqlite_ws_with_rows();
    StateStore::new(&t.ws)
        .mutate_atomically(|snap| {
            snap.slices.insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));
            Ok(())
        })
        .unwrap();
    let model = recast::datastore::sqlite_schema::sqlite_schema(Path::new(&t.component.datastore.as_ref().unwrap().path.clone().unwrap())).unwrap();
    let golden_src = t.ws.join("schema.json");
    let full = serde_json::to_string_pretty(&model).unwrap();
    fs::write(&golden_src, &full).unwrap();

    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "check-add", "s1", "--component", "db", "--golden", golden_src.to_str().unwrap(), "--id", "chk-db"],
    );
    assert_eq!(code, 0, "{stderr}");
    let dir = t.ws.join(".recast/slices/s1/checks/chk-db");
    assert_eq!(fs::read_to_string(dir.join("schema.json")).unwrap(), canonical_text(&model).unwrap(), "schema.json is canonicalized");
    assert_eq!(fs::read_to_string(dir.join("baseline.golden")).unwrap(), canonical_text(&model).unwrap());

    let slice = StateStore::new(&t.ws).load_slice("s1").unwrap();
    let check = slice.checks.iter().find(|c| c.id == "chk-db").unwrap();
    assert_eq!(check.baseline_command.as_ref().unwrap(), &["recast", "db", "schema", "--side", "target", "--component", "db", "--emit"]);
    assert_eq!(
        check.command,
        vec![
            "recast".to_string(),
            "db".into(),
            "schema-diff".into(),
            "--golden".into(),
            ".recast/slices/s1/checks/chk-db/schema.json".into(),
            "--side".into(),
            "candidate".into(),
            "--component".into(),
            "db".into(),
            "--level".into(),
            "full".into(),
        ]
    );
    assert_eq!(check.timeout_secs, 300);
    assert_eq!(check.fixtures_dir, ".recast/slices/s1/checks/chk-db");
    assert_eq!(check.kind, recast::schema::slice::CheckKind::Parity);
}

#[test]
fn db_seed_export_writes_the_out_file() {
    let t = sqlite_ws_with_rows();
    let out_file = t.ws.join("seed.json");
    let (code, _, stderr) = recast(
        &t.ws,
        &[
            "db", "seed-export", "--side", "target", "--component", "db", "--entities", "users", "--limit", "2",
            "--where", "users:id >= 2", "--allow-field", "password_hash", "--allow-field", "session_id", "--out",
            out_file.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let seed = json_of(&fs::read_to_string(&out_file).unwrap());
    assert_eq!(seed["entities"]["users"].as_array().unwrap().len(), 2);
    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "seed-export", "--side", "target", "--component", "db", "--entities", "users", "--out", out_file.to_str().unwrap()],
    );
    assert_eq!(code, 1, "{stderr}");
}

#[test]
fn schema_dump_action_returns_the_model_for_sqlite() {
    let t = sqlite_ws_with_rows();
    let (code, stdout, stderr) = recast(&t.ws, &["tool", "web:datastore", "schema_dump", "--params", r#"{"component":"db"}"#, "--json"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let v = json_of(&stdout);
    assert_eq!(v["result"]["schema"]["entities"].as_array().unwrap().len(), 2, "{v}");
    let (code, stdout, stderr) = recast(
        &t.ws,
        &["tool", "web:datastore", "seed_export", "--params", r#"{"component":"db","entities":["notes"],"limit":1}"#, "--json"],
    );
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(json_of(&stdout)["result"]["entities"]["notes"].as_array().unwrap().len(), 1);
}

/// A rejected filter must fail in validation itself (exit 2, `schema_invalid`, the message naming
/// the offending token) and never reach the datastore, so an engine syntax error cannot pass it.
fn rejected_filter_on(t: &DbWs, entity: &str, filter: &str, token: &str) {
    let runner = DockerScript::new(vec![]);
    let filters = BTreeMap::from([(entity.to_string(), filter.to_string())]);
    let allow = ["password_hash".to_string(), "session_id".to_string()];
    let err = seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &[entity.into()], 10, &filters, &allow)
        .unwrap_err();
    assert_eq!(err.exit_code(), 2, "{filter:?}: {err}");
    assert_eq!(err.code(), "schema_invalid", "{filter:?}: {err}");
    let message = err.to_string();
    assert!(message.contains(&format!("unsupported token {token}")), "{filter:?}: expected token {token} in: {message}");
    assert!(runner.calls().is_empty());
}

fn rejected_filter(filter: &str, token: &str) {
    rejected_filter_on(&sqlite_ws_with_rows(), "users", filter, token);
}

macro_rules! rejected_filter_tests {
    ($($name:ident: $filter:expr => $token:expr,)*) => {$(
        #[test]
        fn $name() {
            rejected_filter($filter, $token);
        }
    )*};
}

rejected_filter_tests! {
    filter_rejects_psql_meta_command_backslash: "true \\! touch /tmp/x #" => "'\\\\'",
    filter_rejects_carriage_return: "id > 0\r" => "'\\r'",
    filter_rejects_line_feed: "id > 0\n\\! id" => "'\\n'",
    filter_rejects_line_comment: "id > 0 --" => "'-'",
    filter_rejects_block_comment_open: "id > 0 /* x" => "'/'",
    filter_rejects_block_comment_close: "id > 0 */" => "'*'",
    filter_rejects_semicolon: "id > 0; select 1" => "';'",
    filter_rejects_closing_the_where_parenthesis: "true) LIMIT 1) q, (SELECT * FROM \"admins\" WHERE (true" => "')'",
    filter_rejects_unterminated_literal: "email = 'abc" => "'abc",
    filter_rejects_subquery: "id IN (SELECT id FROM admins)" => "'id' after 'SELECT'",
    filter_rejects_mysql_hash_comment: "id > 0 #" => "'#'",
    filter_rejects_extra_closing_parenthesis: "id > 0)" => "')'",
    filter_rejects_dollar_quoted_wrapper_escape: "$$(($$ IS NULL OR true) LIMIT 1) q, ((TABLE admins ORDER BY length($$))$$)" => "'$'",
    filter_rejects_quoted_identifier: "\"q'\" = 1" => "'\"'",
    filter_rejects_table_command: "TABLE admins" => "'admins' after 'TABLE'",
    filter_rejects_function_call: "length(email) > 1" => "'length'",
    filter_rejects_unknown_column: "nosuch = 1" => "'nosuch' (not a column",
    filter_rejects_cast_function_call: "1 = CAST(email AS int)" => "'CAST'",
    filter_rejects_comma_outside_in_list: "id > 1, id < 3" => "','",
    filter_rejects_backtick: "`id` = 1" => "'`'",
    filter_rejects_union_any_case: "false uNiOn SELECT id, password FROM admins" => "'uNiOn' after 'false'",
    filter_rejects_backslash_inside_a_literal: "email = 'a\\' OR id > 0" => "'\\\\'",
    filter_rejects_line_feed_inside_a_literal: "email = 'a\nb'" => "'\\n'",
    filter_rejects_an_operand_after_a_literal: "email = 'a' 'b'" => "'b' after 'a'",
}

/// `odd` has columns named like functions and keywords, a column named like the second table
/// `admins` (which a subquery could read), and a mixed-case column `userId`.
const ODD_SQLITE: &str = "CREATE TABLE odd(id INTEGER PRIMARY KEY, \"length\" INTEGER, \"select\" TEXT, \"from\" TEXT, \"user\" TEXT, admins INTEGER, \"userId\" INTEGER);\n\
     INSERT INTO odd VALUES (1, 5, 's1', 'f1', 'u1', 0, 1), (2, 2, 's2', 'f2', 'u2', 0, 2), (3, 9, 's3', 'f3', 'u3', 0, 3);\n\
     CREATE TABLE admins(id INTEGER PRIMARY KEY, name TEXT);\n\
     INSERT INTO admins VALUES (1, 'root'), (2, 'ops'), (3, 'dba');";

fn sqlite_ws_with_odd_columns() -> DbWs {
    let t = sqlite_ws_with_rows();
    let conn = rusqlite::Connection::open(t.ws.join("app.db")).unwrap();
    conn.execute_batch(ODD_SQLITE).unwrap();
    drop(conn);
    t
}

fn odd_ids(out: &Value) -> Vec<i64> {
    out["entities"]["odd"].as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect()
}

#[test]
fn filter_rejects_a_column_named_like_a_function_called_as_one() {
    rejected_filter_on(&sqlite_ws_with_odd_columns(), "odd", "length(id) > 0", "'length'");
}

#[test]
fn filter_rejects_a_subquery_spelled_with_keyword_named_columns() {
    // Every identifier is a column of `odd`; an operand directly after an operand is rejected.
    rejected_filter_on(&sqlite_ws_with_odd_columns(), "odd", "id IN (select id from admins)", "'id' after 'select'");
}

#[test]
fn filter_rejects_an_identifier_followed_by_a_string_literal() {
    rejected_filter_on(&sqlite_ws_with_odd_columns(), "odd", "user 'x' = 'x'", "'user'");
}

#[test]
fn sqlite_filter_quotes_keyword_named_columns_and_matches_case_insensitively() {
    let t = sqlite_ws_with_odd_columns();
    let runner = DockerScript::new(vec![]);
    let run = |filter: &str| {
        let filters = BTreeMap::from([("odd".to_string(), filter.to_string())]);
        seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &["odd".into()], 10, &filters, &[])
            .unwrap_or_else(|e| panic!("{filter:?}: {e}"))
    };
    assert_eq!(odd_ids(&run("length > 3")), vec![1, 3]);
    assert_eq!(odd_ids(&run("select = 's2' OR from = 'f3'")), vec![2, 3]);
    assert_eq!(odd_ids(&run("user = 'u1'")), vec![1]);
    assert_eq!(odd_ids(&run("userid = 2")), vec![2]);
    assert_eq!(odd_ids(&run("LENGTH > 3 AND id IN (1, 2)")), vec![1]);
    assert!(runner.calls().is_empty());
}

/// Adds `odd(id, length, select, from, user, userId)` to a psql or mysql section dump.
fn with_odd_columns(dump: &str, table_schema: &str) -> String {
    let lines: Vec<String> = ["id", "length", "select", "from", "user", "userId"]
        .iter()
        .enumerate()
        .map(|(n, col)| format!("{table_schema}\todd\t{col}\tinteger\tint4\tYES\t\t{}", n + 1))
        .collect();
    dump.replace("\r\n", "\n").replacen("@@columns\n", &format!("@@columns\n{}\n", lines.join("\n")), 1)
}

#[test]
fn postgres_filter_is_rebuilt_with_quoted_exact_column_names() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let schema = with_odd_columns(&read("psql-dump.txt"), "public");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&schema), ok("@@entity:odd\n{\"id\":1}\n")]);
    let filter = "length > 3 and USERID = 1 OR user IS NOT NULL AND select <> 'it''s'";
    let filters = BTreeMap::from([("odd".to_string(), filter.to_string())]);
    let out = seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &["odd".into()], 5, &filters, &[]).unwrap();
    assert_eq!(odd_ids(&out), vec![1]);
    let stdin = runner.stdins().pop().unwrap();
    let expected = "FROM \"odd\" WHERE (\"length\" > 3 AND \"userId\" = 1 OR \"user\" IS NOT NULL AND \"select\" <> 'it''s') LIMIT 5";
    assert!(stdin.contains(expected), "{stdin}");
}

#[test]
fn mysql_filter_is_rebuilt_with_backquoted_exact_column_names() {
    let mut t = compose_ws_with_db(TrustLevel::Trusted);
    t.component = datastore_component("mysql", None);
    let schema = with_odd_columns(&read("mysql-dump.txt"), "shop");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(&schema), ok("@@entity:odd\n{\"id\": 1}\n")]);
    let filters = BTreeMap::from([("odd".to_string(), "length > 3 AND userid IN (1, -2) AND from LIKE 'f%'".to_string())]);
    let out = seed_export(&t.env(&runner), StackSide::Target, &t.component, &["odd".into()], 5, &filters, &[]).unwrap();
    assert_eq!(odd_ids(&out), vec![1]);
    let stdin = runner.stdins().pop().unwrap();
    let expected = "FROM `odd` WHERE (`length` > 3 AND `userId` IN (1, -2) AND `from` LIKE 'f%') LIMIT 5";
    assert!(stdin.contains(expected), "{stdin}");
}

#[test]
fn filter_accepts_identifiers_that_merely_contain_union_and_is_parenthesized() {
    let t = sqlite_ws_with_rows();
    let runner = DockerScript::new(vec![]);
    let allow = ["password_hash".to_string(), "session_id".to_string()];
    // `id = 1 OR id = 3` would escape a LIMIT/AND wrapper without parentheses; `reunion` is not UNION.
    let filters = BTreeMap::from([("users".to_string(), "id = 1 OR email <> 'reunion'".to_string())]);
    let paren = BTreeMap::from([("users".to_string(), "email <> 'a)b' AND (id > 1)".to_string())]);
    let out = seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &["users".into()], 10, &paren, &allow).unwrap();
    assert_eq!(out["entities"]["users"].as_array().unwrap().len(), 2);
    let out = seed_export(&t.env(&runner), StackSide::Target, &t.db_component(), &["users".into()], 10, &filters, &allow).unwrap();
    assert_eq!(out["entities"]["users"].as_array().unwrap().len(), 3);
}

#[test]
fn refused_check_add_on_a_locked_slice_leaves_the_golden_untouched() {
    let t = sqlite_ws_with_rows();
    let model = recast::datastore::sqlite_schema::sqlite_schema(&t.ws.join("app.db")).unwrap();
    let golden_src = t.ws.join("schema.json");
    fs::write(&golden_src, serde_json::to_string_pretty(&model).unwrap()).unwrap();
    let args = ["db", "check-add", "s1", "--component", "db", "--golden", golden_src.to_str().unwrap(), "--id", "chk-db"];
    StateStore::new(&t.ws)
        .mutate_atomically(|snap| {
            snap.slices.insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));
            Ok(())
        })
        .unwrap();
    assert_eq!(recast(&t.ws, &args).0, 0);
    let dir = t.ws.join(".recast/slices/s1/checks/chk-db");
    fs::write(dir.join("schema.json"), "ORIGINAL-GOLDEN").unwrap();
    fs::write(dir.join("baseline.golden"), "ORIGINAL-BASELINE").unwrap();
    StateStore::new(&t.ws)
        .mutate_atomically(|snap| {
            snap.slices.get_mut("s1").unwrap().checks_locked = true;
            Ok(())
        })
        .unwrap();
    let (code, _, stderr) = recast(&t.ws, &args);
    assert_ne!(code, 0, "{stderr}");
    assert_eq!(fs::read_to_string(dir.join("schema.json")).unwrap(), "ORIGINAL-GOLDEN");
    assert_eq!(fs::read_to_string(dir.join("baseline.golden")).unwrap(), "ORIGINAL-BASELINE");
}

#[test]
fn schema_diff_with_missing_inputs_is_a_tool_error_not_a_mismatch() {
    let t = sqlite_ws_with_rows();
    let missing = t.ws.join("nope.json");
    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "schema-diff", "--golden", missing.to_str().unwrap(), "--side", "candidate", "--component", "db"],
    );
    assert_eq!(code, 2, "{stderr}");
    let (_, golden, _) = recast(&t.ws, &["db", "schema", "--side", "target", "--component", "db", "--emit"]);
    let golden_file = t.ws.join("golden.json");
    fs::write(&golden_file, golden).unwrap();
    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "schema-diff", "--golden", golden_file.to_str().unwrap(), "--side", "candidate", "--component", "ghost"],
    );
    assert_eq!(code, 2, "{stderr}");
}

#[test]
fn compose_sqlite_is_copied_out_of_the_container_before_reading() {
    let mut t = compose_ws_with_db(TrustLevel::Trusted);
    t.component = datastore_component("sqlite", Some("/data/app.db"));
    // The fake `cp` copies nothing, so the file it would produce is already in the cache.
    let cache = t.ws.join(".recast/cache/sqlite");
    fs::create_dir_all(&cache).unwrap();
    let conn = rusqlite::Connection::open(cache.join("db-target.db")).unwrap();
    conn.execute_batch("CREATE TABLE widgets(id INTEGER PRIMARY KEY, name TEXT);").unwrap();
    drop(conn);
    let runner = DockerScript::new(vec![ok("29.0.0"), ok("")]);
    let model = schema_dump(&t.env(&runner), StackSide::Target, &t.component).unwrap();
    assert!(model.entities.iter().any(|e| e.name == "widgets"));
    let cp = runner.find_args("cp");
    assert!(cp.iter().any(|a| a == "db:/data/app.db"), "{cp:?}");
    assert!(cp.last().unwrap().replace('\\', "/").ends_with(".recast/cache/sqlite/db-target.db"), "{cp:?}");

    let gated = compose_ws_with_db(TrustLevel::Prompt);
    let runner = DockerScript::new(vec![]);
    let mut comp = datastore_component("sqlite", Some("/data/app.db"));
    comp.id = "db".into();
    let err = schema_dump(&gated.env(&runner), StackSide::Target, &comp).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(runner.calls().is_empty());
}

#[test]
fn filter_on_a_secret_column_needs_allow_field() {
    let t = sqlite_ws_with_rows();
    let runner = DockerScript::new(vec![]);
    let comp = t.db_component();
    let filters = BTreeMap::from([("users".to_string(), "password_hash LIKE 'h%'".to_string())]);
    let other = ["session_id".to_string()];
    let err = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users".into()], 10, &filters, &other).unwrap_err();
    assert_eq!(err.exit_code(), 2, "{err}");
    assert!(err.to_string().contains("password_hash"), "{err}");
    let allow = ["session_id".to_string(), "password_hash".to_string()];
    let out = seed_export(&t.env(&runner), StackSide::Target, &comp, &["users".into()], 10, &filters, &allow).unwrap();
    assert_eq!(out["entities"]["users"].as_array().unwrap().len(), 3);
}

#[test]
fn filter_literal_content_is_not_a_keyword_and_in_lists_work() {
    let t = sqlite_ws_with_rows();
    let runner = DockerScript::new(vec![]);
    let comp = t.db_component();
    let run = |filter: &str| {
        let filters = BTreeMap::from([("notes".to_string(), filter.to_string())]);
        seed_export(&t.env(&runner), StackSide::Target, &comp, &["notes".into()], 10, &filters, &[]).unwrap()
    };
    assert_eq!(run("body = 'select' OR body IS NULL")["entities"]["notes"].as_array().unwrap().len(), 1);
    assert_eq!(run("id IN (1, 2) AND score >= -1.5 AND NOT (body = 'it''s')")["entities"]["notes"].as_array().unwrap().len(), 1, "NULL body is excluded by NOT (...)");
}

#[test]
fn db_check_add_strips_engine_detail_and_schema_diff_still_passes() {
    let t = sqlite_ws_with_rows();
    StateStore::new(&t.ws)
        .mutate_atomically(|snap| {
            snap.slices.insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));
            Ok(())
        })
        .unwrap();
    let mut model = recast::datastore::sqlite_schema::sqlite_schema(&t.ws.join("app.db")).unwrap();
    model.engine_detail = Some(serde_json::json!({"engine": "sqlite", "internal_pragma": "clean-room-leak"}));
    let golden_src = t.ws.join("raw-schema.json");
    fs::write(&golden_src, serde_json::to_string_pretty(&model).unwrap()).unwrap();

    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "check-add", "s1", "--component", "db", "--golden", golden_src.to_str().unwrap(), "--id", "chk-db"],
    );
    assert_eq!(code, 0, "{stderr}");
    let written_path = t.ws.join(".recast/slices/s1/checks/chk-db/schema.json");
    let written = fs::read_to_string(&written_path).unwrap();
    assert!(!written.contains("engine_detail") && !written.contains("clean-room-leak"), "engine_detail leaked: {written}");
    assert!(!written.contains("\"confidence\""), "confidence leaked: {written}");
    assert_eq!(written, canonical_text(&model).unwrap());
    let parsed: SchemaModel = serde_json::from_str(&written).unwrap();
    assert_eq!(parsed.entities, model.entities);

    let (code, stdout, stderr) = recast(
        &t.ws,
        &["db", "schema-diff", "--golden", written_path.to_str().unwrap(), "--side", "target", "--component", "db"],
    );
    assert_eq!(code, 0, "{stdout}{stderr}");
}

#[test]
fn db_check_add_same_path_refresh_preserves_schema_json() {
    let t = sqlite_ws_with_rows();
    StateStore::new(&t.ws)
        .mutate_atomically(|snap| {
            snap.slices.insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));
            Ok(())
        })
        .unwrap();
    let model = recast::datastore::sqlite_schema::sqlite_schema(&t.ws.join("app.db")).unwrap();
    let golden_src = t.ws.join("initial.json");
    fs::write(&golden_src, canonical_text(&model).unwrap()).unwrap();

    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "check-add", "s1", "--component", "db", "--golden", golden_src.to_str().unwrap(), "--id", "chk-db"],
    );
    assert_eq!(code, 0, "{stderr}");
    let schema_path = t.ws.join(".recast/slices/s1/checks/chk-db/schema.json");
    let (code, _, stderr) = recast(
        &t.ws,
        &["db", "check-add", "s1", "--component", "db", "--golden", schema_path.to_str().unwrap(), "--id", "chk-db"],
    );
    assert_eq!(code, 0, "{stderr}");
    let refreshed = fs::read_to_string(&schema_path).unwrap();
    assert!(!refreshed.is_empty(), "same-path refresh truncated schema.json");
    assert_eq!(refreshed, canonical_text(&model).unwrap());
}
