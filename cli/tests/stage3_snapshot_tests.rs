mod common;

use common::stage3::{
    command_ws_with_sqlite, compose_ws_with_db, compose_ws_with_db_reset_restore, compose_ws_with_engine,
    datastore_component, fail, ok, write_snapshot, DockerScript,
};
use recast::schema::component::ComponentsDoc;
use recast::schema::project::TrustLevel;
use recast::schema::stack::StackSide;
use recast::stacks::{snapshot_restore, snapshot_take, snapshot_take_for, stack_reset, SnapshotSource};
use recast::trust_guard::Confirmation;
use serde_json::Value;
use std::fs;

#[test]
fn snapshot_from_stack_writes_manifest_outside_vault() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok("")]).on_cp_write("PGDMP-bytes");
    let out = snapshot_take(&t.env(&runner), "baseline", SnapshotSource::Stack, false).unwrap();
    let manifest = t.ws.join(".recast/cache/snapshots/baseline/manifest.json");
    assert!(manifest.is_file());
    assert_eq!(out["entries"][0]["engine"], "postgres");
    assert_eq!(fs::read_to_string(t.ws.join(".recast/cache/snapshots/baseline/db.dump")).unwrap(), "PGDMP-bytes");
    assert!(!t.ws.join(".recast/vault").read_dir().unwrap().any(|e| e.unwrap().file_name() == "snapshots"));
    assert!(runner.find_args("exec").last().unwrap().contains("pg_dump -Fc"));
}

#[test]
fn duplicate_snapshot_name_is_refused() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok("")]).on_cp_write("x");
    snapshot_take(&t.env(&runner), "baseline", SnapshotSource::Stack, false).unwrap();
    assert_eq!(
        snapshot_take(&t.env(&runner), "baseline", SnapshotSource::Stack, false).unwrap_err().code(),
        "invalid_transition"
    );
}

#[test]
fn duplicate_name_is_refused_before_trust_and_docker() {
    let t = compose_ws_with_db(TrustLevel::Prompt);
    write_snapshot(&t.ws, "baseline", "postgres");
    let runner = DockerScript::new(vec![]);
    let err = snapshot_take(&t.env(&runner), "baseline", SnapshotSource::Stack, false).unwrap_err();
    assert_eq!(err.code(), "invalid_transition");
    assert!(runner.calls().is_empty());
}

#[test]
fn reset_restore_uses_snapshot_and_requires_name() {
    let t = compose_ws_with_db_reset_restore(TrustLevel::Trusted, Some("baseline"));
    write_snapshot(&t.ws, "baseline", "postgres");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok("")]);
    stack_reset(&t.env(&runner), StackSide::Target).unwrap();
    assert!(runner.find_args("exec").last().unwrap().contains("pg_restore --clean --if-exists"));
    assert!(runner.calls().iter().all(|c| !c.contains(&"down".to_string())));
    let t2 = compose_ws_with_db_reset_restore(TrustLevel::Trusted, None);
    assert_eq!(stack_reset(&t2.env(&DockerScript::new(vec![])), StackSide::Target).unwrap_err().code(), "gate_blocked");
}

#[test]
fn snapshot_on_prompt_without_confirmation_is_denied() {
    let t = compose_ws_with_db(TrustLevel::Prompt);
    let runner = DockerScript::new(vec![]);
    assert_eq!(
        snapshot_take(&t.env_with(&runner, Confirmation::None), "b", SnapshotSource::Stack, false).unwrap_err().code(),
        "trust_denied"
    );
    assert!(runner.calls().is_empty());
}

#[test]
fn mysql_snapshot_dumps_inside_the_container_without_credentials_on_argv() {
    let t = compose_ws_with_engine(TrustLevel::Trusted, "mysql");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok("")]).on_cp_write("-- dump");
    let out = snapshot_take(&t.env(&runner), "m", SnapshotSource::Stack, false).unwrap();
    assert_eq!(out["entries"][0]["engine"], "mysql");
    assert_eq!(out["entries"][0]["file"], "db.sql");
    let script = runner.find_args("exec").last().unwrap().clone();
    assert!(script.contains("mysqldump --single-transaction --routines"), "{script}");
    assert!(script.contains("export MYSQL_PWD=\"$PW\""), "{script}");
    assert!(script.contains("/tmp/recast.sql"));
    let cp = runner.find_args("cp");
    assert!(cp.iter().any(|a| a == "db:/tmp/recast.sql"), "{cp:?}");
    assert!(!runner.all_args_text().contains("SENTINEL_9F3A"));
    assert!(runner.all_env_text().is_empty());
}

#[test]
fn mysql_restore_copies_the_dump_in_then_loads_it() {
    let t = compose_ws_with_engine(TrustLevel::Trusted, "mysql");
    write_snapshot(&t.ws, "m", "mysql");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok("")]);
    snapshot_restore(&t.env(&runner), StackSide::Target, "m").unwrap();
    let calls = runner.calls();
    assert!(calls[1].iter().any(|a| a == "cp") && calls[1].iter().any(|a| a == "db:/tmp/recast.sql"));
    assert!(calls[2].last().unwrap().contains("< /tmp/recast.sql"));
}

#[test]
fn sqlite_snapshot_round_trips_a_real_file_on_a_command_stack() {
    let t = command_ws_with_sqlite(TrustLevel::Trusted);
    let db = t.ws.join("app.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('before');").unwrap();
    }
    let runner = DockerScript::new(vec![]);
    let out = snapshot_take(&t.env(&runner), "s", SnapshotSource::Stack, false).unwrap();
    assert_eq!(out["entries"][0]["engine"], "sqlite");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("UPDATE t SET v = 'after';").unwrap();
    }
    snapshot_restore(&t.env(&runner), StackSide::Target, "s").unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    let v: String = conn.query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap();
    assert_eq!(v, "before");
    assert!(runner.calls().is_empty(), "a host SQLite file needs no Docker call");
}

#[test]
fn sqlite_on_compose_goes_through_cp_both_ways() {
    let mut t = compose_ws_with_engine(TrustLevel::Trusted, "sqlite");
    t.component.datastore.as_mut().unwrap().path = Some("/data/app.db".into());
    t.store
        .save_components(&ComponentsDoc { schema_version: 1, components: vec![t.component.clone()] })
        .unwrap();
    let runner = DockerScript::new(vec![ok("29.0.0"), ok("")]).on_cp_write("SQLite format 3");
    snapshot_take(&t.env(&runner), "s", SnapshotSource::Stack, false).unwrap();
    assert!(runner.find_args("cp").iter().any(|a| a == "db:/data/app.db"));
    let runner = DockerScript::new(vec![ok("29.0.0"), ok("")]);
    snapshot_restore(&t.env(&runner), StackSide::Target, "s").unwrap();
    let cp = runner.find_args("cp");
    assert_eq!(cp.last().unwrap(), "db:/data/app.db");
}

#[test]
fn dump_file_source_copies_the_file_and_needs_no_docker() {
    let t = compose_ws_with_db(TrustLevel::Prompt);
    let dump = t.tmp.path().join("my dump.sql");
    fs::write(&dump, "COPY users").unwrap();
    let runner = DockerScript::new(vec![]);
    let out = snapshot_take(&t.env(&runner), "d", SnapshotSource::DumpFile(dump), false).unwrap();
    assert_eq!(out["entries"][0]["file"], "db.dump");
    assert_eq!(fs::read_to_string(t.ws.join(".recast/cache/snapshots/d/db.dump")).unwrap(), "COPY users");
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(t.ws.join(".recast/cache/snapshots/d/manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["entries"][0]["sha256"].as_str().unwrap().len(), 64);
    assert!(runner.calls().is_empty());
}

#[test]
fn dump_file_with_several_datastores_asks_for_a_component() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let mut second = datastore_component("postgres", None);
    second.id = "db2".into();
    t.store
        .save_components(&ComponentsDoc { schema_version: 1, components: vec![t.component.clone(), second] })
        .unwrap();
    let dump = t.tmp.path().join("x.dump");
    fs::write(&dump, "x").unwrap();
    let runner = DockerScript::new(vec![]);
    let err = snapshot_take(&t.env(&runner), "d", SnapshotSource::DumpFile(dump.clone()), false).unwrap_err();
    assert_eq!(err.code(), "schema_invalid");
    assert!(err.to_string().contains("--component"));
    snapshot_take_for(&t.env(&runner), "d", SnapshotSource::DumpFile(dump), false, Some("db2")).unwrap();
    assert!(t.ws.join(".recast/cache/snapshots/d/db2.dump").is_file());
}

#[test]
fn restore_of_a_missing_snapshot_is_not_found_and_unsafe_names_are_refused() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let runner = DockerScript::new(vec![]);
    assert_eq!(snapshot_restore(&t.env(&runner), StackSide::Target, "nope").unwrap_err().code(), "not_found");
    assert_eq!(snapshot_restore(&t.env(&runner), StackSide::Target, "../x").unwrap_err().code(), "path_traversal");
    assert!(runner.calls().is_empty());
}

#[test]
fn restore_on_prompt_without_confirmation_is_denied() {
    let t = compose_ws_with_db(TrustLevel::Prompt);
    write_snapshot(&t.ws, "b", "postgres");
    let runner = DockerScript::new(vec![]);
    let err = snapshot_restore(&t.env_with(&runner, Confirmation::None), StackSide::Target, "b").unwrap_err();
    assert_eq!(err.code(), "trust_denied");
}

#[test]
fn a_failed_dump_leaves_no_snapshot_behind() {
    let t = compose_ws_with_db(TrustLevel::Trusted);
    let runner = DockerScript::new(vec![ok("29.0.0"), fail(1, "pg_dump: boom")]);
    let err = snapshot_take(&t.env(&runner), "b", SnapshotSource::Stack, false).unwrap_err();
    assert_eq!(err.code(), "tool_error");
    let dir = t.ws.join(".recast/cache/snapshots");
    assert!(!dir.exists() || dir.read_dir().unwrap().next().is_none());
}
