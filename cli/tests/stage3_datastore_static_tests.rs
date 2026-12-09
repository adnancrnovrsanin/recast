use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use recast::datastore::declarative::{parse_prisma, parse_rails_schema, parse_sql_ddl, parse_sql_migrations};
use recast::datastore::diff::{diff_schema, DiffLevel};
use recast::datastore::model::{default_kind, type_family, DefaultKind, TypeFamily};
use recast::datastore::sqlite_schema::sqlite_schema;
use recast::schema::component::{
    ComponentOrigin, ComponentRecord, ComponentRole, ComponentsDoc, OriginKind, RuntimeInfo,
};
use recast::state_store::StateStore;
use serde_json::Value;
use tempfile::TempDir;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/schema")
}

fn read(name: &str) -> String {
    fs::read_to_string(fixtures().join(name)).unwrap()
}

#[test]
fn type_families_and_default_kinds() {
    assert_eq!(type_family("VARCHAR(200)"), TypeFamily::Text);
    assert_eq!(type_family("timestamptz"), TypeFamily::Timestamp);
    assert_eq!(type_family("numeric(10,2)"), TypeFamily::Decimal);
    assert_eq!(type_family("bigserial"), TypeFamily::Integer);
    assert_eq!(type_family("smallserial"), TypeFamily::Integer);
    assert_eq!(type_family("jsonb"), TypeFamily::Json);
    assert_eq!(type_family("double precision"), TypeFamily::Float);
    assert_eq!(type_family("bit(1)"), TypeFamily::Boolean);
    assert_eq!(type_family("enum('a','b')"), TypeFamily::Enum);
    assert_eq!(type_family("geometry"), TypeFamily::Text);
    assert_eq!(type_family("mediumint(8) unsigned"), TypeFamily::Integer);
    for blob in ["tinyblob", "mediumblob", "longblob"] {
        assert_eq!(type_family(blob), TypeFamily::Bytes, "{blob}");
    }
    assert_eq!(default_kind("nextval('orders_id_seq'::regclass)"), DefaultKind::Sequence);
    assert_eq!(default_kind("now()"), DefaultKind::Now);
    assert_eq!(default_kind("CURRENT_TIMESTAMP"), DefaultKind::Now);
    assert_eq!(default_kind("'open'::text"), DefaultKind::Literal);
    assert_eq!(default_kind("42"), DefaultKind::Literal);
    assert_eq!(default_kind("false"), DefaultKind::Literal);
    assert_eq!(default_kind("lower(name)"), DefaultKind::Expression);
}

#[test]
fn prisma_rails_and_flyway_produce_comparable_models() {
    let prisma = parse_prisma(&read("schema.prisma")).unwrap();
    let order = prisma.entities.iter().find(|e| e.name == "Order").unwrap();
    assert_eq!(order.references[0].to_entity, "User");
    assert!(order.fields.iter().find(|f| f.name == "note").unwrap().nullable);
    let fly = parse_sql_migrations(&fixtures().join("flyway")).unwrap();
    let orders = fly.entities.iter().find(|e| e.name == "orders").unwrap();
    assert_eq!(orders.references[0].to_entity, "users");
    assert_eq!(orders.indexes[0].fields, vec!["user_id".to_string()]);
    let rails = parse_rails_schema(&read("schema.rb")).unwrap();
    assert_eq!(rails.entities[0].primary_key, vec!["id".to_string()]);
    assert_eq!(fly.confidence, "declarative");
}

#[test]
fn prisma_rails_and_sql_details() {
    let prisma = parse_prisma(&read("schema.prisma")).unwrap();
    let user = prisma.entities.iter().find(|e| e.name == "User").unwrap();
    assert_eq!(user.primary_key, vec!["id".to_string()]);
    assert_eq!(user.unique, vec![vec!["email".to_string()]]);
    let created = user.fields.iter().find(|f| f.name == "createdAt").unwrap();
    assert_eq!(created.type_family, TypeFamily::Timestamp);
    assert_eq!(created.default, Some(DefaultKind::Now));
    assert!(user.fields.iter().all(|f| f.name != "orders"), "list relation fields are not columns");
    let order = prisma.entities.iter().find(|e| e.name == "Order").unwrap();
    assert!(order.fields.iter().all(|f| f.name != "user"));
    assert_eq!(order.references[0].fields, vec!["userId".to_string()]);
    assert_eq!(order.references[0].to_fields, vec!["id".to_string()]);

    let rails = parse_rails_schema(&read("schema.rb")).unwrap();
    let orders = &rails.entities[0];
    assert_eq!(orders.fields[0].name, "id");
    assert!(!orders.fields.iter().find(|f| f.name == "user_id").unwrap().nullable);
    assert_eq!(orders.references[0].fields, vec!["user_id".to_string()]);
    assert_eq!(orders.references[0].to_entity, "users");
    assert_eq!(orders.indexes[0].fields, vec!["user_id".to_string()]);

    let fly = parse_sql_migrations(&fixtures().join("flyway")).unwrap();
    let users = fly.entities.iter().find(|e| e.name == "users").unwrap();
    assert_eq!(users.fields.iter().find(|f| f.name == "email").unwrap().type_family, TypeFamily::Text);
    assert_eq!(users.unique, vec![vec!["email".to_string()]]);
    let id = users.fields.iter().find(|f| f.name == "id").unwrap();
    assert_eq!((id.type_family, id.default, id.nullable), (TypeFamily::Integer, Some(DefaultKind::Sequence), false));
    let orders = fly.entities.iter().find(|e| e.name == "orders").unwrap();
    assert_eq!(orders.references[0].to_fields, vec!["id".to_string()]);
    let created = orders.fields.iter().find(|f| f.name == "created_at").unwrap();
    assert_eq!((created.type_family, created.default), (TypeFamily::Timestamp, Some(DefaultKind::Now)));
}

#[test]
fn sql_ddl_handles_quotes_alter_views_and_constraints() {
    let m = parse_sql_ddl(
        "CREATE TABLE IF NOT EXISTS \"public\".\"t\" (\n\
           \"id\" int, name text DEFAULT 'a;b', -- comment; here\n\
           other_id int, PRIMARY KEY (id, other_id),\n\
           CONSTRAINT fk FOREIGN KEY (other_id) REFERENCES o (id),\n\
           UNIQUE (name));\n\
         ALTER TABLE t ADD COLUMN extra boolean NOT NULL DEFAULT false;\n\
         CREATE UNIQUE INDEX t_name ON t (name);\n\
         CREATE VIEW v AS SELECT 1;",
    )
    .unwrap();
    let t = m.entities.iter().find(|e| e.name == "t").unwrap();
    assert_eq!(t.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["id", "name", "other_id", "extra"]);
    assert_eq!(t.primary_key, vec!["id".to_string(), "other_id".to_string()]);
    assert_eq!(t.fields[1].default, Some(DefaultKind::Literal));
    assert_eq!(t.references[0].to_entity, "o");
    assert_eq!(t.unique, vec![vec!["name".to_string()]]);
    assert!(t.indexes[0].unique);
    assert_eq!(m.entities.iter().find(|e| e.name == "v").unwrap().kind, "view");
}

#[test]
fn migrations_apply_in_numeric_version_order() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("V10__more.sql"), "ALTER TABLE a ADD COLUMN c int;").unwrap();
    fs::write(tmp.path().join("V2__alter.sql"), "ALTER TABLE a ADD COLUMN b int;").unwrap();
    fs::write(tmp.path().join("V1__init.sql"), "CREATE TABLE a (id int);").unwrap();
    let m = parse_sql_migrations(tmp.path()).unwrap();
    let names: Vec<&str> = m.entities[0].fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["id", "b", "c"]);
}

fn assert_schema_invalid<T: std::fmt::Debug>(r: recast::error::Result<T>, what: &str) {
    let e = r.unwrap_err();
    assert!(matches!(e, recast::error::RecastError::SchemaInvalid { .. }), "{what}: {e}");
}

#[test]
fn malformed_input_is_schema_invalid_not_a_panic() {
    assert_schema_invalid(parse_sql_ddl("CREATE TABLE t (a int); ALTER TABLE t ADD INDEX i (a"), "unclosed ADD INDEX");
    assert_schema_invalid(parse_sql_ddl("CREATE TABLE t (a int, INDEX i (a);"), "unclosed INDEX item");
    let model = "model A {\n id Int @id\n b B @relation(fields: ] [, references: [id])\n}\nmodel B {\n id Int @id\n}\n";
    assert_schema_invalid(parse_prisma(model), "reversed relation brackets");
    assert_schema_invalid(parse_prisma("model A {\n id Int @id\n @@unique(]x[)\n}\n"), "reversed @@unique brackets");
    assert_schema_invalid(parse_prisma("model A {\n id Int @id\n @@index\n}\n"), "@@index without arguments");
}

fn migrations(files: &[(&str, &str)]) -> recast::error::Result<recast::datastore::model::SchemaModel> {
    let tmp = TempDir::new().unwrap();
    for (name, text) in files {
        fs::write(tmp.path().join(name), text).unwrap();
    }
    parse_sql_migrations(tmp.path())
}

#[test]
fn migrations_apply_drops_renames_and_retypes() {
    let m = migrations(&[
        ("V1__init.sql", "CREATE TABLE users (id int PRIMARY KEY, name text, legacy text, age int); CREATE TABLE posts (id int PRIMARY KEY, user_id int REFERENCES users(id), CONSTRAINT posts_title_uq UNIQUE (id)); CREATE TABLE tmp (id int); CREATE INDEX idx_age ON users (age);"),
        (
            "V3__change.sql",
            "ALTER TABLE users DROP COLUMN legacy, ALTER COLUMN age TYPE bigint, ALTER COLUMN name SET NOT NULL, ALTER COLUMN name SET DEFAULT 'x', RENAME COLUMN age TO years;\n\
             ALTER TABLE posts DROP CONSTRAINT posts_title_uq;\n\
             ALTER TABLE users RENAME TO members;\n\
             DROP TABLE tmp;",
        ),
        ("V2__more.sql", "ALTER TABLE users ADD COLUMN extra text;"),
    ])
    .unwrap();
    assert_eq!(m.entities.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["members", "posts"]);
    let members = &m.entities[0];
    let names: Vec<&str> = members.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["id", "name", "years", "extra"]);
    let name = members.fields.iter().find(|f| f.name == "name").unwrap();
    assert!(!name.nullable);
    assert_eq!(name.default, Some(DefaultKind::Literal));
    assert_eq!(members.fields.iter().find(|f| f.name == "years").unwrap().type_family, TypeFamily::Integer);
    assert_eq!(members.indexes[0].fields, vec!["years".to_string()]);
    let posts = &m.entities[1];
    assert_eq!(posts.references[0].to_entity, "members");
    assert!(posts.unique.is_empty());
}

#[test]
fn migrations_reject_schema_changes_they_cannot_apply() {
    let base = ("V1__init.sql", "CREATE TABLE a (id int);");
    for (sql, what) in [
        ("ALTER TABLE a FROBNICATE id;", "unknown ALTER clause"),
        ("DROP SCHEMA s;", "DROP SCHEMA"),
        ("ALTER TABLE a DROP COLUMN missing;", "unknown column"),
        ("ALTER TABLE a DROP CONSTRAINT nope;", "unknown constraint"),
        ("DROP TABLE nope;", "unknown table"),
    ] {
        let e = migrations(&[base, ("V2__x.sql", sql)]).unwrap_err();
        assert!(matches!(e, recast::error::RecastError::SchemaInvalid { .. }), "{what}: {e}");
        assert!(e.to_string().contains("V2__x.sql"), "{what}: {e}");
    }
    // Objects that never touch the model are not schema changes.
    assert!(migrations(&[base, ("V2__x.sql", "DROP SEQUENCE s; DROP TABLE IF EXISTS gone;")]).is_ok());
}

#[test]
fn repeatable_migrations_apply_after_versions_and_unprefixed_files_are_ignored() {
    let m = migrations(&[
        ("R__view.sql", "ALTER TABLE a ADD COLUMN r int; CREATE VIEW v AS SELECT id FROM a;"),
        ("V2__x.sql", "ALTER TABLE a ADD COLUMN b int;"),
        ("V1__init.sql", "CREATE TABLE a (id int);"),
        ("notes.sql", "CREATE TABLE ignored (id int);"),
    ])
    .unwrap();
    assert_eq!(m.entities.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["a", "v"]);
    // The repeatable file's ALTER only works because it ran after V1 and V2.
    let columns: Vec<&str> = m.entities[0].fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(columns, ["id", "b", "r"]);
}

#[test]
fn alter_type_updates_enum_values_on_every_field_using_the_enum() {
    let values = |m: &recast::datastore::model::SchemaModel, table: &str| {
        let e = m.entities.iter().find(|e| e.name == table).unwrap();
        e.fields.iter().find(|f| f.name == "mood").unwrap().enum_values.clone()
    };
    let m = migrations(&[
        ("V1__init.sql", "CREATE TYPE mood AS ENUM ('sad', 'ok'); CREATE TABLE a (mood mood); CREATE TABLE b (mood mood NOT NULL);"),
        (
            "V2__add.sql",
            "ALTER TYPE mood ADD VALUE 'happy';\n\
             ALTER TYPE mood ADD VALUE IF NOT EXISTS 'ok';\n\
             ALTER TYPE mood ADD VALUE 'meh' BEFORE 'ok';\n\
             ALTER TYPE mood ADD VALUE 'fine' AFTER 'ok';",
        ),
        ("V3__rename.sql", "ALTER TYPE mood RENAME VALUE 'sad' TO 'blue';"),
    ])
    .unwrap();
    let expected: Vec<String> = ["blue", "meh", "ok", "fine", "happy"].map(String::from).to_vec();
    assert_eq!(values(&m, "a"), expected);
    assert_eq!(values(&m, "b"), expected);
}

#[test]
fn unhandled_create_alter_drop_and_rename_forms_fail_instead_of_being_skipped() {
    let base = ("V1__init.sql", "CREATE TYPE mood AS ENUM ('a'); CREATE TABLE t (id int);");
    for sql in [
        "ALTER TYPE mood ADD VALUE 'a' BEFORE 'zzz';",
        "ALTER TYPE mood DROP ATTRIBUTE x;",
        "ALTER TYPE nope ADD VALUE 'x';",
        "CREATE TYPE pair AS (a int, b int);",
        "CREATE TABLE copy AS SELECT * FROM t;",
        "ALTER VIEW v ADD COLUMN x int;",
        "ALTER DOMAIN d SET NOT NULL;",
        "CREATE DOMAIN d AS int;",
        "DROP DOMAIN d;",
        "CREATE FROBNICATOR x;",
        "RENAME USER a TO b;",
    ] {
        let e = migrations(&[base, ("V2__x.sql", sql)]).unwrap_err();
        assert!(matches!(e, recast::error::RecastError::SchemaInvalid { .. }), "{sql}: {e}");
    }
    // Statements that never change the model stay no-ops.
    let ok = "SET search_path = x; INSERT INTO t VALUES (1); UPDATE t SET id = 2; DELETE FROM t; GRANT ALL ON t TO u; COMMENT ON TABLE t IS 'x'; BEGIN; COMMIT; CREATE SEQUENCE s; CREATE OR REPLACE FUNCTION f() RETURNS int AS 'select 1' LANGUAGE sql; CREATE EXTENSION IF NOT EXISTS pgcrypto; ALTER TYPE mood RENAME TO feeling;";
    assert!(migrations(&[base, ("V2__x.sql", ok)]).is_ok());
}

#[test]
fn unparseable_input_is_schema_invalid() {
    for r in [
        parse_prisma("model User {\n id Int\n"),
        parse_rails_schema("create_table \"x\" do |t|\n t.integer \"a\"\n"),
        parse_sql_ddl("CREATE TABLE t (id int"),
        parse_sql_ddl("SELECT 1;"),
    ] {
        let e = r.unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(matches!(e, recast::error::RecastError::SchemaInvalid { .. }), "{e}");
    }
}

#[test]
fn sqlite_schema_reads_real_file() {
    let tmp = tempfile::TempDir::new().unwrap();
    let db = tmp.path().join("app.db");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE); CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), total REAL); CREATE INDEX idx_orders_user ON orders(user_id);").unwrap();
    drop(c);
    let m = sqlite_schema(&db).unwrap();
    let orders = m.entities.iter().find(|e| e.name == "orders").unwrap();
    assert_eq!(orders.references[0].to_entity, "users");
    assert_eq!(orders.references[0].to_fields, vec!["id".to_string()]);
    assert_eq!(orders.primary_key, vec!["id".to_string()]);
    assert_eq!(orders.indexes[0].fields, vec!["user_id".to_string()]);
    let users = m.entities.iter().find(|e| e.name == "users").unwrap();
    assert_eq!(users.unique, vec![vec!["email".to_string()]]);
    assert!(!users.fields.iter().find(|f| f.name == "email").unwrap().nullable);
    assert!(orders.fields.iter().find(|f| f.name == "total").unwrap().nullable);
    assert_eq!(m.confidence, "file");
}

#[test]
fn diff_levels_separate_structure_from_full() {
    let a = parse_sql_ddl("CREATE TABLE t (id INT PRIMARY KEY, total NUMERIC NOT NULL);").unwrap();
    let b = parse_sql_ddl("CREATE TABLE t (id INT PRIMARY KEY, total REAL);").unwrap();
    assert!(diff_schema(&a, &b, DiffLevel::Structure).is_empty());
    let full = diff_schema(&a, &b, DiffLevel::Full);
    let kinds: Vec<&str> = full.iter().map(|d| d.kind.as_str()).collect();
    assert!(kinds.contains(&"type_family") && kinds.contains(&"nullable"));
    let c = parse_sql_ddl("CREATE TABLE t (id INT PRIMARY KEY);").unwrap();
    assert_eq!(diff_schema(&a, &c, DiffLevel::Structure)[0].kind, "missing_field");
}

#[test]
fn diff_reports_entity_reference_key_and_index_differences() {
    let a = parse_sql_ddl("CREATE TABLE u (id INT PRIMARY KEY); CREATE TABLE o (id INT PRIMARY KEY, u_id INT REFERENCES u(id), s text DEFAULT 'x'); CREATE INDEX i1 ON o (u_id);").unwrap();
    let b = parse_sql_ddl("CREATE TABLE o (id INT, u_id INT, s text DEFAULT now(), z int); CREATE TABLE extra (id int); CREATE UNIQUE INDEX i2 ON o (s);").unwrap();
    let kinds = |level| {
        let mut k: Vec<String> = diff_schema(&a, &b, level).into_iter().map(|d| d.kind).collect();
        k.sort();
        k.dedup();
        k
    };
    assert_eq!(kinds(DiffLevel::Structure), ["extra_entity", "extra_field", "missing_entity", "reference"]);
    let full = kinds(DiffLevel::Full);
    for k in ["default", "primary_key", "unique", "index"] {
        assert!(full.iter().any(|x| x == k), "{k} in {full:?}");
    }
    // Index names and engine_detail never matter.
    let mut c = a.clone();
    c.engine_detail = Some(serde_json::json!({"x": 1}));
    c.entities.iter_mut().for_each(|e| e.indexes.iter_mut().for_each(|i| i.name = "renamed".into()));
    assert!(diff_schema(&a, &c, DiffLevel::Full).is_empty());
}

fn recast(ws: &Path, args: &[&str]) -> (i32, Value) {
    let o = Command::new(env!("CARGO_BIN_EXE_recast")).current_dir(ws).args(args).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    (o.status.code().unwrap(), serde_json::from_str(&out).unwrap_or(Value::Null))
}

fn datastore_workspace() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let root = tmp.path().join("src");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&root).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(&ws)
        .args(["init", "--source-dir", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    let doc = ComponentsDoc {
        schema_version: 1,
        components: vec![ComponentRecord {
            id: "db".into(),
            role: ComponentRole::Datastore,
            subprofile: "web:datastore".into(),
            runtime: RuntimeInfo { language: "sql".into(), framework: None, version: None, evidence: vec![] },
            origin: ComponentOrigin {
                kind: OriginKind::SourceDir,
                compose_service: None,
                source_dir: None,
                image_ref: None,
                image_digest: None,
                platform: None,
            },
            artifact_root: Some(root.to_string_lossy().replace('\\', "/")),
            entrypoint: vec![],
            ports: vec![],
            depends_on: vec![],
            env_names: vec![],
            volumes: vec![],
            profiles: vec![],
            healthcheck: false,
            datastore: None,
            notes: vec![],
        }],
    };
    StateStore::new(&ws).save_components(&doc).unwrap();
    (tmp, ws, root)
}

#[test]
fn datastore_actions_read_declarative_and_sqlite_sources_inside_the_root() {
    let (_tmp, ws, root) = datastore_workspace();
    fs::create_dir_all(root.join("db/migrations")).unwrap();
    for f in ["V1__init.sql", "V2__orders.sql"] {
        fs::copy(fixtures().join("flyway").join(f), root.join("db/migrations").join(f)).unwrap();
    }
    fs::copy(fixtures().join("schema.prisma"), root.join("schema.prisma")).unwrap();
    rusqlite::Connection::open(root.join("app.db")).unwrap().execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY);").unwrap();

    let (c, v) = recast(&ws, &["tool", "web:datastore", "schema_from_declarative", "--params", r#"{"component":"db","path":"db/migrations"}"#, "--json"]);
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["result"]["schema"]["confidence"], "declarative");
    assert_eq!(v["result"]["schema"]["entities"].as_array().unwrap().len(), 2);
    let (c, v) = recast(&ws, &["tool", "web:datastore", "schema_from_declarative", "--params", r#"{"path":"schema.prisma"}"#, "--json"]);
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["result"]["schema"]["entities"][0]["name"], "Order");
    let (c, v) = recast(&ws, &["tool", "web:datastore", "sqlite_schema", "--params", r#"{"path":"app.db"}"#, "--json"]);
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["result"]["schema"]["confidence"], "file");
    let (c, _) = recast(&ws, &["tool", "web:datastore", "sqlite_schema", "--params", r#"{"path":"../outside.db"}"#, "--json"]);
    assert_eq!(c, 2);
}
