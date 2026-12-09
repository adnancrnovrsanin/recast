use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::docker_io::{
    compose_model::{project_compose, redact_args, url_host},
    parse_compose_version, DockerCli,
};
use recast::error::{RecastError, Result};
use std::collections::VecDeque;
use std::sync::Mutex;

struct Fake {
    outs: Mutex<VecDeque<Result<CommandOutput>>>,
    reqs: Mutex<Vec<CommandRequest>>,
}
impl CommandRunner for Fake {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.reqs.lock().unwrap().push(req.clone());
        self.outs.lock().unwrap().pop_front().unwrap()
    }
}
fn fixture() -> serde_json::Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/stage3_samples/compose/config-shop.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn ok(stdout: &str) -> Result<CommandOutput> {
    Ok(CommandOutput {
        exit_code: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    })
}
fn fake_with(outs: Vec<Result<CommandOutput>>) -> Fake {
    Fake {
        outs: Mutex::new(VecDeque::from(outs)),
        reqs: Mutex::new(vec![]),
    }
}
fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn compose_config_argv_keeps_spaced_paths_whole() {
    let fake = fake_with(vec![ok(&fixture().to_string())]);
    let cli = DockerCli::new(&fake, Some("prod".into()), std::env::temp_dir());
    cli.compose_config(
        &["D:/code/my shop/compose.yaml".into()],
        Some("D:/code/my shop/.env"),
    )
    .unwrap();
    let req = &fake.reqs.lock().unwrap()[0];
    assert_eq!(req.program, "docker");
    assert_eq!(
        req.args,
        [
            "--context",
            "prod",
            "compose",
            "--profile",
            "*",
            "-f",
            "D:/code/my shop/compose.yaml",
            "--env-file",
            "D:/code/my shop/.env",
            "config",
            "--format",
            "json"
        ]
    );
    assert_eq!(req.timeout_secs, 60);
}

#[test]
fn projection_drops_env_values_and_redacts_arguments() {
    let model = project_compose(&fixture()).unwrap();
    let text = serde_json::to_string(&model).unwrap();
    assert!(!text.contains("SENTINEL_9F3A"), "{text}");
    let api = &model.services["api"];
    assert!(api.env_names.contains(&"DATABASE_URL".to_string()));
    assert_eq!(api.env_hosts["DATABASE_URL"], "db");
    assert_eq!(api.env_hosts["PAYMENTS_API_URL"], "payments.example.com");
    assert!(api.command.contains(&"--db-pass=<redacted>".to_string()));
    assert_eq!(
        api.labels["com.docker.compose.project"],
        Some("shop".to_string())
    );
    assert_eq!(api.labels["secret.note"], None);
    assert!(api.healthcheck);
    assert_eq!(
        redact_args(&["--api-key".into(), "abc".into()]),
        vec!["--api-key", "<redacted>"]
    );
}

#[test]
fn redaction_covers_urls_equals_and_pair_forms() {
    assert_eq!(
        redact_args(&strs(&[
            "curl",
            "http://u:p@host/x",
            "--Auth-Token=abc",
            "--secret",
            "s",
            "--name",
            "n"
        ])),
        vec![
            "curl",
            "http://<redacted>@host/x",
            "--Auth-Token=<redacted>",
            "--secret",
            "<redacted>",
            "--name",
            "n"
        ]
    );
    assert_eq!(
        redact_args(&strs(&["CMD", "curl", "-H", "--token", "SENTINEL"])),
        vec!["CMD", "curl", "-H", "--token", "<redacted>"]
    );
}

#[test]
fn projection_records_externals_binds_and_container_names() {
    let model = project_compose(&fixture()).unwrap();
    assert_eq!(model.name.as_deref(), Some("shop"));
    assert_eq!(model.external_volumes, vec!["shared".to_string()]);
    assert_eq!(model.named_volumes, vec!["dbdata".to_string()]);
    assert_eq!(
        model.services["web"].container_name.as_deref(),
        Some("shop-web")
    );
    assert_eq!(model.services["web"].ports[0].published, Some(8080));
    assert_eq!(model.services["web"].ports[0].target, 80);
    assert_eq!(model.services["web"].ports[0].protocol, "tcp");
    assert_eq!(model.services["web"].depends_on, vec!["api".to_string()]);
    assert_eq!(model.services["web"].networks, vec!["default".to_string()]);
    assert_eq!(
        model.services["api"].build_context.as_deref(),
        Some("D:/code/my shop/api")
    );
    let db_binds: Vec<_> = model.services["db"]
        .volumes
        .iter()
        .filter(|v| v.kind == "bind")
        .collect();
    assert_eq!(db_binds[0].target, "/backups");
}

#[test]
fn published_port_accepts_string_or_number_and_networks_flag_externals() {
    let json = serde_json::json!({
        "services": { "a": { "image": "x", "ports": [
            { "target": 80, "published": 9090 },
            { "target": 81, "published": "9091", "host_ip": "127.0.0.1" },
            { "target": 82 }
        ], "networks": ["edge"] } },
        "networks": { "edge": { "external": true } }
    });
    let model = project_compose(&json).unwrap();
    let ports = &model.services["a"].ports;
    assert_eq!(ports[0].published, Some(9090));
    assert_eq!(ports[1].published, Some(9091));
    assert_eq!(ports[1].host_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(ports[2].published, None);
    assert_eq!(model.external_networks, vec!["edge".to_string()]);
    assert_eq!(model.services["a"].networks, vec!["edge".to_string()]);
}

#[test]
fn missing_variable_and_missing_docker_map_to_codes() {
    let err_out = Ok(CommandOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr: "error while interpolating services.api.environment.DBPASS: required variable DBPASS is missing a value".into(),
    });
    let fake = fake_with(vec![
        err_out,
        Err(RecastError::ToolError {
            tool: "docker".into(),
            message: "failed to spawn".into(),
        }),
    ]);
    let cli = DockerCli::new(&fake, None, std::env::temp_dir());
    let e = cli.compose_config(&["c.yaml".into()], None).unwrap_err();
    assert_eq!(e.code(), "compose_invalid");
    assert!(e.to_string().contains("DBPASS") && e.to_string().contains("--compose-env-file"));
    assert_eq!(
        cli.compose_version().unwrap_err().code(),
        "docker_unavailable"
    );
}

#[test]
fn compose_config_other_failure_is_compose_invalid_and_spawn_failure_is_unavailable() {
    let bad = Ok(CommandOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr: "yaml: line 3".into(),
    });
    let spawn = Err(RecastError::ToolError {
        tool: "docker".into(),
        message: "nope".into(),
    });
    let fake = fake_with(vec![bad, spawn]);
    let cli = DockerCli::new(&fake, None, std::env::temp_dir());
    let e = cli.compose_config(&["c.yaml".into()], None).unwrap_err();
    assert_eq!(e.code(), "compose_invalid");
    assert!(e.to_string().contains("yaml: line 3"));
    assert_eq!(
        cli.compose_config(&["c.yaml".into()], None)
            .unwrap_err()
            .code(),
        "docker_unavailable"
    );
}

#[test]
fn compose_version_parses_short_output() {
    for (out, want) in [("2.24.4\n", (2, 24, 4)), ("v5.8.1\n", (5, 8, 1))] {
        let fake = fake_with(vec![ok(out)]);
        assert_eq!(
            DockerCli::new(&fake, None, std::env::temp_dir())
                .compose_version()
                .unwrap(),
            want
        );
        assert_eq!(parse_compose_version(out), Some(want));
    }
    assert_eq!(parse_compose_version("2.27.0-desktop.1"), Some((2, 27, 0)));
    assert_eq!(parse_compose_version("garbage"), None);
}

#[test]
fn daemon_available_uses_info_and_context() {
    let fake = fake_with(vec![
        ok("27.0.1"),
        Ok(CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "x".into(),
        }),
    ]);
    let cli = DockerCli::new(&fake, Some("c1".into()), std::env::temp_dir());
    assert!(cli.daemon_available());
    assert!(!cli.daemon_available());
    assert_eq!(
        fake.reqs.lock().unwrap()[0].args,
        ["--context", "c1", "info", "--format", "{{.ServerVersion}}"]
    );
}

#[test]
fn compose_raw_and_typed_methods_build_exact_argv() {
    let fake = fake_with((0..8).map(|_| ok("")).collect());
    let cli = DockerCli::new(&fake, Some("prod".into()), std::env::temp_dir());
    let files = strs(&["D:/my shop/compose.yaml", "D:/my shop/override.yaml"]);
    let env = Some("D:/my shop/.env");
    let pre = |tail: &[&str]| {
        let mut v = strs(&[
            "--context",
            "prod",
            "compose",
            "-p",
            "recast-t-abc123",
            "-f",
            "D:/my shop/compose.yaml",
            "-f",
            "D:/my shop/override.yaml",
            "--env-file",
            "D:/my shop/.env",
        ]);
        v.extend(tail.iter().map(|s| s.to_string()));
        v
    };
    let p = "recast-t-abc123";
    cli.compose(p, &files, env, &strs(&["pause"]), 30).unwrap();
    cli.compose_up(p, &files, env, true, true, 120).unwrap();
    cli.compose_down(p, &files, env, true).unwrap();
    cli.compose_exec(
        p,
        &files,
        env,
        "api",
        &strs(&["sh", "-c", "echo $X"]),
        Some(b"in".to_vec()),
        30,
    )
    .unwrap();
    cli.compose_cp(p, &files, env, "api:/app/x y", "D:/out dir/x")
        .unwrap();
    cli.compose_logs(p, &files, env, Some("api"), Some(50))
        .unwrap();
    cli.compose_logs(p, &files, env, None, None).unwrap();
    let reqs = fake.reqs.lock().unwrap();
    assert_eq!(reqs[0].args, pre(&["pause"]));
    assert_eq!(reqs[0].timeout_secs, 30);
    assert_eq!(
        reqs[1].args,
        pre(&["up", "-d", "--build", "--wait", "--wait-timeout", "120"])
    );
    assert_eq!(reqs[2].args, pre(&["down", "--volumes"]));
    assert_eq!(
        reqs[3].args,
        pre(&["exec", "-T", "api", "sh", "-c", "echo $X"])
    );
    assert_eq!(reqs[3].stdin.as_deref(), Some(&b"in"[..]));
    assert_eq!(reqs[4].args, pre(&["cp", "api:/app/x y", "D:/out dir/x"]));
    assert_eq!(
        reqs[5].args,
        pre(&["logs", "--no-color", "--tail", "50", "api"])
    );
    assert_eq!(reqs[6].args, pre(&["logs", "--no-color"]));
}

#[test]
fn compose_up_without_build_or_wait_and_down_without_volumes() {
    let fake = fake_with(vec![ok(""), ok("")]);
    let cli = DockerCli::new(&fake, None, std::env::temp_dir());
    let files = strs(&["c.yaml"]);
    cli.compose_up("p", &files, None, false, false, 0).unwrap();
    cli.compose_down("p", &files, None, false).unwrap();
    let reqs = fake.reqs.lock().unwrap();
    assert_eq!(
        reqs[0].args,
        ["compose", "-p", "p", "-f", "c.yaml", "up", "-d"]
    );
    assert_eq!(reqs[1].args, ["compose", "-p", "p", "-f", "c.yaml", "down"]);
}

#[test]
fn compose_ps_parses_array_and_ndjson() {
    let fake = fake_with(vec![
        ok("[{\"Service\":\"a\"},{\"Service\":\"b\"}]"),
        ok("{\"Service\":\"a\"}\n{\"Service\":\"b\"}\n"),
        ok(""),
    ]);
    let cli = DockerCli::new(&fake, None, std::env::temp_dir());
    let files = strs(&["c.yaml"]);
    for want in [2usize, 2, 0] {
        let v = cli.compose_ps("p", &files, None).unwrap();
        assert_eq!(v.as_array().unwrap().len(), want);
    }
    assert_eq!(
        fake.reqs.lock().unwrap()[0].args,
        ["compose", "-p", "p", "-f", "c.yaml", "ps", "--all", "--format", "json"]
    );
}

#[test]
fn url_credentials_with_at_signs_and_slashes_are_fully_redacted() {
    let urls = ["postgres://app:p@ss@db:5432/app", "postgres://app:ab/cd@db/app"];
    assert_eq!(
        redact_args(&strs(&urls)),
        vec!["postgres://<redacted>@db:5432/app", "postgres://<redacted>@db/app"]
    );
    for url in urls {
        let json = serde_json::json!({ "services": { "a": { "environment": { "U": url } } } });
        let model = project_compose(&json).unwrap();
        assert_eq!(model.services["a"].env_hosts["U"], "db", "{url}");
    }
}

#[test]
fn secret_options_inside_one_argv_element_are_redacted() {
    let args = redact_args(&strs(&[
        "sh",
        "-c",
        "exec app --db-password=s3cr3t --api-token abc123 --name n",
    ]));
    assert_eq!(
        args,
        vec![
            "sh",
            "-c",
            "exec app --db-password=<redacted> --api-token <redacted> --name n"
        ]
    );
    let args = redact_args(&strs(&["sh", "-c", "run --Secret-Key s3cr3t"]));
    assert!(!args[2].contains("s3cr3t"), "{args:?}");
}

#[test]
fn timeout_passes_through_but_other_runner_errors_are_unavailable() {
    let fake = fake_with(vec![
        Err(RecastError::Timeout {
            message: "slow".into(),
        }),
        Err(RecastError::ToolError {
            tool: "docker".into(),
            message: "x".into(),
        }),
    ]);
    let cli = DockerCli::new(&fake, None, std::env::temp_dir());
    let files = strs(&["c.yaml"]);
    let first = cli.compose_down("p", &files, None, false).unwrap_err();
    assert_eq!(first.code(), "timeout");
    let second = cli.compose_down("p", &files, None, false).unwrap_err();
    assert_eq!(second.code(), "docker_unavailable");
}

#[test]
fn credential_bearing_label_values_are_dropped_even_for_allowlisted_prefixes() {
    let json = serde_json::json!({ "services": { "a": { "labels": {
        "traefik.http.routers.a.rule": "Host(`a.example`)",
        "traefik.http.middlewares.m.basicauth.users": "admin:$apr1$hash",
        "traefik.http.middlewares.m.headers.customrequestheaders.Authorization": "Bearer x",
        "com.docker.compose.project": "shop",
        "org.opencontainers.image.apiKey": "k"
    } } } });
    let labels = &project_compose(&json).unwrap().services["a"].labels;
    assert_eq!(
        labels["traefik.http.routers.a.rule"],
        Some("Host(`a.example`)".to_string())
    );
    assert_eq!(
        labels["com.docker.compose.project"],
        Some("shop".to_string())
    );
    assert_eq!(labels["traefik.http.middlewares.m.basicauth.users"], None);
    assert_eq!(
        labels["traefik.http.middlewares.m.headers.customrequestheaders.Authorization"],
        None
    );
    assert_eq!(labels["org.opencontainers.image.apiKey"], None);
}

#[test]
fn spawn_failure_in_typed_methods_is_docker_unavailable() {
    let fake = fake_with(vec![Err(RecastError::ToolError {
        tool: "docker".into(),
        message: "x".into(),
    })]);
    let cli = DockerCli::new(&fake, None, std::env::temp_dir());
    assert_eq!(
        cli.compose_down("p", &strs(&["c.yaml"]), None, false)
            .unwrap_err()
            .code(),
        "docker_unavailable"
    );
}

#[test]
fn url_host_ignores_at_signs_in_path_query_and_fragment() {
    let cases = [
        ("https://api.prod.com/hook?email=ops@localhost", Some("api.prod.com")),
        ("https://evil.example/cb?x=@127.0.0.1", Some("evil.example")),
        ("https://evil.example/a/@127.0.0.1", Some("evil.example")),
        ("https://evil.example:/x@localhost", Some("evil.example")),
        ("https://api.prod.com:443/hook/@localhost", Some("api.prod.com")),
        ("https://api.prod.com#frag@localhost", Some("api.prod.com")),
        ("http://127.0.0.1:3000/users/alice@example.com", Some("127.0.0.1")),
        ("http://[::1]:8080/users/alice@example.com", Some("[::1]")),
        ("https://user:pass@api.prod.com/hook?email=ops@localhost", Some("api.prod.com")),
        ("postgres://app:p@ss@db:5432/app", Some("db")),
        ("postgres://app:ab/cd@db/app", Some("db")),
        ("postgres://app:ab/cd@evil.example/users/x@localhost", Some("evil.example")),
    ];
    for (url, expected) in cases {
        assert_eq!(url_host(url).as_deref(), expected, "url={url}");
    }
}
