use recast::check_runner::{CommandRequest, CommandRunner, OsCommandRunner};
use recast::error::RecastError;
use recast::trust_guard::{confirmation_from, Confirmation, CONFIRM_TARGET_EXEC_ENV};
use tempfile::TempDir;

#[test]
fn confirmation_from_accepts_flag_or_env_one() {
    assert_eq!(CONFIRM_TARGET_EXEC_ENV, "RECAST_CONFIRM_TARGET_EXEC");
    assert_eq!(confirmation_from(true, None), Confirmation::ExplicitFlag);
    assert_eq!(confirmation_from(false, Some("1")), Confirmation::ExplicitFlag);
    assert_eq!(confirmation_from(false, Some("true")), Confirmation::None);
    assert_eq!(confirmation_from(false, None), Confirmation::None);
}

#[test]
fn stage3_error_codes_exit_two() {
    let m = || "x".to_string();
    let cases = [
        (RecastError::DockerUnavailable { message: m() }, "docker_unavailable"),
        (RecastError::ComposeInvalid { message: m() }, "compose_invalid"),
        (RecastError::StackPortConflict { message: m() }, "stack_port_conflict"),
        (RecastError::StackUnhealthy { message: m() }, "stack_unhealthy"),
        (RecastError::ExchangeUnresolved { message: m() }, "exchange_unresolved"),
        (RecastError::HttpTransport { message: m() }, "http_transport"),
        (RecastError::BaselineUnstable { message: m() }, "baseline_unstable"),
    ];
    for (err, code) in cases {
        assert_eq!(err.exit_code(), 2, "{code}");
        assert_eq!(err.code(), code);
    }
}

#[test]
fn os_command_runner_passes_env_to_child() {
    let dir = TempDir::new().unwrap();
    let (program, args) = if cfg!(windows) {
        ("cmd".to_string(), vec!["/C".to_string(), "echo %RECAST_PLAN_PROBE%".to_string()])
    } else {
        ("sh".to_string(), vec!["-c".to_string(), "echo $RECAST_PLAN_PROBE".to_string()])
    };
    let out = OsCommandRunner
        .run(&CommandRequest {
            program,
            args,
            cwd: dir.path().to_path_buf(),
            timeout_secs: 10,
            stdin: None,
            env: vec![("RECAST_PLAN_PROBE".to_string(), "xyz".to_string())],
        })
        .unwrap();
    assert_eq!(out.stdout.trim(), "xyz");
}
