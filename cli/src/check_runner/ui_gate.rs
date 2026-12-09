use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tempfile::NamedTempFile;

use crate::error::{RecastError, Result};
use crate::schema::project::ProjectConfig;
use crate::schema::slice::{CheckSpec, SliceRecord};
use crate::schema::ui_check::{UiCheckRequest, UiCheckResponse};
use crate::schema::{validate_safe_id, SCHEMA_VERSION};

use super::{CommandRequest, CommandRunner, SingleCheckReport};

pub(super) fn resolve_path(workspace_root: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        workspace_root.join(p)
    }
}

fn error_report(check: &CheckSpec, stderr: String, ui_response: Option<UiCheckResponse>) -> SingleCheckReport {
    SingleCheckReport {
        check_id: check.id.clone(),
        kind: check.kind,
        exit_code: 2,
        baseline_drifted: false,
        stdout: String::new(),
        stderr,
        ui_response,
    }
}

fn write_request_atomic(runs_dir: &Path, check_id: &str, request: &UiCheckRequest) -> Result<PathBuf> {
    fs::create_dir_all(runs_dir)?;
    let dest = runs_dir.join(format!("{check_id}-request.json"));
    let mut bytes = serde_json::to_vec_pretty(request)?;
    bytes.push(b'\n');

    let mut tmp = NamedTempFile::new_in(runs_dir)?;
    tmp.write_all(&bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&dest).map_err(|e| RecastError::Io(e.error))?;

    if dest.is_absolute() {
        Ok(dest)
    } else {
        Ok(std::env::current_dir()?.join(dest))
    }
}

fn append_stderr(existing: &str, extra: &str) -> String {
    if existing.trim().is_empty() {
        extra.to_string()
    } else {
        format!("{existing}\n{extra}")
    }
}

/// Execute a `CheckKind::Ui` check by serializing `UiCheckRequest` and invoking `ui_check_cmd`.
pub(super) fn run_ui_check(
    runner: &dyn CommandRunner,
    project: &ProjectConfig,
    slice: &SliceRecord,
    check: &CheckSpec,
    workspace_root: &Path,
) -> Result<SingleCheckReport> {
    validate_safe_id(&slice.id)?;
    validate_safe_id(&check.id)?;

    let Some(ui_block) = check.ui.as_ref() else {
        return Ok(error_report(
            check,
            format!("ui check '{}' is missing 'ui' configuration block", check.id),
            None,
        ));
    };

    let Some(cmd_cfg) = project.ui_check_cmd.as_ref() else {
        return Ok(error_report(
            check,
            format!("ui check '{}' requires project.ui_check_cmd to be configured", check.id),
            None,
        ));
    };

    if cmd_cfg.command.is_empty() {
        return Ok(error_report(
            check,
            "project.ui_check_cmd.command must not be empty".to_string(),
            None,
        ));
    }

    let rubric_path = resolve_path(workspace_root, &ui_block.rubric_path);
    let rubric_text = match fs::read_to_string(&rubric_path) {
        Ok(text) => text,
        Err(err) => {
            return Ok(error_report(
                check,
                format!("failed to read UI rubric '{}': {err}", rubric_path.display()),
                None,
            ));
        }
    };
    let rubric: Value = match serde_json::from_str(&rubric_text) {
        Ok(val) => val,
        Err(err) => {
            return Ok(error_report(
                check,
                format!("failed to parse UI rubric '{}': {err}", rubric_path.display()),
                None,
            ));
        }
    };

    if !check.command.is_empty() {
        let capture_timeout = if check.timeout_secs > 0 {
            check.timeout_secs
        } else {
            60
        };
        let capture_req = CommandRequest {
            program: check.command[0].clone(),
            args: check.command[1..].to_vec(),
            cwd: workspace_root.to_path_buf(),
            timeout_secs: capture_timeout,
            stdin: None,
            env: Vec::new(),
        };
        match runner.run(&capture_req) {
            Ok(cap_out) if cap_out.exit_code == 0 => {}
            Ok(cap_out) => {
                return Ok(SingleCheckReport {
                    check_id: check.id.clone(),
                    kind: check.kind,
                    exit_code: 2,
                    baseline_drifted: false,
                    stdout: cap_out.stdout,
                    stderr: append_stderr(
                        &cap_out.stderr,
                        &format!(
                            "UI candidate capture command for check '{}' exited with code {}",
                            check.id, cap_out.exit_code
                        ),
                    ),
                    ui_response: None,
                });
            }
            Err(err) => {
                return Ok(error_report(
                    check,
                    format!(
                        "UI candidate capture command for check '{}' failed: {err}",
                        check.id
                    ),
                    None,
                ));
            }
        }
    }

    let request = UiCheckRequest {
        schema_version: SCHEMA_VERSION,
        slice_id: slice.id.clone(),
        check_id: check.id.clone(),
        baseline_image: ui_block.baseline_image.clone(),
        candidate_image: ui_block.candidate_image.clone(),
        rubric_path: ui_block.rubric_path.clone(),
        rubric,
        viewport: ui_block.viewport,
        isolation_mode: project.isolation_mode,
    };

    let runs_dir = workspace_root
        .join(".recast")
        .join("slices")
        .join(&slice.id)
        .join("runs");
    let abs_request_path = write_request_atomic(&runs_dir, &check.id, &request)?;

    let mut args: Vec<String> = cmd_cfg.command[1..].to_vec();
    args.push("--input".to_string());
    args.push(abs_request_path.to_string_lossy().into_owned());

    let timeout_secs = if cmd_cfg.timeout_secs > 0 {
        cmd_cfg.timeout_secs
    } else {
        check.timeout_secs
    };

    let cmd_req = CommandRequest {
        program: cmd_cfg.command[0].clone(),
        args,
        cwd: workspace_root.to_path_buf(),
        timeout_secs,
        stdin: None,
        env: Vec::new(),
    };

    let output = match runner.run(&cmd_req) {
        Ok(out) => out,
        Err(err) => return Ok(error_report(check, err.to_string(), None)),
    };

    if output.exit_code != 0 && output.exit_code != 1 {
        let parsed = serde_json::from_str::<UiCheckResponse>(&output.stdout)
            .ok()
            .filter(|r| r.schema_version == SCHEMA_VERSION);
        return Ok(SingleCheckReport {
            check_id: check.id.clone(),
            kind: check.kind,
            exit_code: 2,
            baseline_drifted: false,
            stdout: output.stdout,
            stderr: output.stderr,
            ui_response: parsed,
        });
    }

    let response: UiCheckResponse = match serde_json::from_str(&output.stdout) {
        Ok(resp) => resp,
        Err(err) => {
            return Ok(SingleCheckReport {
                check_id: check.id.clone(),
                kind: check.kind,
                exit_code: 2,
                baseline_drifted: false,
                stdout: output.stdout,
                stderr: append_stderr(
                    &output.stderr,
                    &format!("invalid ui_check_cmd JSON response: {err}"),
                ),
                ui_response: None,
            });
        }
    };

    if response.schema_version != SCHEMA_VERSION {
        return Ok(SingleCheckReport {
            check_id: check.id.clone(),
            kind: check.kind,
            exit_code: 2,
            baseline_drifted: false,
            stdout: output.stdout,
            stderr: append_stderr(
                &output.stderr,
                &format!(
                    "unsupported ui_check_cmd response schema_version {} (expected {SCHEMA_VERSION})",
                    response.schema_version
                ),
            ),
            ui_response: None,
        });
    }

    let expected_passed = output.exit_code == 0;
    if response.passed != expected_passed {
        return Ok(SingleCheckReport {
            check_id: check.id.clone(),
            kind: check.kind,
            exit_code: 2,
            baseline_drifted: false,
            stdout: output.stdout,
            stderr: append_stderr(
                &output.stderr,
                &format!(
                    "ui_check_cmd contract violation: exit code {} inconsistent with passed={}",
                    output.exit_code, response.passed
                ),
            ),
            ui_response: Some(response),
        });
    }

    Ok(SingleCheckReport {
        check_id: check.id.clone(),
        kind: check.kind,
        exit_code: output.exit_code,
        baseline_drifted: false,
        stdout: output.stdout,
        stderr: output.stderr,
        ui_response: Some(response),
    })
}
