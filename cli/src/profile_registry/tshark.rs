use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::check_runner::{CommandOutput, CommandRequest};
use crate::error::{RecastError, Result};

use super::vault_io::{ok_response, write_vault_artifact};
use super::{
    authorize_dynamic_action, ensure_object_params, extract_timeout_secs, resolve_target_path,
    ActionContext,
};

pub const TSHARK_ACTIONS: &[&str] = &[
    "tshark",
    "tshark_inspect",
    "tshark_follow_stream",
    "tshark_capture",
];

pub fn is_tshark_action(action: &str) -> bool {
    TSHARK_ACTIONS.contains(&action)
}

fn validate_safe_arg(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: format!("invalid '{field}' value"),
        });
    }
    Ok(trimmed.to_string())
}

fn require_string_param(map: &Map<String, Value>, field: &str) -> Result<String> {
    let raw = map
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: format!("missing required string parameter '{field}'"),
        })?;
    validate_safe_arg(raw, field)
}

fn optional_string_param(map: &Map<String, Value>, keys: &[&str]) -> Result<Option<String>> {
    for key in keys {
        if let Some(val) = map.get(*key) {
            if val.is_null() {
                continue;
            }
            let raw = val.as_str().ok_or_else(|| RecastError::SchemaInvalid {
                message: format!("parameter '{key}' must be a string"),
            })?;
            return Ok(Some(validate_safe_arg(raw, key)?));
        }
    }
    Ok(None)
}

fn optional_pos_u64_param(map: &Map<String, Value>, key: &str) -> Result<Option<u64>> {
    let Some(val) = map.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let parsed = val.as_u64().filter(|&n| n > 0).ok_or_else(|| {
        RecastError::SchemaInvalid {
            message: format!("parameter '{key}' must be a positive integer"),
        }
    })?;
    Ok(Some(parsed))
}

fn resolve_tshark_bin(ctx: &ActionContext<'_>) -> Result<String> {
    let bin = ctx
        .probe
        .which("tshark")
        .ok_or_else(|| RecastError::ToolError {
            tool: "tshark".to_string(),
            message: "tshark not found on PATH; install Wireshark CLI or run 'recast setup'"
                .to_string(),
        })?;
    Ok(bin.to_string_lossy().into_owned())
}

fn run_tshark(
    ctx: &ActionContext<'_>,
    program: String,
    args: Vec<String>,
    timeout_secs: u64,
) -> Result<CommandOutput> {
    let req = CommandRequest {
        program,
        args,
        cwd: ctx.workspace_root.to_path_buf(),
        timeout_secs,
        stdin: None,
    };
    let out = ctx.runner.run(&req)?;
    if out.exit_code != 0 {
        return Err(RecastError::ToolError {
            tool: "tshark".to_string(),
            message: format!(
                "tshark exited with {}: {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    Ok(out)
}

fn resolve_existing_pcap(ctx: &ActionContext<'_>, raw_pcap: &str) -> Result<std::path::PathBuf> {
    let pcap = resolve_target_path(ctx, Some(raw_pcap));
    if !pcap.is_file() {
        return Err(RecastError::ToolError {
            tool: "tshark".to_string(),
            message: format!("pcap file not found: {}", pcap.display()),
        });
    }
    Ok(pcap)
}

fn collect_ip_from_obj(obj: &Map<String, Value>, endpoints: &mut BTreeSet<String>) {
    for key in ["ip.src", "ip.dst", "ipv6.src", "ipv6.dst"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            if !s.is_empty() {
                endpoints.insert(s.to_string());
            }
        }
    }
}

fn summarize_tshark_json(stdout: &str) -> Result<(usize, Vec<String>, Vec<String>)> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok((0, Vec::new(), Vec::new()));
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|err| RecastError::ToolError {
        tool: "tshark".to_string(),
        message: format!("failed parsing tshark JSON output: {err}"),
    })?;
    let packets = parsed.as_array().ok_or_else(|| RecastError::ToolError {
        tool: "tshark".to_string(),
        message: "tshark -T json output must be a JSON array".to_string(),
    })?;

    let mut protocols = BTreeSet::new();
    let mut endpoints = BTreeSet::new();

    for pkt in packets {
        let layers = pkt
            .get("_source")
            .and_then(|s| s.get("layers"))
            .or_else(|| pkt.get("layers"))
            .or_else(|| pkt.is_object().then_some(pkt));
        let Some(layers_obj) = layers.and_then(Value::as_object) else {
            continue;
        };

        collect_ip_from_obj(layers_obj, &mut endpoints);
        for (layer_name, layer_val) in layers_obj {
            if layer_name != "frame" && !layer_name.ends_with("_raw") {
                protocols.insert(layer_name.clone());
            }
            if let Some(inner) = layer_val.as_object() {
                collect_ip_from_obj(inner, &mut endpoints);
                if layer_name == "frame" {
                    if let Some(proto_chain) =
                        inner.get("frame.protocols").and_then(Value::as_str)
                    {
                        for proto in proto_chain.split(':').filter(|p| !p.is_empty()) {
                            if proto != "ethertype" {
                                protocols.insert(proto.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    Ok((
        packets.len(),
        protocols.into_iter().collect(),
        endpoints.into_iter().collect(),
    ))
}

fn execute_inspect(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let pcap_raw = require_string_param(&map, "pcap_path")?;
    let display_filter = optional_string_param(&map, &["display_filter"])?;
    let max_packets = optional_pos_u64_param(&map, "max_packets")?;
    let fields = match map.get("fields") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Err(RecastError::SchemaInvalid {
                    message: "parameter 'fields' must not be empty".to_string(),
                });
            }
            let mut parsed = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| RecastError::SchemaInvalid {
                    message: "each element of 'fields' must be a string".to_string(),
                })?;
                parsed.push(validate_safe_arg(s, "fields")?);
            }
            Some(parsed)
        }
        Some(_) => {
            return Err(RecastError::SchemaInvalid {
                message: "parameter 'fields' must be an array of field names".to_string(),
            })
        }
    };

    let timeout_secs = extract_timeout_secs(&Value::Object(map), 30, 10);
    let program = resolve_tshark_bin(ctx)?;
    let pcap = resolve_existing_pcap(ctx, &pcap_raw)?;

    let mut args = vec!["-r".to_string(), pcap.to_string_lossy().into_owned()];
    if let Some(ref filter) = display_filter {
        args.push("-Y".to_string());
        args.push(filter.clone());
    }
    if let Some(max) = max_packets {
        args.push("-c".to_string());
        args.push(max.to_string());
    }
    if let Some(ref field_list) = fields {
        args.push("-T".to_string());
        args.push("fields".to_string());
        for f in field_list {
            args.push("-e".to_string());
            args.push(f.clone());
        }
    } else {
        args.push("-T".to_string());
        args.push("json".to_string());
    }

    let out = run_tshark(ctx, program, args, timeout_secs)?;

    if let Some(field_list) = fields {
        let row_count = out
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();
        let artifact = write_vault_artifact(
            ctx.vault_dir,
            "network",
            "tshark-fields.tsv",
            out.stdout.as_bytes(),
            "tshark_fields",
        )?;
        ok_response(
            json!({
                "mode": "fields",
                "packet_count": row_count,
                "row_count": row_count,
                "fields": field_list,
                "pcap_path": pcap.to_string_lossy(),
            }),
            vec![artifact],
        )
    } else {
        let (packet_count, protocols, endpoints) = summarize_tshark_json(&out.stdout)?;
        let artifact = write_vault_artifact(
            ctx.vault_dir,
            "network",
            "tshark-inspect.json",
            out.stdout.as_bytes(),
            "tshark_inspect",
        )?;
        ok_response(
            json!({
                "mode": "json",
                "packet_count": packet_count,
                "protocols": protocols,
                "endpoints": endpoints,
                "pcap_path": pcap.to_string_lossy(),
            }),
            vec![artifact],
        )
    }
}

fn execute_follow_stream(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let pcap_raw = require_string_param(&map, "pcap_path")?;
    let protocol: &'static str = match map.get("protocol") {
        None | Some(Value::Null) => "tcp",
        Some(Value::String(s)) => match s.as_str() {
            "tcp" => "tcp",
            "udp" => "udp",
            "tls" => "tls",
            "http" => "http",
            _ => {
                return Err(RecastError::SchemaInvalid {
                    message: format!(
                        "unsupported tshark protocol '{s}'; expected tcp, udp, tls, or http"
                    ),
                })
            }
        },
        Some(_) => {
            return Err(RecastError::SchemaInvalid {
                message: "parameter 'protocol' must be one of tcp, udp, tls, http".to_string(),
            })
        }
    };

    let mode: &'static str = match map.get("mode") {
        None | Some(Value::Null) => "ascii",
        Some(Value::String(s)) => match s.as_str() {
            "ascii" => "ascii",
            "hex" => "hex",
            "raw" => "raw",
            _ => {
                return Err(RecastError::SchemaInvalid {
                    message: format!(
                        "unsupported tshark follow mode '{s}'; expected ascii, hex, or raw"
                    ),
                })
            }
        },
        Some(_) => {
            return Err(RecastError::SchemaInvalid {
                message: "parameter 'mode' must be one of ascii, hex, raw".to_string(),
            })
        }
    };

    let stream_index = match map.get("stream_index") {
        None | Some(Value::Null) => 0u64,
        Some(val) => val.as_u64().ok_or_else(|| RecastError::SchemaInvalid {
            message: "parameter 'stream_index' must be a non-negative integer".to_string(),
        })?,
    };

    let timeout_secs = extract_timeout_secs(&Value::Object(map), 30, 10);
    let program = resolve_tshark_bin(ctx)?;
    let pcap = resolve_existing_pcap(ctx, &pcap_raw)?;

    let follow_arg = format!("follow,{protocol},{mode},{stream_index}");
    let args = vec![
        "-r".to_string(),
        pcap.to_string_lossy().into_owned(),
        "-q".to_string(),
        "-z".to_string(),
        follow_arg,
    ];
    let out = run_tshark(ctx, program, args, timeout_secs)?;

    let filename = format!("follow-{protocol}-{mode}-{stream_index}.txt");
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "network",
        &filename,
        out.stdout.as_bytes(),
        "tshark_stream",
    )?;
    let preview: String = out.stdout.chars().take(500).collect();

    ok_response(
        json!({
            "action": "follow_stream",
            "protocol": protocol,
            "mode": mode,
            "stream_index": stream_index,
            "bytes": out.stdout.len(),
            "preview": preview,
        }),
        vec![artifact],
    )
}

fn execute_capture(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    authorize_dynamic_action(
        ctx,
        "tshark_capture",
        "capture live network traffic via tshark",
        None,
    )?;

    let interface = require_string_param(&map, "interface")?;
    let duration_secs = match map.get("duration_secs") {
        None | Some(Value::Null) => 15u64,
        Some(val) => {
            let secs = val.as_u64().ok_or_else(|| RecastError::SchemaInvalid {
                message: "parameter 'duration_secs' must be an integer between 1 and 300"
                    .to_string(),
            })?;
            if !(1..=300).contains(&secs) {
                return Err(RecastError::SchemaInvalid {
                    message: format!("duration_secs {secs} out of range (expected 1..=300)"),
                });
            }
            secs
        }
    };
    let bpf_filter = optional_string_param(&map, &["bpf_filter", "capture_filter", "bpf"])?;
    let max_packets = optional_pos_u64_param(&map, "max_packets")?;

    let program = resolve_tshark_bin(ctx)?;
    let temp_dir = tempfile::tempdir()?;
    let temp_pcap = temp_dir.path().join("capture.pcapng");

    let mut args = vec![
        "-i".to_string(),
        interface.clone(),
        "-a".to_string(),
        format!("duration:{duration_secs}"),
    ];
    if let Some(ref bpf) = bpf_filter {
        args.push("-f".to_string());
        args.push(bpf.clone());
    }
    if let Some(max) = max_packets {
        args.push("-c".to_string());
        args.push(max.to_string());
    }
    args.push("-w".to_string());
    args.push(temp_pcap.to_string_lossy().into_owned());

    let timeout_secs = duration_secs.saturating_add(15);
    run_tshark(ctx, program, args, timeout_secs)?;

    if !Path::new(&temp_pcap).is_file() {
        return Err(RecastError::ToolError {
            tool: "tshark".to_string(),
            message: "tshark capture completed without producing an output pcapng file".to_string(),
        });
    }
    let bytes = fs::read(&temp_pcap)?;
    let byte_len = bytes.len();
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "network",
        "capture.pcapng",
        &bytes,
        "pcap_capture",
    )?;

    ok_response(
        json!({
            "action": "capture",
            "interface": interface,
            "duration_secs": duration_secs,
            "bpf_filter": bpf_filter,
            "bytes": byte_len,
        }),
        vec![artifact],
    )
}

/// Execute shared `tshark` actions (`tshark_inspect`, `tshark_follow_stream`, `tshark_capture`).
pub fn execute_tshark(action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let mut map = ensure_object_params(params, action)?;
    let sub_action = match action {
        "tshark_inspect" => "inspect".to_string(),
        "tshark_follow_stream" => "follow_stream".to_string(),
        "tshark_capture" => "capture".to_string(),
        _ => match map.remove("action") {
            None | Some(Value::Null) => {
                if map.contains_key("interface") {
                    "capture".to_string()
                } else {
                    "inspect".to_string()
                }
            }
            Some(Value::String(s)) => match s.as_str() {
                "inspect" | "tshark_inspect" => "inspect".to_string(),
                "follow" | "follow_stream" | "tshark_follow_stream" => "follow_stream".to_string(),
                "capture" | "tshark_capture" => "capture".to_string(),
                other => {
                    return Err(RecastError::SchemaInvalid {
                        message: format!(
                            "unsupported tshark sub-action '{other}'; expected inspect, follow_stream, or capture"
                        ),
                    })
                }
            },
            Some(_) => {
                return Err(RecastError::SchemaInvalid {
                    message: "parameter 'action' for tshark must be a string".to_string(),
                })
            }
        },
    };

    match sub_action.as_str() {
        "inspect" => execute_inspect(map, ctx),
        "follow_stream" => execute_follow_stream(map, ctx),
        "capture" => execute_capture(map, ctx),
        other => Err(RecastError::SchemaInvalid {
            message: format!("unsupported tshark sub-action '{other}'"),
        }),
    }
}
