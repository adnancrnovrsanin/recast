use serde_json::Value;

use crate::error::Result;

use super::{
    authorize_dynamic_action, ensure_object_params, extract_timeout_secs, require_bridge_host,
    ActionContext,
};

pub const UI_TREE_ACTIONS: &[&str] = &[
    "ui_tree",
    "ui_tree_snapshot",
    "ui_tree_screenshot",
    "ui_tree_interact",
];

pub fn is_ui_tree_action(action: &str) -> bool {
    UI_TREE_ACTIONS.contains(&action)
}

/// Execute `ui_tree` actions through `recast_bridges.ui_tree` while preserving Stage 1's
/// trust rules: offline `raw_tree` JSON object normalization is exempted only on `snapshot`;
/// `screenshot` requires `!is_stub`; `interact` and `launch` always require `trust_guard`.
pub fn execute_ui_tree(action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let mut map = ensure_object_params(params, action)?;
    let sub_action = match action {
        "ui_tree_snapshot" => "snapshot".to_string(),
        "ui_tree_screenshot" => "screenshot".to_string(),
        "ui_tree_interact" => "interact".to_string(),
        _ => map
            .remove("action")
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "snapshot".to_string()),
    };

    let params = Value::Object(map);
    let is_stub = params.get("backend").and_then(|v| v.as_str()) == Some("stub");
    let has_raw_tree = params
        .get("raw_tree")
        .is_some_and(serde_json::Value::is_object);
    let launches_target = params
        .get("launch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let requires_trust = match sub_action.as_str() {
        "interact" | "launch" => true,
        "snapshot" => !has_raw_tree && !is_stub,
        "screenshot" => !is_stub,
        _ => launches_target,
    };
    if requires_trust {
        authorize_dynamic_action(
            ctx,
            "ui_tree",
            &format!("run live ui_tree '{sub_action}' on Target"),
            None,
        )?;
    }

    let bridge_host = require_bridge_host(ctx, action)?;
    let timeout = extract_timeout_secs(&params, 30, 10);
    let resp = bridge_host.invoke_one_shot(
        ctx.runner,
        "recast_bridges.ui_tree",
        &sub_action,
        params,
        ctx.vault_dir,
        timeout,
    )?;
    Ok(serde_json::to_value(resp)?)
}
