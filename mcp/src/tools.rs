//! Frozen 5-tool read-only MCP registry for `proxysnare-mcp`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::domain::{
    audit_workspace, build_plan_deploy, inspect_bans_file, triage_request, triage_telemetry,
    InspectBansOptions, PlanDeployInput, TriageRequestInput, TriageTelemetryInput,
};
use crate::fs_jail::WorkspaceJail;
use crate::protocol::{CallToolResult, ToolAnnotations, ToolDefinition, ERR_INVALID_PARAMS};

const JSON_SCHEMA_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

pub struct ToolContext {
    pub jail: WorkspaceJail,
}

pub fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "proxysnare_audit_workspace"
            | "proxysnare_inspect_bans"
            | "proxysnare_plan_deploy"
            | "proxysnare_triage_telemetry"
            | "proxysnare_triage_request"
    )
}

fn ro_annotations(title: &'static str) -> ToolAnnotations {
    ToolAnnotations {
        title,
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    }
}

fn telemetry_input_schema() -> Value {
    let mut props = serde_json::Map::new();
    props.insert(
        "hardness".into(),
        json!({ "type": "string", "enum": ["relaxed", "standard", "strict", "hardened", "fortress"], "default": "hardened" }),
    );
    for k in [
        "user_agent",
        "worker_user_agent",
        "platform",
        "worker_platform",
        "webgl_renderer",
        "worker_webgl_renderer",
    ] {
        props.insert(k.into(), json!({ "type": "string" }));
    }
    props.insert(
        "worker_total_ms".into(),
        json!({ "type": "number", "default": 40.0 }),
    );
    props.insert(
        "main_total_ms".into(),
        json!({ "type": "number", "default": 40.0 }),
    );
    for k in [
        "date_total_ms",
        "worker_max_gap_ms",
        "gl_ms",
        "worker_gpu_ms",
        "cpu_ratio",
    ] {
        props.insert(k.into(), json!({ "type": "number" }));
    }
    for k in [
        "kinematics_path_px",
        "kinematics_span_ms",
        "kinematics_max_dev",
        "kinematics_dt_cv",
        "kinematics_dwell_ms",
        "kinematics_movement",
    ] {
        props.insert(k.into(), json!({ "type": "number" }));
    }
    for (k, desc) in [
        ("missing_timing_fields", "Simulate stripped dt/wm."),
        ("kinematics_missing", "Simulate absent kinematics."),
        ("kinematics_trusted", "isTrusted=true."),
        ("kinematics_touch_contact", "Touch tc=1."),
    ] {
        props.insert(k.into(), json!({ "type": "boolean", "description": desc }));
    }
    for k in [
        "webdriver",
        "cdp_active",
        "automation_global",
        "native_tampered",
        "iframe_hooked",
        "webgl_unavailable",
    ] {
        props.insert(k.into(), json!({ "type": "boolean" }));
    }
    props.insert(
        "kinematics_kind".into(),
        json!({ "type": "string", "enum": ["p", "t", "w", "k", "c"], "description": "p=pointer,t=touch,w=wheel,k=key,c=click" }),
    );
    props.insert(
        "non_gl_witnesses_ok".into(),
        json!({ "type": "integer", "minimum": 0, "maximum": 4, "default": 3 }),
    );
    props.insert("kinematics_coalesced".into(), json!({ "type": "integer" }));
    for k in [
        "kinematics_moves",
        "prior_ua_advisories",
        "prior_ip_advisories",
        "prior_ua_strikes",
        "prior_ua_tier",
        "prior_ip_tier",
        "prior_ip_hard_strikes",
        "prior_ip_trials",
    ] {
        props.insert(k.into(), json!({ "type": "integer", "minimum": 0 }));
    }
    json!({
        "$schema": JSON_SCHEMA_2020_12,
        "type": "object",
        "additionalProperties": false,
        "properties": Value::Object(props)
    })
}

pub fn list_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "proxysnare_audit_workspace",
            title: "Audit ProxySnare Workspace Hygiene",
            description: "Read-only static audit of ProxySnare configs, Express/Node middleware, HTML guard tags, reverse proxies, and multi-worker setups (PS001-PS009).",
            input_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "default": ".", "description": "Workspace-relative directory or file." },
                    "max_files": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 2000 },
                    "min_severity": { "type": "string", "enum": ["high", "medium", "low"], "default": "low" }
                }
            }),
            output_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "required": ["ok", "root_rel", "files_scanned", "total_findings", "truncated", "counts", "findings"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "root_rel": { "type": "string" },
                    "files_scanned": { "type": "integer" },
                    "total_findings": { "type": "integer" },
                    "truncated": { "type": "boolean" },
                    "counts": { "type": "object" },
                    "findings": { "type": "array", "items": { "type": "object" } }
                }
            }),
            annotations: ro_annotations("Audit ProxySnare Workspace Hygiene"),
        },
        ToolDefinition {
            name: "proxysnare_inspect_bans",
            title: "Inspect ProxySnare v2 bans.json",
            description: "Inspect a persisted ProxySnare v2 bans.json ledger (active/expired IP & /24|/48 subnet bans, strike tiers, 0600 perms). Masks IPs by default; note sliding advisories & uaBans are in-memory only.",
            input_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "Workspace-relative or --allow-ban-file pinned path." },
                    "filter_ip": { "type": "string", "description": "Optional IPv4/IPv6 lookup." },
                    "include_raw_ips": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 25 },
                    "now_ms": { "type": "integer", "minimum": 0 }
                }
            }),
            output_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "required": ["ok", "file", "bytes", "ips_masked", "persisted_advisories_supported", "active_ip_bans", "active_subnet_bans", "top_ip_bans", "top_subnet_bans", "warnings"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "file": { "type": "string" },
                    "schema_version": { "type": ["integer", "null"] },
                    "saved_at_ms": { "type": ["integer", "null"] },
                    "bytes": { "type": "integer" },
                    "mode_octal": { "type": ["string", "null"] },
                    "perms_ok_0600": { "type": ["boolean", "null"] },
                    "ips_masked": { "type": "boolean" },
                    "persisted_advisories_supported": { "type": "boolean" },
                    "active_ip_bans": { "type": "integer" },
                    "expired_ip_bans": { "type": "integer" },
                    "active_subnet_bans": { "type": "integer" },
                    "expired_subnet_bans": { "type": "integer" },
                    "tracked_ip_states": { "type": "integer" },
                    "tracked_subnet_offenders": { "type": "integer" },
                    "malformed_entries": { "type": "integer" },
                    "tier_histogram": { "type": "array", "items": { "type": "object" } },
                    "top_ip_bans": { "type": "array", "items": { "type": "object" } },
                    "top_subnet_bans": { "type": "array", "items": { "type": "object" } },
                    "ip_lookup": { "type": ["object", "null"] },
                    "warnings": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ro_annotations("Inspect ProxySnare v2 bans.json"),
        },
        ToolDefinition {
            name: "proxysnare_plan_deploy",
            title: "Plan ProxySnare Deployment & Budget",
            description: "Compute exact ProxySnare SECURITY_PRESETS, HARDNESS_PROFILES, sliding advisory budget, safe shell-quoted CLI (PROXYSNARE_SECRET env-only), Express snippet, and HTML tag.",
            input_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "mode": { "type": "string", "enum": ["off", "monitor", "observe", "balanced", "strict", "paranoid"], "default": "strict" },
                    "hardness": { "type": "string", "enum": ["none", "relaxed", "standard", "strict", "hardened", "fortress"], "default": "hardened" },
                    "target": { "type": "string", "default": "http://127.0.0.1:3000" },
                    "host": { "type": "string", "default": "127.0.0.1" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 8080 },
                    "base_path": { "type": "string", "default": "/__proxysnare" },
                    "paths": { "type": "array", "items": { "type": "string" }, "maxItems": 64 },
                    "trust_proxy": { "type": "array", "items": { "type": "string" }, "maxItems": 32 },
                    "ban_file": { "type": "string" },
                    "pow_bits": { "type": "integer", "minimum": 0, "maximum": 22 },
                    "allow_devtools": { "type": "boolean" },
                    "stealth": { "type": "boolean", "default": true },
                    "unified": { "type": "boolean", "default": false }
                }
            }),
            output_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "required": ["ok", "preset", "advisory_budget", "cli_command", "express_snippet", "html_snippet", "warnings"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "preset": { "type": "object" },
                    "hardness": { "type": ["object", "null"] },
                    "advisory_budget": { "type": "object" },
                    "cli_command": { "type": "string" },
                    "express_snippet": { "type": "string" },
                    "html_snippet": { "type": "string" },
                    "warnings": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ro_annotations("Plan ProxySnare Deployment & Budget"),
        },
        ToolDefinition {
            name: "proxysnare_triage_telemetry",
            title: "Triage 2-Tier Blind Telemetry & PoW",
            description: "Evaluate ProxySnare 2-tier server-side blind telemetry (Worker/Main timing, WebGL/CPU physics, kinematics), fortress Tier-1 promotion, sliding advisory budget, and dynamic PoW escalation.",
            input_schema: telemetry_input_schema(),
            output_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "required": ["ok", "verdict", "hardness", "tier", "hard", "score", "flags", "reason", "next_pow_bits"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "verdict": { "type": "string" },
                    "hardness": { "type": "string" },
                    "tier": { "type": "integer" },
                    "hard": { "type": "boolean" },
                    "score": { "type": "integer" },
                    "flags": { "type": "integer" },
                    "reason": { "type": "string" },
                    "advisories": { "type": "array", "items": { "type": "string" } },
                    "advisory_budget_exceeded": { "type": "boolean" },
                    "next_pow_bits": { "type": "integer" },
                    "extra_pow_bits": { "type": "integer" },
                    "fp_notes": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ro_annotations("Triage 2-Tier Blind Telemetry & PoW"),
        },
        ToolDefinition {
            name: "proxysnare_triage_request",
            title: "Triage HTTP Request Signals (1-3)",
            description: "Stateless ProxySnare Signal 1-3 request evaluator: path normalization, strict CORS preflight exemption, smuggling/proxy-leak headers, Fetch Metadata, and X-PS-* / X-PS-Ctx provenance scoring.",
            input_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "additionalProperties": false,
                "required": ["method", "path"],
                "properties": {
                    "mode": { "type": "string", "enum": ["off", "monitor", "observe", "balanced", "strict", "paranoid"], "default": "strict" },
                    "method": { "type": "string" },
                    "path": { "type": "string" },
                    "protected_paths": { "type": "array", "items": { "type": "string" }, "maxItems": 64 },
                    "headers": { "type": "object" },
                    "duplicate_host_header": { "type": "boolean", "default": false },
                    "duplicate_content_length": { "type": "boolean", "default": false },
                    "duplicate_ps_header": { "type": "boolean", "default": false },
                    "body_len": { "type": "integer", "minimum": 0, "default": 0 },
                    "from_trusted_proxy": { "type": "boolean", "default": false },
                    "is_trustworthy_origin": { "type": "boolean", "default": true }
                }
            }),
            output_schema: json!({
                "$schema": JSON_SCHEMA_2020_12,
                "type": "object",
                "required": ["ok", "blocked", "mode", "protected_route", "cors_preflight_exempt", "score", "threshold", "normalized_path", "reasons", "notes"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "blocked": { "type": "boolean" },
                    "mode": { "type": "string" },
                    "protected_route": { "type": "boolean" },
                    "cors_preflight_exempt": { "type": "boolean" },
                    "score": { "type": "integer" },
                    "threshold": { "type": "integer" },
                    "normalized_path": { "type": "string" },
                    "reasons": { "type": "array", "items": { "type": "object" } },
                    "notes": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ro_annotations("Triage HTTP Request Signals (1-3)"),
        },
    ]
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, CallToolResult> {
    serde_json::from_value(args).map_err(|_| {
        CallToolResult::tool_error(
            "INVALID_PARAMS",
            "invalid or mismatched tool arguments (raw values suppressed)",
            Some("Check the tool inputSchema; unknown fields and mismatched types are rejected."),
        )
    })
}

fn classify_domain_error(msg: &str, cancel: &AtomicBool) -> &'static str {
    if cancel.load(Ordering::Acquire) || msg.contains("cancelled") {
        "CANCELLED"
    } else if msg.contains("safety cap") || msg.contains("exceeds") {
        "LIMIT_EXCEEDED"
    } else {
        "INVALID_PARAMS"
    }
}

fn ok_json<T: serde::Serialize>(val: &T) -> Result<CallToolResult, (i64, String)> {
    let Ok(v) = serde_json::to_value(val) else {
        return Ok(CallToolResult::tool_error(
            "INTERNAL",
            "failed to serialize tool response",
            None,
        ));
    };
    match CallToolResult::success(v) {
        Ok(res) => Ok(res),
        Err(msg) if msg.contains("exceeded") => Ok(CallToolResult::tool_error(
            "LIMIT_EXCEEDED",
            msg,
            Some("Reduce limit/max_files or target a narrower subdirectory."),
        )),
        Err(msg) => Ok(CallToolResult::tool_error("INTERNAL", msg, None)),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditArgs {
    #[serde(default = "default_dot")]
    path: String,
    #[serde(default = "default_max_files")]
    max_files: usize,
    #[serde(default = "default_low")]
    min_severity: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BansArgs {
    path: String,
    #[serde(default)]
    filter_ip: Option<String>,
    #[serde(default)]
    include_raw_ips: bool,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    now_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArgs {
    #[serde(default = "default_strict")]
    mode: String,
    #[serde(default = "default_hardened")]
    hardness: String,
    #[serde(default = "default_target")]
    target: String,
    #[serde(default = "default_host")]
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default = "default_base_path")]
    base_path: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    trust_proxy: Vec<String>,
    #[serde(default)]
    ban_file: Option<String>,
    #[serde(default)]
    pow_bits: Option<u8>,
    #[serde(default)]
    allow_devtools: Option<bool>,
    #[serde(default = "default_true")]
    stealth: bool,
    #[serde(default)]
    unified: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryArgs {
    #[serde(default = "default_hardened")]
    hardness: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    worker_user_agent: Option<String>,
    #[serde(default = "default_40")]
    worker_total_ms: f64,
    #[serde(default = "default_40")]
    main_total_ms: f64,
    #[serde(default)]
    date_total_ms: Option<f64>,
    #[serde(default)]
    worker_max_gap_ms: Option<f64>,
    #[serde(default)]
    missing_timing_fields: bool,
    #[serde(default)]
    webdriver: bool,
    #[serde(default)]
    cdp_active: bool,
    #[serde(default)]
    automation_global: bool,
    #[serde(default)]
    native_tampered: bool,
    #[serde(default)]
    iframe_hooked: bool,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    worker_platform: Option<String>,
    #[serde(default)]
    webgl_renderer: Option<String>,
    #[serde(default)]
    worker_webgl_renderer: Option<String>,
    #[serde(default)]
    webgl_unavailable: bool,
    #[serde(default = "default_3")]
    non_gl_witnesses_ok: u8,
    #[serde(default)]
    gl_ms: Option<f64>,
    #[serde(default)]
    worker_gpu_ms: Option<f64>,
    #[serde(default)]
    cpu_ratio: Option<f64>,
    #[serde(default)]
    kinematics_missing: bool,
    #[serde(default)]
    kinematics_kind: Option<String>,
    #[serde(default)]
    kinematics_trusted: Option<bool>,
    #[serde(default)]
    kinematics_touch_contact: Option<bool>,
    #[serde(default)]
    kinematics_moves: Option<u32>,
    #[serde(default)]
    kinematics_path_px: Option<f64>,
    #[serde(default)]
    kinematics_span_ms: Option<f64>,
    #[serde(default)]
    kinematics_max_dev: Option<f64>,
    #[serde(default)]
    kinematics_dt_cv: Option<f64>,
    #[serde(default)]
    kinematics_dwell_ms: Option<f64>,
    #[serde(default)]
    kinematics_coalesced: Option<i32>,
    #[serde(default)]
    kinematics_movement: Option<f64>,
    #[serde(default)]
    prior_ua_advisories: u32,
    #[serde(default)]
    prior_ip_advisories: u32,
    #[serde(default)]
    prior_ua_strikes: u32,
    #[serde(default)]
    prior_ua_tier: u32,
    #[serde(default)]
    prior_ip_tier: u32,
    #[serde(default)]
    prior_ip_hard_strikes: u32,
    #[serde(default)]
    prior_ip_trials: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestArgs {
    #[serde(default = "default_strict")]
    mode: String,
    method: String,
    path: String,
    #[serde(default)]
    protected_paths: Vec<String>,
    #[serde(default)]
    headers: BTreeMap<String, Value>,
    #[serde(default)]
    duplicate_host_header: bool,
    #[serde(default)]
    duplicate_content_length: bool,
    #[serde(default)]
    duplicate_ps_header: bool,
    #[serde(default)]
    body_len: usize,
    #[serde(default)]
    from_trusted_proxy: bool,
    #[serde(default = "default_true")]
    is_trustworthy_origin: bool,
}

fn coerce_headers_map(raw: BTreeMap<String, Value>) -> Result<BTreeMap<String, String>, String> {
    if raw.len() > 128 {
        return Err("headers exceeds maximum of 128 entries".into());
    }
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let s = match v {
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Array(arr) => {
                if arr.len() > 32 {
                    return Err("header value array exceeds 32 items".into());
                }
                let mut parts = Vec::with_capacity(arr.len());
                for item in arr {
                    match item {
                        Value::String(s) => parts.push(s),
                        Value::Number(n) => parts.push(n.to_string()),
                        _ => {
                            return Err("header array items must be strings or numbers".into());
                        }
                    }
                }
                parts.join(", ")
            }
            _ => {
                return Err(
                    "header values must be strings, numbers, booleans, or string arrays".into(),
                );
            }
        };
        out.insert(k, s);
    }
    Ok(out)
}

fn default_dot() -> String {
    ".".into()
}
fn default_max_files() -> usize {
    2000
}
fn default_low() -> String {
    "low".into()
}
fn default_limit() -> usize {
    25
}
fn default_strict() -> String {
    "strict".into()
}
fn default_hardened() -> String {
    "hardened".into()
}
fn default_target() -> String {
    "http://127.0.0.1:3000".into()
}
fn default_host() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    8080
}
fn default_base_path() -> String {
    "/__proxysnare".into()
}
fn default_true() -> bool {
    true
}
fn default_40() -> f64 {
    40.0
}
fn default_3() -> u8 {
    3
}

pub fn dispatch_tool(
    ctx: &ToolContext,
    name: &str,
    arguments: Value,
    cancel: &AtomicBool,
) -> Result<CallToolResult, (i64, String)> {
    match name {
        "proxysnare_audit_workspace" => {
            let args: AuditArgs = match parse_args(arguments) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let (target, rel) = match ctx.jail.resolve_existing(&args.path) {
                Ok(p) => p,
                Err(e) => return Ok(CallToolResult::tool_error(e.code(), e.message(), None)),
            };
            match audit_workspace(
                &ctx.jail,
                &target,
                &rel,
                args.max_files,
                &args.min_severity,
                cancel,
            ) {
                Ok(out) => ok_json(&out),
                Err(msg) => Ok(CallToolResult::tool_error(
                    classify_domain_error(&msg, cancel),
                    msg,
                    None,
                )),
            }
        }
        "proxysnare_inspect_bans" => {
            let args: BansArgs = match parse_args(arguments) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let (target, label) = match ctx.jail.resolve_ban_file(&args.path) {
                Ok(p) => p,
                Err(e) => {
                    return Ok(CallToolResult::tool_error(
                        e.code(),
                        e.message(),
                        Some("Pass a workspace-relative bans.json path or launch with `--allow-ban-file <PATH>`."),
                    ));
                }
            };
            match inspect_bans_file(
                &ctx.jail,
                &target,
                InspectBansOptions {
                    display_label: &label,
                    filter_ip: args.filter_ip.as_deref(),
                    include_raw_ips: args.include_raw_ips,
                    limit: args.limit,
                    now_ms: args.now_ms,
                },
                cancel,
            ) {
                Ok(out) => ok_json(&out),
                Err(msg) => Ok(CallToolResult::tool_error(
                    classify_domain_error(&msg, cancel),
                    msg,
                    None,
                )),
            }
        }
        "proxysnare_plan_deploy" => {
            let args: PlanArgs = match parse_args(arguments) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let out = build_plan_deploy(PlanDeployInput {
                mode: args.mode,
                hardness: args.hardness,
                target: args.target,
                host: args.host,
                port: args.port,
                base_path: args.base_path,
                paths: args.paths,
                trust_proxy: args.trust_proxy,
                ban_file: args.ban_file,
                pow_bits: args.pow_bits,
                allow_devtools: args.allow_devtools,
                stealth: args.stealth,
                unified: args.unified,
            });
            match out {
                Ok(res) => ok_json(&res),
                Err(msg) => Ok(CallToolResult::tool_error("INVALID_PARAMS", msg, None)),
            }
        }
        "proxysnare_triage_telemetry" => {
            let args: TelemetryArgs = match parse_args(arguments) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let out = triage_telemetry(TriageTelemetryInput {
                hardness: args.hardness,
                user_agent: args.user_agent,
                worker_user_agent: args.worker_user_agent,
                worker_total_ms: args.worker_total_ms,
                main_total_ms: args.main_total_ms,
                date_total_ms: args.date_total_ms,
                worker_max_gap_ms: args.worker_max_gap_ms,
                missing_timing_fields: args.missing_timing_fields,
                webdriver: args.webdriver,
                cdp_active: args.cdp_active,
                automation_global: args.automation_global,
                native_tampered: args.native_tampered,
                iframe_hooked: args.iframe_hooked,
                platform: args.platform,
                worker_platform: args.worker_platform,
                webgl_renderer: args.webgl_renderer,
                worker_webgl_renderer: args.worker_webgl_renderer,
                webgl_unavailable: args.webgl_unavailable,
                non_gl_witnesses_ok: args.non_gl_witnesses_ok,
                gl_ms: args.gl_ms,
                worker_gpu_ms: args.worker_gpu_ms,
                cpu_ratio: args.cpu_ratio,
                kinematics_missing: args.kinematics_missing,
                kinematics_kind: args.kinematics_kind,
                kinematics_trusted: args.kinematics_trusted,
                kinematics_touch_contact: args.kinematics_touch_contact,
                kinematics_moves: args.kinematics_moves,
                kinematics_path_px: args.kinematics_path_px,
                kinematics_span_ms: args.kinematics_span_ms,
                kinematics_max_dev: args.kinematics_max_dev,
                kinematics_dt_cv: args.kinematics_dt_cv,
                kinematics_dwell_ms: args.kinematics_dwell_ms,
                kinematics_coalesced: args.kinematics_coalesced,
                kinematics_movement: args.kinematics_movement,
                prior_ua_advisories: args.prior_ua_advisories,
                prior_ip_advisories: args.prior_ip_advisories,
                prior_ua_strikes: args.prior_ua_strikes,
                prior_ua_tier: args.prior_ua_tier,
                prior_ip_tier: args.prior_ip_tier,
                prior_ip_hard_strikes: args.prior_ip_hard_strikes,
                prior_ip_trials: args.prior_ip_trials,
            });
            match out {
                Ok(res) => ok_json(&res),
                Err(msg) => Ok(CallToolResult::tool_error("INVALID_PARAMS", msg, None)),
            }
        }
        "proxysnare_triage_request" => {
            let args: RequestArgs = match parse_args(arguments) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let headers = match coerce_headers_map(args.headers) {
                Ok(h) => h,
                Err(msg) => return Ok(CallToolResult::tool_error("INVALID_PARAMS", msg, None)),
            };
            let out = triage_request(TriageRequestInput {
                mode: args.mode,
                method: args.method,
                path: args.path,
                protected_paths: args.protected_paths,
                headers,
                duplicate_host_header: args.duplicate_host_header,
                duplicate_content_length: args.duplicate_content_length,
                duplicate_ps_header: args.duplicate_ps_header,
                body_len: args.body_len,
                from_trusted_proxy: args.from_trusted_proxy,
                is_trustworthy_origin: args.is_trustworthy_origin,
            });
            match out {
                Ok(res) => ok_json(&res),
                Err(msg) => Ok(CallToolResult::tool_error("INVALID_PARAMS", msg, None)),
            }
        }
        _ => Err((ERR_INVALID_PARAMS, "unknown tool name".into())),
    }
}
