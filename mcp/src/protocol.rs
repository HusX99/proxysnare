//! Pure JSON-RPC 2.0 and MCP (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`)
//! wire protocol types and pre-parse depth validation (parity with `vs-mcp`).

#![forbid(unsafe_code)]

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_TOOL_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_TOOL_ERROR_MESSAGE_BYTES: usize = 4096;
const MAX_TOOL_ERROR_HINT_BYTES: usize = 1024;

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
pub const STATEFUL_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-11-25";
pub const STATELESS_PROTOCOL_VERSION: &str = "2026-07-28";

pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;
pub const ERR_SERVER_BUSY: i64 = -32001;
pub const ERR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RequestId {
    Int(i64),
    Str(String),
}

impl RequestId {
    pub fn from_json_value(v: &Value) -> Result<Self, &'static str> {
        match v {
            Value::Number(n) => n
                .as_i64()
                .map(Self::Int)
                .ok_or("request id must be an integer or string"),
            Value::String(s) if !s.is_empty() && s.len() <= 256 => Ok(Self::Str(s.clone())),
            Value::String(_) => Err("string request id must be 1..=256 bytes"),
            Value::Null => Err("request id must not be null"),
            _ => Err("request id must be an integer or string"),
        }
    }

    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Int(i) => Value::from(*i),
            Self::Str(s) => Value::from(s.clone()),
        }
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(i) => write!(f, "{i}"),
            Self::Str(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub protocol_version: Option<String>,
    pub method_hint: Option<String>,
    pub name_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IncomingFrame {
    pub raw: String,
    pub meta: RequestMeta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Uninitialized,
    Initializing,
    Ready,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    Stateful(LifecycleState),
    Stateless,
}

#[derive(Debug, Clone)]
pub struct RpcMessage {
    pub id: Option<RequestId>,
    pub method: String,
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    pub fn ok(id: &RequestId, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id: id.to_json_value(),
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<&RequestId>, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id: id.map_or(Value::Null, RequestId::to_json_value),
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }

    pub fn err_with_data(
        id: Option<&RequestId>,
        code: i64,
        message: impl Into<String>,
        data: Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0",
            id: id.map_or(Value::Null, RequestId::to_json_value),
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: Some(data),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub title: &'static str,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub output_schema: Value,
    pub annotations: ToolAnnotations,
}

#[derive(Debug, Clone, Serialize)]
pub struct TextContent {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolResult {
    pub content: Vec<TextContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

impl CallToolResult {
    pub fn success(structured: Value) -> Result<Self, String> {
        if !structured.is_object() {
            return Err("structured tool output must be a JSON object".into());
        }
        let text = serde_json::to_string(&structured)
            .map_err(|e| format!("serialize tool output failed: {e}"))?;
        if text.len() > MAX_TOOL_OUTPUT_BYTES {
            return Err(format!(
                "tool output exceeded {MAX_TOOL_OUTPUT_BYTES} byte safety cap"
            ));
        }
        Ok(Self {
            content: vec![TextContent { kind: "text", text }],
            structured_content: Some(structured),
            is_error: None,
        })
    }

    pub fn tool_error(code: &'static str, message: impl Into<String>, hint: Option<&str>) -> Self {
        let clean_msg =
            crate::sanitize::sanitize_untrusted_text(&message.into(), MAX_TOOL_ERROR_MESSAGE_BYTES);
        let mut obj = Map::new();
        obj.insert("ok".into(), Value::Bool(false));
        obj.insert("error_code".into(), Value::String(code.into()));
        obj.insert(
            "message".into(),
            Value::String(truncate_utf8_bytes(
                &clean_msg,
                MAX_TOOL_ERROR_MESSAGE_BYTES,
            )),
        );
        if let Some(h) = hint {
            let clean_hint = crate::sanitize::sanitize_untrusted_text(h, MAX_TOOL_ERROR_HINT_BYTES);
            obj.insert(
                "hint".into(),
                Value::String(truncate_utf8_bytes(&clean_hint, MAX_TOOL_ERROR_HINT_BYTES)),
            );
        }
        let text = serde_json::to_string(&Value::Object(obj))
            .unwrap_or_else(|_| r#"{"ok":false,"error_code":"INTERNAL"}"#.to_string());
        Self {
            content: vec![TextContent { kind: "text", text }],
            structured_content: None,
            is_error: Some(true),
        }
    }
}

pub fn check_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), &'static str> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if b == 0 {
            return Err("embedded NUL byte in JSON frame");
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err("JSON nesting depth exceeds safety cap");
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

pub fn parse_rpc_frame(raw: &str) -> Result<RpcMessage, Box<JsonRpcResponse>> {
    if let Err(reason) = check_json_depth(raw.as_bytes(), MAX_JSON_DEPTH) {
        let code = if reason.contains("NUL") {
            ERR_PARSE
        } else {
            ERR_INVALID_REQUEST
        };
        return Err(Box::new(JsonRpcResponse::err(None, code, reason)));
    }
    let val: Value = serde_json::from_str(raw).map_err(|_| {
        Box::new(JsonRpcResponse::err(
            None,
            ERR_PARSE,
            "malformed JSON-RPC payload",
        ))
    })?;
    let Value::Object(mut obj) = val else {
        return Err(Box::new(JsonRpcResponse::err(
            None,
            ERR_INVALID_REQUEST,
            "JSON-RPC message must be a single JSON object (batch arrays are not supported)",
        )));
    };
    let id = match obj.remove("id") {
        None => None,
        Some(raw_id) => match RequestId::from_json_value(&raw_id) {
            Ok(valid) => Some(valid),
            Err(reason) => {
                return Err(Box::new(JsonRpcResponse::err(
                    None,
                    ERR_INVALID_REQUEST,
                    reason,
                )))
            }
        },
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Box::new(JsonRpcResponse::err(
            id.as_ref(),
            ERR_INVALID_REQUEST,
            "invalid or missing jsonrpc version (expected \"2.0\")",
        )));
    }
    let method = match obj.remove("method") {
        Some(Value::String(m)) if !m.is_empty() && m.len() <= 128 => m,
        _ => {
            return Err(Box::new(JsonRpcResponse::err(
                id.as_ref(),
                ERR_INVALID_REQUEST,
                "missing or invalid JSON-RPC method name",
            )));
        }
    };
    let params = match obj.remove("params") {
        None | Some(Value::Null) => None,
        Some(v @ Value::Object(_)) => Some(v),
        Some(_) if id.is_none() => None,
        Some(_) => {
            return Err(Box::new(JsonRpcResponse::err(
                id.as_ref(),
                ERR_INVALID_PARAMS,
                "JSON-RPC params must be a JSON object when provided",
            )));
        }
    };
    Ok(RpcMessage { id, method, params })
}

pub fn extract_meta_protocol_version(params: Option<&Value>) -> Result<Option<&str>, String> {
    let Some(meta) = params.and_then(|p| p.get("_meta")) else {
        return Ok(None);
    };
    let Some(meta_obj) = meta.as_object() else {
        return Err("_meta must be a JSON object".into());
    };
    if let Some(caps) = meta_obj.get("io.modelcontextprotocol/clientCapabilities") {
        if !caps.is_object() {
            return Err("io.modelcontextprotocol/clientCapabilities must be a JSON object".into());
        }
    }
    match meta_obj.get("io.modelcontextprotocol/protocolVersion") {
        None => Ok(None),
        Some(Value::String(v)) => Ok(Some(v.as_str())),
        Some(_) => Err("io.modelcontextprotocol/protocolVersion must be a string".into()),
    }
}

pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &supported in STATEFUL_PROTOCOL_VERSIONS {
            if supported == req {
                return supported;
            }
        }
    }
    DEFAULT_PROTOCOL_VERSION
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    pub protocol_version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelledParams {
    pub request_id: Value,
}
