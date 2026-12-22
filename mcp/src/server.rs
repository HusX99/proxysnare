//! Transport-agnostic MCP `ProtocolEngine` and bounded stdio server for `proxysnare-mcp`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::fs_jail::WorkspaceJail;
use crate::protocol::{
    extract_meta_protocol_version, negotiate_protocol_version, parse_rpc_frame, CallToolResult,
    CancelledParams, IncomingFrame, InitializeParams, JsonRpcResponse, LifecycleState, RequestId,
    SessionMode, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_PARSE, ERR_SERVER_BUSY, ERR_UNSUPPORTED_PROTOCOL_VERSION, STATELESS_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::sanitize::sanitize_untrusted_text;
use crate::tools::{dispatch_tool, is_known_tool, list_tools, ToolContext};
use crate::transport::{
    BoundedLineReader, NdjsonWriter, ReadFrame, TransportRx, TransportTx,
    MAX_CONSECUTIVE_FRAME_ERRORS,
};
use crate::VERSION;

const MAX_IN_FLIGHT_REQUESTS: usize = 32;
const WRITER_QUEUE_DEPTH: usize = 64;
const EOF_DRAIN_CAP_MS: u64 = 10_000;

const SERVER_INSTRUCTIONS: &str = "ProxySnare MCP covers HTTP Repeater/Burp/Caido/mitmproxy replay defense only: PS_ECDH_V2 Proof-of-Freshness + rotating canary, Signal 1-3 request triage, 2-tier blind telemetry judge + sliding advisory budget, hardness presets, v2 bans.json inspection, and deployment auditing. Does NOT handle standalone browser anti-stealth/VeilBreak HTML gating (use veilbreak-mcp) or AEAD vaults/.vsweb/3D watermarks (use vibe-slayer mcp). Strictly 100% read-only; never pass raw PROXYSNARE_SECRET or signing keys in arguments. Long-running 'proxysnare protect'/'demo' proxies belong in CLI workflows, not MCP.";

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub root: PathBuf,
    pub allow_ban_files: Vec<PathBuf>,
    pub max_concurrent: usize,
    pub timeout_ms: u64,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            allow_ban_files: Vec::new(),
            max_concurrent: 4,
            timeout_ms: 30_000,
        }
    }
}

struct CountingSemaphore {
    state: Mutex<usize>,
    cvar: Condvar,
}

struct SemaphorePermit {
    sem: Arc<CountingSemaphore>,
}

impl Drop for SemaphorePermit {
    fn drop(&mut self) {
        let mut avail = self
            .sem
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *avail = avail.saturating_add(1);
        self.sem.cvar.notify_one();
    }
}

impl CountingSemaphore {
    fn new(permits: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(permits.max(1)),
            cvar: Condvar::new(),
        })
    }

    fn notify_cancel(&self) {
        let _guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.cvar.notify_all();
    }

    fn acquire_timeout(
        self: &Arc<Self>,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Option<SemaphorePermit> {
        let mut avail = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if cancel.load(Ordering::Acquire) {
                return None;
            }
            let rem = deadline.checked_duration_since(Instant::now())?;
            if *avail > 0 {
                *avail -= 1;
                return Some(SemaphorePermit {
                    sem: Arc::clone(self),
                });
            }
            let (guard, _) = self
                .cvar
                .wait_timeout(avail, rem.min(Duration::from_millis(50)))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            avail = guard;
        }
    }
}

struct WorkerSlotGuard {
    active: Arc<AtomicUsize>,
}

impl WorkerSlotGuard {
    fn try_acquire(active: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = active.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct InFlightTable {
    map: Mutex<HashMap<RequestId, Arc<AtomicBool>>>,
    drained: Condvar,
}

impl InFlightTable {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            map: Mutex::new(HashMap::new()),
            drained: Condvar::new(),
        })
    }

    fn insert(&self, id: RequestId) -> Result<Arc<AtomicBool>, &'static str> {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.contains_key(&id) {
            return Err("duplicate in-flight request id");
        }
        if guard.len() >= MAX_IN_FLIGHT_REQUESTS {
            return Err("server busy: max in-flight requests reached");
        }
        let flag = Arc::new(AtomicBool::new(false));
        guard.insert(id, Arc::clone(&flag));
        Ok(flag)
    }

    fn cancel(&self, id: &RequestId) -> bool {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(flag) = guard.remove(id) {
            flag.store(true, Ordering::Release);
            if guard.is_empty() {
                self.drained.notify_all();
            }
            true
        } else {
            false
        }
    }

    fn complete(&self, id: &RequestId, flag: &Arc<AtomicBool>) -> bool {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.get(id).is_some_and(|cur| Arc::ptr_eq(cur, flag)) {
            return false;
        }
        guard.remove(id);
        if guard.is_empty() {
            self.drained.notify_all();
        }
        true
    }

    fn cancel_all(&self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for flag in guard.values() {
            flag.store(true, Ordering::Release);
        }
        guard.clear();
        self.drained.notify_all();
    }

    fn wait_drained(&self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !guard.is_empty() {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next, _) = self
                .drained
                .wait_timeout(guard, rem)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(rename = "_meta", default)]
    _meta: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolsListParams {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(rename = "_meta", default)]
    _meta: Option<Value>,
}

pub enum DispatchAction {
    Reply(Box<JsonRpcResponse>),
    NoReply,
    RunTool {
        id: RequestId,
        tool_name: String,
        arguments: Value,
    },
}

pub struct ProtocolEngine {
    ctx: Arc<ToolContext>,
    semaphore: Arc<CountingSemaphore>,
    active_workers: Arc<AtomicUsize>,
    active_supervisors: Arc<AtomicUsize>,
    timeout_ms: u64,
}

impl ProtocolEngine {
    pub fn new(config: McpConfig) -> Result<Self, String> {
        let jail = WorkspaceJail::new(&config.root, &config.allow_ban_files)?;
        let max_concurrent = config.max_concurrent.clamp(1, 8);
        let timeout_ms = config.timeout_ms.clamp(1_000, 300_000);
        Ok(Self {
            ctx: Arc::new(ToolContext { jail }),
            semaphore: CountingSemaphore::new(max_concurrent),
            active_workers: Arc::new(AtomicUsize::new(0)),
            active_supervisors: Arc::new(AtomicUsize::new(0)),
            timeout_ms,
        })
    }

    pub fn dispatch_frame(&self, mode: &mut SessionMode, frame: IncomingFrame) -> DispatchAction {
        self.dispatch_frame_with_table(mode, frame, None)
    }

    fn dispatch_frame_with_table(
        &self,
        mode: &mut SessionMode,
        frame: IncomingFrame,
        session_in_flight: Option<&InFlightTable>,
    ) -> DispatchAction {
        let msg = match parse_rpc_frame(&frame.raw) {
            Ok(m) => m,
            Err(resp) => return DispatchAction::Reply(resp),
        };
        if let Some(ref hint) = frame.meta.method_hint {
            if hint != &msg.method {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                    msg.id.as_ref(),
                    ERR_INVALID_REQUEST,
                    "Mcp-Method header does not match JSON-RPC method",
                )));
            }
        }
        if frame.meta.name_hint.is_some() && msg.method != "tools/call" {
            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                msg.id.as_ref(),
                ERR_INVALID_REQUEST,
                "Mcp-Name header is only valid for tools/call requests",
            )));
        }

        let Some(id) = msg.id else {
            self.handle_notification(mode, &msg.method, msg.params, session_in_flight);
            return DispatchAction::NoReply;
        };

        match msg.method.as_str() {
            "ping" => return DispatchAction::Reply(Box::new(JsonRpcResponse::ok(&id, json!({})))),
            "server/discover" => {
                let supported_versions: &[&str] = if matches!(*mode, SessionMode::Stateless) {
                    &[STATELESS_PROTOCOL_VERSION]
                } else {
                    SUPPORTED_PROTOCOL_VERSIONS
                };
                return DispatchAction::Reply(Box::new(JsonRpcResponse::ok(
                    &id,
                    json!({
                        "resultType": "complete",
                        "supportedVersions": supported_versions,
                        "capabilities": { "tools": { "listChanged": false } },
                        "_meta": {
                            "io.modelcontextprotocol/serverInfo": {
                                "name": "proxysnare",
                                "version": VERSION
                            }
                        },
                        "instructions": SERVER_INSTRUCTIONS,
                        "ttlMs": 300_000,
                        "cacheScope": "public"
                    }),
                )));
            }
            "initialize" => {
                if matches!(mode, SessionMode::Stateless) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_REQUEST,
                        "initialize is not used in stateless mode; use server/discover or _meta",
                    )));
                }
                if !matches!(mode, SessionMode::Stateful(LifecycleState::Uninitialized)) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_REQUEST,
                        "server already initialized",
                    )));
                }
                let init_params: InitializeParams = match msg.params {
                    Some(v) => match serde_json::from_value(v) {
                        Ok(p) => p,
                        Err(_) => {
                            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                                Some(&id),
                                ERR_INVALID_PARAMS,
                                "invalid initialize params",
                            )));
                        }
                    },
                    None => InitializeParams {
                        protocol_version: None,
                    },
                };
                let negotiated =
                    negotiate_protocol_version(init_params.protocol_version.as_deref());
                *mode = SessionMode::Stateful(LifecycleState::Initializing);
                return DispatchAction::Reply(Box::new(JsonRpcResponse::ok(
                    &id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": { "name": "proxysnare", "version": VERSION },
                        "instructions": SERVER_INSTRUCTIONS
                    }),
                )));
            }
            _ => {}
        }

        let meta_ver = match extract_meta_protocol_version(msg.params.as_ref()) {
            Ok(v) => v,
            Err(e) => {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                    Some(&id),
                    ERR_INVALID_PARAMS,
                    e,
                )));
            }
        };
        if let (Some(hdr_ver), Some(m_ver)) = (frame.meta.protocol_version.as_deref(), meta_ver) {
            if hdr_ver != m_ver {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                    Some(&id),
                    ERR_INVALID_REQUEST,
                    "Mcp-Protocol-Version header does not match _meta protocolVersion",
                )));
            }
        }
        let effective_ver = meta_ver.or(frame.meta.protocol_version.as_deref());
        let supported_versions: &[&str] = if matches!(*mode, SessionMode::Stateless) {
            &[STATELESS_PROTOCOL_VERSION]
        } else {
            SUPPORTED_PROTOCOL_VERSIONS
        };
        if let Some(v) = effective_ver {
            if !supported_versions.contains(&v) {
                return DispatchAction::Reply(Box::new(JsonRpcResponse::err_with_data(
                    Some(&id),
                    ERR_UNSUPPORTED_PROTOCOL_VERSION,
                    "unsupported MCP protocolVersion",
                    json!({
                        "supported": supported_versions,
                        "requested": sanitize_untrusted_text(v, 64),
                    }),
                )));
            }
        }

        let ready = match *mode {
            SessionMode::Stateless => {
                if effective_ver != Some(STATELESS_PROTOCOL_VERSION) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err_with_data(
                        Some(&id),
                        ERR_UNSUPPORTED_PROTOCOL_VERSION,
                        "stateless mode requires protocolVersion 2026-07-28 in _meta or header",
                        json!({
                            "supported": [STATELESS_PROTOCOL_VERSION],
                            "requested": effective_ver.map(|v| sanitize_untrusted_text(v, 64)),
                        }),
                    )));
                }
                true
            }
            SessionMode::Stateful(LifecycleState::Ready) => true,
            SessionMode::Stateful(_) => effective_ver == Some(STATELESS_PROTOCOL_VERSION),
        };
        if !ready {
            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                Some(&id),
                ERR_INVALID_REQUEST,
                "Server not initialized (send initialize and notifications/initialized, or use 2026-07-28 _meta)",
            )));
        }

        match msg.method.as_str() {
            "tools/list" => {
                if let Some(p) = msg.params {
                    let parsed: ToolsListParams = match serde_json::from_value(p) {
                        Ok(v) => v,
                        Err(_) => {
                            return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                                Some(&id),
                                ERR_INVALID_PARAMS,
                                "invalid tools/list params",
                            )));
                        }
                    };
                    if parsed.cursor.is_some() {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_PARAMS,
                            "unknown pagination cursor",
                        )));
                    }
                }
                DispatchAction::Reply(Box::new(JsonRpcResponse::ok(
                    &id,
                    json!({ "tools": list_tools() }),
                )))
            }
            "tools/call" => {
                let Some(p) = msg.params else {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_PARAMS,
                        "tools/call requires params object with 'name'",
                    )));
                };
                let parsed: ToolCallParams = match serde_json::from_value(p) {
                    Ok(v) => v,
                    Err(_) => {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_PARAMS,
                            "invalid tools/call params (expected {name, arguments?})",
                        )));
                    }
                };
                if let Some(ref nh) = frame.meta.name_hint {
                    if nh != &parsed.name {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_REQUEST,
                            "Mcp-Name header does not match tools/call name",
                        )));
                    }
                }
                if !is_known_tool(&parsed.name) {
                    return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                        Some(&id),
                        ERR_INVALID_PARAMS,
                        "unknown tool name",
                    )));
                }
                let args = match parsed.arguments {
                    None | Some(Value::Null) => Value::Object(serde_json::Map::new()),
                    Some(v @ Value::Object(_)) => v,
                    Some(_) => {
                        return DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                            Some(&id),
                            ERR_INVALID_PARAMS,
                            "tools/call arguments must be a JSON object",
                        )));
                    }
                };
                DispatchAction::RunTool {
                    id,
                    tool_name: parsed.name,
                    arguments: args,
                }
            }
            _ => DispatchAction::Reply(Box::new(JsonRpcResponse::err(
                Some(&id),
                ERR_METHOD_NOT_FOUND,
                format!(
                    "method '{}' not found",
                    sanitize_untrusted_text(&msg.method, 64)
                ),
            ))),
        }
    }

    fn handle_notification(
        &self,
        mode: &mut SessionMode,
        method: &str,
        params: Option<Value>,
        session_in_flight: Option<&InFlightTable>,
    ) {
        match method {
            "notifications/initialized" => {
                if matches!(mode, SessionMode::Stateful(LifecycleState::Initializing)) {
                    *mode = SessionMode::Stateful(LifecycleState::Ready);
                }
            }
            "notifications/cancelled" => {
                if let (Some(table), Some(p)) = (session_in_flight, params) {
                    if let Ok(cp) = serde_json::from_value::<CancelledParams>(p) {
                        if let Ok(req_id) = RequestId::from_json_value(&cp.request_id) {
                            if table.cancel(&req_id) {
                                self.semaphore.notify_cancel();
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pub fn serve_transport<Rx, Tx>(&self, mut rx: Rx, mut tx: Tx) -> io::Result<()>
    where
        Rx: TransportRx + Send + 'static,
        Tx: TransportTx + Send + 'static,
    {
        let (writer_tx, writer_rx) = mpsc::sync_channel::<JsonRpcResponse>(WRITER_QUEUE_DEPTH);
        let pipe_broken = Arc::new(AtomicBool::new(false));
        let pipe_broken_w = Arc::clone(&pipe_broken);
        let pipe_broken_r = Arc::clone(&pipe_broken);
        let session_in_flight = InFlightTable::new();

        let writer_handle = thread::Builder::new().name("ps-mcp-writer".into()).spawn(
            move || -> io::Result<()> {
                for resp in writer_rx {
                    match tx.send_response(&resp) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                            pipe_broken_w.store(true, Ordering::Release);
                            return Ok(());
                        }
                        Err(e) => {
                            pipe_broken_w.store(true, Ordering::Release);
                            return Err(e);
                        }
                    }
                }
                Ok(())
            },
        )?;

        let (reader_tx, reader_rx) = mpsc::sync_channel::<io::Result<ReadFrame>>(8);
        let _reader_handle =
            thread::Builder::new()
                .name("ps-mcp-reader".into())
                .spawn(move || loop {
                    if pipe_broken_r.load(Ordering::Acquire) {
                        break;
                    }
                    let res = rx.recv_frame();
                    let is_done = matches!(res, Ok(ReadFrame::Eof) | Err(_));
                    if reader_tx.send(res).is_err() || is_done {
                        break;
                    }
                })?;

        let mut mode = SessionMode::Stateful(LifecycleState::Uninitialized);
        let mut consecutive_frame_errors = 0usize;
        let mut read_err: Option<io::Error> = None;

        loop {
            if pipe_broken.load(Ordering::Acquire) {
                break;
            }
            let frame_res = match reader_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(f)) => f,
                Ok(Err(e)) => {
                    read_err = Some(e);
                    break;
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            };
            if pipe_broken.load(Ordering::Acquire) {
                break;
            }
            match frame_res {
                ReadFrame::Eof => break,
                ReadFrame::Oversized { limit } => {
                    consecutive_frame_errors += 1;
                    if writer_tx
                        .send(JsonRpcResponse::err(
                            None,
                            ERR_INVALID_REQUEST,
                            format!("JSON-RPC frame exceeds {limit} byte limit"),
                        ))
                        .is_err()
                    {
                        break;
                    }
                    if consecutive_frame_errors >= MAX_CONSECUTIVE_FRAME_ERRORS {
                        break;
                    }
                }
                ReadFrame::InvalidUtf8 => {
                    consecutive_frame_errors += 1;
                    if writer_tx
                        .send(JsonRpcResponse::err(
                            None,
                            ERR_PARSE,
                            "invalid UTF-8 in JSON-RPC frame",
                        ))
                        .is_err()
                    {
                        break;
                    }
                    if consecutive_frame_errors >= MAX_CONSECUTIVE_FRAME_ERRORS {
                        break;
                    }
                }
                ReadFrame::Frame(frame) => {
                    consecutive_frame_errors = 0;
                    match self.dispatch_frame_with_table(&mut mode, frame, Some(&session_in_flight))
                    {
                        DispatchAction::NoReply => {}
                        DispatchAction::Reply(resp) => {
                            if writer_tx.send(*resp).is_err() {
                                break;
                            }
                        }
                        DispatchAction::RunTool {
                            id,
                            tool_name,
                            arguments,
                        } => self.spawn_tool_worker(
                            &session_in_flight,
                            id,
                            tool_name,
                            arguments,
                            &writer_tx,
                        ),
                    }
                }
            }
        }

        if pipe_broken.load(Ordering::Acquire) || read_err.is_some() {
            session_in_flight.cancel_all();
            self.semaphore.notify_cancel();
        } else {
            session_in_flight
                .wait_drained(Duration::from_millis(self.timeout_ms.min(EOF_DRAIN_CAP_MS)));
            session_in_flight.cancel_all();
            self.semaphore.notify_cancel();
        }
        drop(writer_tx);
        let writer_res = writer_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("mcp writer thread panicked")));

        if let Some(e) = read_err {
            return Err(e);
        }
        writer_res
    }

    fn spawn_tool_worker(
        &self,
        session_in_flight: &Arc<InFlightTable>,
        id: RequestId,
        tool_name: String,
        arguments: Value,
        writer_tx: &SyncSender<JsonRpcResponse>,
    ) {
        let Some(worker_slot) =
            WorkerSlotGuard::try_acquire(&self.active_workers, MAX_IN_FLIGHT_REQUESTS)
        else {
            let _ = writer_tx.send(JsonRpcResponse::err(
                Some(&id),
                ERR_SERVER_BUSY,
                "server busy: active worker limit reached",
            ));
            return;
        };

        let Some(sup_slot) =
            WorkerSlotGuard::try_acquire(&self.active_supervisors, MAX_IN_FLIGHT_REQUESTS)
        else {
            drop(worker_slot);
            let _ = writer_tx.send(JsonRpcResponse::err(
                Some(&id),
                ERR_SERVER_BUSY,
                "server busy: active response supervisor limit reached",
            ));
            return;
        };

        let cancel_flag = match session_in_flight.insert(id.clone()) {
            Ok(flag) => flag,
            Err(reason) => {
                drop(sup_slot);
                drop(worker_slot);
                let code = if reason.contains("busy") {
                    ERR_SERVER_BUSY
                } else {
                    ERR_INVALID_REQUEST
                };
                let _ = writer_tx.send(JsonRpcResponse::err(Some(&id), code, reason));
                return;
            }
        };

        let ctx = Arc::clone(&self.ctx);
        let in_flight = Arc::clone(session_in_flight);
        let sem = Arc::clone(&self.semaphore);
        let tx = writer_tx.clone();
        let deadline = Instant::now() + Duration::from_millis(self.timeout_ms);

        let (done_tx, done_rx) = mpsc::channel::<Result<CallToolResult, (i64, String)>>();
        let work_cancel = Arc::clone(&cancel_flag);
        let work_name = tool_name.clone();

        if thread::Builder::new()
            .name("ps-mcp-tool".into())
            .spawn(move || {
                let _slot = worker_slot;
                let Some(_permit) = sem.acquire_timeout(deadline, &work_cancel) else {
                    return;
                };
                if work_cancel.load(Ordering::Acquire) {
                    return;
                }
                let res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    dispatch_tool(&ctx, &work_name, arguments, &work_cancel)
                })) {
                    Ok(r) => r,
                    Err(_) => Err((ERR_INTERNAL, "internal tool fault".into())),
                };
                let _ = done_tx.send(res);
            })
            .is_err()
        {
            cancel_flag.store(true, Ordering::Release);
            self.semaphore.notify_cancel();
            if in_flight.complete(&id, &cancel_flag) {
                let _ = tx.send(JsonRpcResponse::err(
                    Some(&id),
                    ERR_INTERNAL,
                    "failed to spawn tool worker",
                ));
            }
            return;
        }

        let sup_in_flight = Arc::clone(session_in_flight);
        let sup_id = id.clone();
        let sup_tx = writer_tx.clone();
        let sup_cancel = Arc::clone(&cancel_flag);
        let sup_sem = Arc::clone(&self.semaphore);

        let sup_spawn = thread::Builder::new()
            .name("ps-mcp-wait".into())
            .spawn(move || {
                let _sup_slot = sup_slot;
                let emit_timeout = || {
                    sup_cancel.store(true, Ordering::Release);
                    sup_sem.notify_cancel();
                    if sup_in_flight.complete(&sup_id, &sup_cancel) {
                        let res = CallToolResult::tool_error(
                            "TIMEOUT",
                            format!("Tool '{tool_name}' exceeded execution timeout."),
                            Some("Narrow target scope or increase --timeout-ms."),
                        );
                        if let Ok(v) = serde_json::to_value(res) {
                            let _ = sup_tx.send(JsonRpcResponse::ok(&sup_id, v));
                        }
                    }
                };
                loop {
                    if sup_cancel.load(Ordering::Acquire) {
                        return;
                    }
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        emit_timeout();
                        return;
                    };
                    match done_rx.recv_timeout(rem.min(Duration::from_millis(50))) {
                        Ok(outcome) => {
                            if !sup_in_flight.complete(&sup_id, &sup_cancel) {
                                return;
                            }
                            let resp = match outcome {
                                Ok(call_res) => match serde_json::to_value(&call_res) {
                                    Ok(v) => JsonRpcResponse::ok(&sup_id, v),
                                    Err(_) => JsonRpcResponse::err(
                                        Some(&sup_id),
                                        ERR_INTERNAL,
                                        "failed to encode tool result",
                                    ),
                                },
                                Err((code, msg)) => JsonRpcResponse::err(Some(&sup_id), code, msg),
                            };
                            let _ = sup_tx.send(resp);
                            return;
                        }
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => {
                            if sup_cancel.load(Ordering::Acquire) {
                                return;
                            }
                            if Instant::now() >= deadline {
                                emit_timeout();
                                return;
                            }
                            if sup_in_flight.complete(&sup_id, &sup_cancel) {
                                let _ = sup_tx.send(JsonRpcResponse::err(
                                    Some(&sup_id),
                                    ERR_INTERNAL,
                                    "tool worker terminated unexpectedly",
                                ));
                            }
                            return;
                        }
                    }
                }
            });

        if sup_spawn.is_err() {
            cancel_flag.store(true, Ordering::Release);
            self.semaphore.notify_cancel();
            if session_in_flight.complete(&id, &cancel_flag) {
                let _ = writer_tx.send(JsonRpcResponse::err(
                    Some(&id),
                    ERR_INTERNAL,
                    "failed to spawn tool supervisor",
                ));
            }
        }
    }
}

pub fn serve_stdio(config: McpConfig) -> Result<(), String> {
    let engine = ProtocolEngine::new(config)?;
    let rx = BoundedLineReader::new(BufReader::with_capacity(16 * 1024, io::stdin()));
    let tx = NdjsonWriter::new(BufWriter::with_capacity(64 * 1024, io::stdout()));
    engine
        .serve_transport(rx, tx)
        .map_err(|e| format!("proxysnare-mcp stdio transport failed: {e}"))
}
