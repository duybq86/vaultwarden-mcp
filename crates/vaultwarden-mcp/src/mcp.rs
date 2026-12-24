//! The messages of MCP, and its transport over stdio: newline-delimited JSON-RPC 2.0. Only what a server with tools needs.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::error::AgentError;

const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_LINE: u64 = 1 << 20;
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;

/// Whether this version of the protocol is supported.
#[must_use]
pub fn knows(version: &str) -> bool {
    VERSIONS.contains(&version)
}

/// What a server offers.
pub trait Tools: Send + Sync + 'static {
    /// For the agent, about all tools.
    const INSTRUCTIONS: &'static str;

    /// Their descriptions.
    fn list() -> Value;

    /// Runs one tool. `None` when there is no such tool, else the answer, or the body of an error.
    fn call(
        self: &Arc<Self>,
        name: &str,
        args: &Value,
    ) -> impl Future<Output = Option<Result<Value, Value>>> + Send;

    /// Answers a method that is not part of MCP. `None` when there is no such method.
    fn other(
        self: &Arc<Self>,
        _method: &str,
        _params: &Value,
    ) -> impl Future<Output = Option<Value>> + Send {
        async { None }
    }
}

/// The tools that a server and `connect` have in common.
pub(crate) fn shared_tools() -> [Value; 3] {
    [
        json!({
            "name": "status",
            "title": "Server status",
            "description": "Shows whether the vault is unlocked and which browser is used.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
        }),
        json!({
            "name": "find_items",
            "title": "Find vault items",
            "description": "Lists the vault items you are allowed to use: id, name, allowed origins, and which sign-in \
        methods exist. Never returns a value.",
            "inputSchema": {
                "type": "object",
                "properties": {"query": {"type": "string", "maxLength": 200,
                    "description": "Part of the name or address. Leave out to list all."}},
                "additionalProperties": false,
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
        }),
        json!({
            "name": "web_login",
            "title": "Sign in to a web site",
            "description": "Signs in to the web site of a vault item with its password and one-time code, or with its passkey (the \
        operator's rule for the item decides which), and leaves the \
        signed-in tab open in the browser. Works only on the addresses stored in the item.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item_id": {"type": "string", "maxLength": 64, "description": "Id from find_items."},
                    "url": {"type": "string", "maxLength": 2000,
                        "description": "Login page, when it is not the first address of the item. It must be on an origin of the item."},
                },
                "required": ["item_id"],
                "additionalProperties": false,
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true},
        }),
    ]
}

/// An optional text argument.
pub(crate) fn text<'a>(
    args: &'a Value,
    key: &str,
    max: usize,
) -> Result<Option<&'a str>, AgentError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= max => Ok(Some(s)),
        Some(_) => Err(AgentError::BadArguments),
    }
}

/// Whether there are no other arguments than these.
pub(crate) fn only(args: &Value, known: &[&str]) -> bool {
    match args {
        Value::Null => true,
        Value::Object(o) => o.keys().all(|k| known.contains(&k.as_str())),
        _ => false,
    }
}

/// The arguments of `web_login`.
pub(crate) fn login_args(args: &Value) -> Result<(&str, Option<&str>), AgentError> {
    let url = text(args, "url", 2000)?;
    let id = text(args, "item_id", 64)?;
    Ok((id.ok_or(AgentError::BadArguments)?, url))
}

fn rpc_error(id: &Value, code: i64, message: &'static str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Answers one message; `None` for notifications and for answers.
///
/// The text of a request is never repeated in the answer. Scrubbing it would tell a caller whether a guess equals a
/// protected value, and not scrubbing it could leak one.
pub async fn handle<T: Tools>(s: &Arc<T>, line: &[u8]) -> Option<Value> {
    let Ok(m) = serde_json::from_slice::<Value>(line) else {
        return Some(rpc_error(&Value::Null, -32700, "parse error"));
    };
    let method = m.get("method").and_then(Value::as_str);
    let id = match m.get("id") {
        Some(v @ Value::Number(_)) => v.clone(),
        Some(Value::String(t)) if t.len() <= 128 => json!(t),
        None if method.is_some() => return None,
        _ => return Some(rpc_error(&Value::Null, -32600, "invalid request")),
    };
    let Some(method) = method else {
        return None; // an answer to a request we never send
    };
    let params = m.get("params").unwrap_or(&Value::Null);
    let result = match method {
        "initialize" => {
            let asked = params["protocolVersion"].as_str().unwrap_or("");
            let version = VERSIONS
                .iter()
                .find(|v| **v == asked)
                .unwrap_or(&VERSIONS[0]);
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "vaultwarden-mcp", "version": env!("CARGO_PKG_VERSION")},
                "instructions": T::INSTRUCTIONS,
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": T::list()}),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            let (body, failed) = match s.call(name, args).await {
                None => return Some(rpc_error(&id, -32602, "unknown tool")),
                Some(Ok(v)) => (v, false),
                Some(Err(e)) => (e, true),
            };
            json!({
                "content": [{"type": "text", "text": body.to_string()}],
                "structuredContent": body,
                "isError": failed,
            })
        }
        _ => match s.other(method, params).await {
            Some(v) => v,
            None => return Some(rpc_error(&id, METHOD_NOT_FOUND, "method not found")),
        },
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// Serves until the input ends. Requests run side by side; a sign-in that is still running when the input ends is
/// cancelled. What it has opened is for the caller to take back.
pub async fn serve<T, R, W>(service: Arc<T>, mut input: R, mut output: W)
where
    T: Tools,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::channel::<Value>(32);
    let writer = tokio::spawn(async move {
        while let Some(v) = rx.recv().await {
            let line = format!("{v}\n");
            if output.write_all(line.as_bytes()).await.is_err() || output.flush().await.is_err() {
                return;
            }
        }
    });
    let mut running = JoinSet::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut input)
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)
            .await
        {
            Ok(n) if n > 0 => {}
            _ => break,
        }
        if line.last() != Some(&b'\n') && line.len() as u64 == MAX_LINE {
            break; // no client sends this much; the rest of the stream cannot be trusted
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        while running.try_join_next().is_some() {}
        let (s, tx, l) = (Arc::clone(&service), tx.clone(), line.clone());
        running.spawn(async move {
            if let Some(v) = handle(&s, &l).await {
                let _ = tx.send(v).await;
            }
        });
    }
    // Short calls get to answer; a sign-in is stopped.
    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        while running.join_next().await.is_some() {}
    })
    .await;
    running.shutdown().await;
    drop(tx);
    let _ = writer.await;
}
