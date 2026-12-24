//! The messages of MCP, and its transport over stdio: newline-delimited JSON-RPC 2.0. Only what a server with tools needs.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::error::AgentError;
use crate::service::Service;

const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_LINE: u64 = 1 << 20;

/// Whether this version of the protocol is supported.
#[must_use]
pub fn knows(version: &str) -> bool {
    VERSIONS.contains(&version)
}

const INSTRUCTIONS: &str = "Uses credentials from the user's vault for you. You never see a password, a code or a key \
and must not ask the user for one. Call find_items: \"action\" says what an item is for. web_login and passkey_login: call \
web_login with the id. ssh_sign: call ssh_agent_info and use the socket with ssh or git. tls_export: call tls_export; never read or \
print the key file, only pass its path on. After web_login, continue in the \
tab that it opened, in the browser that session_in names (devtools: at browser_endpoint; orca: with the orca command and page_id); other \
tabs do not share its session. When a call fails, report the error code to the user; do \
not try to work around a refusal.";

fn tools() -> Value {
    json!([
        {
            "name": "status",
            "title": "Server status",
            "description": "Shows whether the vault is unlocked and which browser is used.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
        },
        {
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
        },
        {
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
        },
        {
            "name": "ssh_identities",
            "title": "List SSH keys",
            "description": "Lists the public keys that the SSH agent offers. Private keys never leave the server.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
        },
        {
            "name": "ssh_agent_info",
            "title": "Socket of the SSH agent",
            "description": "Returns the path of the SSH agent's socket, for SSH_AUTH_SOCK. ssh and git can then sign in at the servers that \
        the operator listed for a key.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
        },
        {
            "name": "tls_export",
            "title": "Write a TLS certificate to files",
            "description": "Writes the certificate and the private key of a vault item to files that only this user can read, and returns \
        their paths and when they are removed. Pass the paths to the program that needs them. Do not read the key file.",
            "inputSchema": {
                "type": "object",
                "properties": {"item_id": {"type": "string", "maxLength": 64, "description": "Id from find_items."}},
                "required": ["item_id"],
                "additionalProperties": false,
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false},
        },
    ])
}

/// An optional text argument.
fn text<'a>(args: &'a Value, key: &str, max: usize) -> Result<Option<&'a str>, AgentError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= max => Ok(Some(s)),
        Some(_) => Err(AgentError::BadArguments),
    }
}

async fn call_tool(
    s: &Arc<Service>,
    name: &str,
    args: &Value,
) -> Option<Result<Value, AgentError>> {
    let known: &[&str] = match name {
        "status" | "ssh_identities" | "ssh_agent_info" => &[],
        "find_items" => &["query"],
        "web_login" => &["item_id", "url"],
        "tls_export" => &["item_id"],
        _ => return None,
    };
    let ok = match args {
        Value::Null => true,
        Value::Object(o) => o.keys().all(|k| known.contains(&k.as_str())),
        _ => false,
    };
    if !ok {
        return Some(Err(AgentError::BadArguments));
    }
    Some(match name {
        "status" => Ok(s.status()),
        "find_items" => match text(args, "query", 200) {
            Ok(q) => s.find_items(q.unwrap_or("")).await,
            Err(e) => Err(e),
        },
        "ssh_identities" => s.ssh_identities().await,
        "ssh_agent_info" => s.ssh_agent_info(),
        "tls_export" => match text(args, "item_id", 64) {
            Ok(Some(id)) => s.tls_export(id).await,
            _ => Err(AgentError::BadArguments),
        },
        _ => match (text(args, "item_id", 64), text(args, "url", 2000)) {
            (Ok(Some(id)), Ok(url)) => s.web_login(id, url).await,
            _ => Err(AgentError::BadArguments),
        },
    })
}

fn rpc_error(id: &Value, code: i64, message: &'static str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Answers one message; `None` for notifications and for answers.
///
/// The text of a request is never repeated in the answer. Scrubbing it would tell a caller whether a guess equals a
/// protected value, and not scrubbing it could leak one.
pub async fn handle(s: &Arc<Service>, line: &[u8]) -> Option<Value> {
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
                "instructions": INSTRUCTIONS,
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            let (body, failed) = match call_tool(s, name, args).await {
                None => return Some(rpc_error(&id, -32602, "unknown tool")),
                Some(Ok(v)) => (v, false),
                Some(Err(e)) => (json!({"error": e.code(), "message": e.to_string()}), true),
            };
            json!({
                "content": [{"type": "text", "text": body.to_string()}],
                "structuredContent": body,
                "isError": failed,
            })
        }
        _ => return Some(rpc_error(&id, -32601, "method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// Serves until the input ends. Requests run side by side; a sign-in that is still running when the input ends is
/// cancelled.
pub async fn serve<R, W>(service: Arc<Service>, mut input: R, mut output: W)
where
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
    // Short calls get to answer; a sign-in is stopped, and `Service::stop` waits until it has cleaned up.
    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        while running.join_next().await.is_some() {}
    })
    .await;
    running.shutdown().await;
    drop(tx);
    let _ = writer.await;
    service.lock();
}
