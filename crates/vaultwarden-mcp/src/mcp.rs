//! The messages of MCP, and its transport over stdio: newline-delimited JSON-RPC 2.0. Only what a server with tools needs.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use url::Url;

use crate::address::origin_of;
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
            "description": "Lists the vault items you may use: id, name, user name, addresses, and which sign-in methods exist. Never \
        returns a password, code or key. To sign in to a web site, give its address in `url`: then only the accounts for exactly that site are listed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "maxLength": 2000,
                        "description": "Any page of a web site. Lists only the accounts for its scheme, host and port."},
                    "query": {"type": "string", "maxLength": 200,
                        "description": "Part of the name, address or user name."},
                    "offset": {"type": "integer", "minimum": 0,
                        "description": "For the next page: next_offset of the answer before."},
                },
                "additionalProperties": false,
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
        }),
        json!({
            "name": "web_login",
            "title": "Sign in to a web site",
            "description": "Signs in to a web site with an account from the vault, with its password and one-time code or with its passkey, \
        and leaves the signed-in tab open in the browser. Needs both the site (`url`) and the account (`item_id`, or `username` when only one \
        account of the site has it); without the account it only lists the accounts of the site. When there is more than one and the user did not say which, \
        ask the user. Works only on the addresses stored in the item.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "maxLength": 2000,
                        "description": "Any page of the site to sign in to. It must be on the scheme, host and port of an address of the item."},
                    "item_id": {"type": "string", "maxLength": 64, "description": "The account: id from find_items."},
                    "username": {"type": "string", "maxLength": 500,
                        "description": "The account by its exact user name, instead of item_id."},
                },
                "required": ["url"],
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

/// What an agent wants to sign in to. Text that is empty counts as missing.
#[derive(Debug, Clone, Default)]
pub struct Wanted {
    /// A page of the site.
    pub url: Option<Url>,
    pub item_id: Option<String>,
    pub username: Option<String>,
}

impl Wanted {
    pub(crate) const ARGUMENTS: [&'static str; 3] = ["url", "item_id", "username"];

    /// Reads the arguments of `web_login`.
    pub(crate) fn read(args: &Value) -> Result<Self, AgentError> {
        let get = |key, max| Ok(text(args, key, max)?.filter(|s| !s.is_empty()));
        Ok(Wanted {
            url: site_page(args)?,
            item_id: get("item_id", 64)?.map(str::to_owned),
            username: get("username", 500)?.map(str::to_owned),
        })
    }
}

/// The argument `url`: a page of a web site.
fn site_page(args: &Value) -> Result<Option<Url>, AgentError> {
    let Some(s) = text(args, "url", 2000)?.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let u = Url::parse(s).ok().filter(|u| origin_of(u).is_some());
    u.map(Some).ok_or(AgentError::BadArguments)
}

/// The arguments of `find_items`.
#[derive(Debug, Clone, Default)]
pub struct Search {
    pub query: String,
    /// Only the accounts for the site of this page.
    pub url: Option<Url>,
    pub offset: usize,
}

impl Search {
    pub(crate) const ARGUMENTS: [&'static str; 3] = ["query", "url", "offset"];

    pub(crate) fn read(args: &Value) -> Result<Self, AgentError> {
        let bad = AgentError::BadArguments;
        let offset = match args.get("offset") {
            None | Some(Value::Null) => 0,
            Some(n) => (n.as_u64().and_then(|n| n.try_into().ok())).ok_or(bad)?,
        };
        Ok(Search {
            query: text(args, "query", 200)?.unwrap_or("").to_owned(),
            url: site_page(args)?,
            offset,
        })
    }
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
