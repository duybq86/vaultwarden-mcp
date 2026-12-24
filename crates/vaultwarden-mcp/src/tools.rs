//! The tools of the server, and what only `vaultwarden-mcp connect` asks for.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::error::AgentError;
use crate::mcp::{Tools, login_args, only, shared_tools, text};
use crate::service::Service;
use crate::session::{DROP, KEEP, LOGIN};

impl Tools for Service {
    const INSTRUCTIONS: &'static str = "Uses credentials from the user's vault for you. You never see a password, a code or a key \
and must not ask the user for one. Call find_items: \"action\" says what an item is for. web_login and passkey_login: call \
web_login with the id. ssh_sign: call ssh_agent_info and use the socket with ssh or git. tls_export: call tls_export; never read or \
print the key file, only pass its path on. After web_login, continue in the \
tab that it opened, in the browser that session_in names (devtools: at browser_endpoint; orca: with the orca command and page_id); other \
tabs do not share its session. When a call fails, report the error code to the user; do \
not try to work around a refusal.";

    fn list() -> Value {
        let more = [
            json!({
                "name": "ssh_identities",
                "title": "List SSH keys",
                "description": "Lists the public keys that the SSH agent offers. Private keys never leave the server.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
                "annotations": {"readOnlyHint": true, "openWorldHint": false},
            }),
            json!({
                "name": "ssh_agent_info",
                "title": "Socket of the SSH agent",
                "description": "Returns the path of the SSH agent's socket, for SSH_AUTH_SOCK. ssh and git can then sign in at the servers that \
            the operator listed for a key.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
                "annotations": {"readOnlyHint": true, "openWorldHint": false},
            }),
            json!({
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
            }),
        ];
        shared_tools().into_iter().chain(more).collect()
    }

    async fn call(self: &Arc<Self>, name: &str, args: &Value) -> Option<Result<Value, Value>> {
        let known: &[&str] = match name {
            "status" | "ssh_identities" | "ssh_agent_info" => &[],
            "find_items" => &["query"],
            "web_login" => &["item_id", "url"],
            "tls_export" => &["item_id"],
            _ => return None,
        };
        let run = async {
            if !only(args, known) {
                return Err(AgentError::BadArguments);
            }
            match name {
                "status" => Ok(self.status()),
                "find_items" => {
                    self.find_items(text(args, "query", 200)?.unwrap_or(""))
                        .await
                }
                "ssh_identities" => self.ssh_identities().await,
                "ssh_agent_info" => self.ssh_agent_info(),
                "tls_export" => {
                    let id = text(args, "item_id", 64)?;
                    self.tls_export(id.ok_or(AgentError::BadArguments)?).await
                }
                _ => {
                    let (id, url) = login_args(args)?;
                    self.web_login(id, url).await
                }
            }
        };
        Some(run.await.map_err(AgentError::body))
    }

    /// The hand-over of sessions. It is not a tool, so no agent can ask for it through its MCP client and get a session to see. Whoever has
    /// the token can ask for it with a program of his own.
    async fn other(self: &Arc<Self>, method: &str, params: &Value) -> Option<Value> {
        if !self.gives_sessions() || ![LOGIN, KEEP, DROP].contains(&method) {
            return None;
        }
        let run = async {
            if method == LOGIN {
                if !only(params, &["item_id", "url"]) {
                    return Err(AgentError::BadArguments);
                }
                let (id, url) = login_args(params)?;
                return self.login_for_connect(id, url).await;
            }
            let ticket = params["ticket"].as_str().ok_or(AgentError::BadArguments)?;
            self.settle(ticket, method == KEEP).await?;
            Ok(json!({}))
        };
        Some(run.await.unwrap_or_else(AgentError::body))
    }
}
