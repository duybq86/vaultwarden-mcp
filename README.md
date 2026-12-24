# Vaultwarden MCP

An MCP server, written in Rust, that lets AI agents sign in with credentials stored in Vaultwarden without putting them into the agent's context.

> [!WARNING]
> **This is an experimental version. Do not use it with real accounts that matter to you.** It was tested with made-up data only
> and had no security audit.

The agent asks to sign in to a vault item. Vaultwarden MCP checks that the page belongs to that item, fills in the credentials itself, and hands back a signed-in browser.

## What works

- MCP server with three tools, `status`, `find_items`, `web_login`: over stdio, or over HTTP with a token (`vaultwarden-mcp daemon`), which also locks the vault when it is idle
- Container image, Docker Compose file and Kubernetes example. There, each of the two browsers has a network of its own with a filtering proxy as the only way out: the sign-in gets to the hosts of the item (and before the secret goes in, to those the rule lists), the agent's browser to public addresses other than the vault
- Web sign-in with a password and one-time code, in a separate browser that opens no port and is not offered to the agent; only session cookies are then handed to the agent's browser, in a private window that closes when Vaultwarden MCP stops
- Web sign-in with a passkey stored in the item, for items whose rule says `passkey_login`; the private key stays in the separate browser and is removed after its use
- Everything is denied until you add a rule for an item
- From the moment a secret is filled in, Vaultwarden MCP stops the requests it sees in the separate browser that go to other origins than those stored in the item. This lowers the risk but is **not a network boundary**: some ways out are known to be open (see Limits). The network filter of the container covers those, except for what goes to the site itself

Linux only so far. Tested with Vaultwarden 1.38.0 and Chrome 159.

## Planned

- SSH keys, used through an SSH agent
- TLS certificates and keys, written to restricted files

## Try it

1. Build: `cargo build --release`
2. Copy `config.example.toml`, fill it in, run `chmod 600` on it, and check it: `vaultwarden-mcp check --config <file>`
3. Start the browser the agent will use: `google-chrome --remote-debugging-port=9222 --user-data-dir=<separate directory>`
4. Register the MCP server, for example: `claude mcp add vaultwarden-mcp -- vaultwarden-mcp serve --config <file>`
5. Connect the agent's browser tool to the same browser, for example Playwright MCP with `--cdp-endpoint http://127.0.0.1:9222`

## Docker and Kubernetes

[deploy/compose.yaml](deploy/compose.yaml) runs Vaultwarden MCP and a browser for one agent. It says which files it needs; in short:

1. `docker build -t vaultwarden-mcp .` The image has Google Chrome in it, which you may use but not hand on, so do not publish it. Rebuild it often for security updates
2. In `deploy/`: `.env` with `VAULT_HOST=` and the host name of the vault, `config.toml` (from `config.example.toml`), `master-password` and `token` (`openssl rand -hex 32`), each with `chmod 600`
3. `docker compose up -d` in `deploy/`
4. Put the agent on the network `agents` and give it the token only. MCP is at `http://vaultwarden-mcp:8787/mcp`, for example: `claude mcp add --transport http vaultwarden-mcp http://vaultwarden-mcp:8787/mcp --header "Authorization: Bearer <token>"`
5. The agent's browser is at `http://vaultwarden-mcp:8787`, with the same header, for example in Playwright: `chromium.connectOverCDP(url, { headers })`

[deploy/kubernetes/vaultwarden-mcp.yaml](deploy/kubernetes/vaultwarden-mcp.yaml) is the same as one pod. It was checked against the schemas but never run on a cluster.

Both need [deploy/seccomp.json](deploy/seccomp.json), which allows three more kernel calls than Docker does. [The design](docs/design.md#network-filter) explains why, and what it costs. HTTP is not encrypted: put a TLS proxy in front if it leaves the machine or a network you trust, and set `url` in `[daemon]` to its `https://` address. Otherwise the answers lead clients back to HTTP, and they send the token there. The proxy has to pass the `Host` header on.

Private, loopback and link-local addresses are refused to both browsers. A site on such an address has to be listed: `internal` in the rule, and `--internal` for the agent's browser.

## Limits

Vaultwarden MCP aims to keep secrets out of an agent's context, transcripts and logs. It lowers the risk; it is not a wall:

- **Same user:** any process of the same operating system user can get at the secrets, and so can an agent with an unrestricted shell. Running it as another user (`vaultwarden-mcp daemon`), in the container or on another machine takes these ways away. It is still no proof against bugs in Chrome, the kernel or Vaultwarden MCP itself, and an agent with rights over the container (Docker, `kubectl exec`) is not kept out.
- **The site:** the site and every script on its login page see the password. They can send it out in ways Vaultwarden MCP does not see (WebTransport, WebRTC over TCP, name lookups, and maybe others we do not know), or put a changed copy of it into a cookie or a page the agent then sees.
- **Passkeys:** only P-256 keys without a use counter, which is what Bitwarden clients create today. The site has to show a passkey button, ask for the user name first, or ask by itself when the page loads. Two limits to know: [frames that the page fills itself](docs/design.md#steps-of-a-passkey-sign-in) can ask for the passkey too, and [the number of signatures has no hard limit](docs/design.md#limits-of-passkeys).
- **The session:** an agent can do everything the signed-in account can do.

Before you use it:

- Use a separate vault account that sees only the items agents need, and site accounts with few rights
- Add rules only for sites whose login page you trust, scripts included
- Give the agent a browser with its own profile, not your daily one: other programs on the machine can connect to its port and take the sessions

What holds against a hostile page has to be outside the browser. The container has such a filter (`confine_network`). It judges host, port and address, not content: a script can still send what it reads to the site itself. **On the desktop the filter is off by default**, and some systems do not allow it.

The idle lock wipes the vault key, the tokens of the vault session and the items from the memory of Vaultwarden MCP. The master password file stays, and the next call unlocks again. Sessions in the agent's browser are not ended.

The full threat model is in [docs/design.md](docs/design.md).

## Tests

- `cargo test --workspace`
- `scripts/e2e.sh` runs the browser tests; it needs Docker and Chrome or Chromium
- `scripts/container.sh` builds the image and tests the Compose file; it needs Docker with Compose

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

The vault client and the output scrubber come from [vaultwarden-mcp-broker](https://github.com/jonasasx/vaultwarden-mcp-broker); see [NOTICE](NOTICE).

Vaultwarden MCP is an independent project. It does not belong to Vaultwarden or Bitwarden, and is neither sponsored nor endorsed by them.
