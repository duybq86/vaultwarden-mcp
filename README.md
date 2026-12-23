# Vaultusher

An MCP server, written in Rust, that lets AI agents use credentials stored in Vaultwarden without reading them.

> **Status: early development, not audited. Do not use it with real credentials yet.**

The agent asks to sign in to a vault item. Vaultusher checks that the page belongs to that item, fills in the credentials itself, and hands back a signed-in browser.

## What works

- MCP server over stdio with three tools: `status`, `find_items`, `web_login`
- Web sign-in with a password and one-time code, in a private browser the agent cannot reach; only the session cookies are then handed to the agent's browser, in a private window of their own
- Everything is denied until you add a rule for an item
- From the moment a secret is filled in, the private browser can only reach the addresses stored in the item

Linux only so far. Tested with Vaultwarden 1.38.0 and Chrome 159.

## Planned

- Web sign-in with passkeys stored in the vault
- SSH keys, used through an SSH agent
- TLS certificates and keys, written to restricted files
- HTTP mode with authentication, for Docker and Kubernetes

## Try it

1. Build: `cargo build --release`
2. Copy `config.example.toml`, fill it in, run `chmod 600` on it, and check it: `vaultusher check --config <file>`
3. Start the browser the agent will use: `google-chrome --remote-debugging-port=9222 --user-data-dir=<separate directory>`
4. Register the MCP server, for example: `claude mcp add vaultusher -- vaultusher serve --config <file>`
5. Connect the agent's browser tool to the same browser, for example Playwright MCP with `--cdp-endpoint http://127.0.0.1:9222`

## Limits

Vaultusher aims to keep secrets out of an agent's context, transcripts and logs. It cannot protect them from a hostile process running as the same operating system user, and it does not limit what an agent does with a signed-in session. Use a separate vault account that sees only the items agents need. The full threat model is in [docs/design.md](docs/design.md).

## Tests

- `cargo test --workspace`
- `scripts/e2e.sh` runs the browser tests; it needs Docker and Chrome or Chromium

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

The vault client and the output scrubber come from [vaultwarden-mcp-broker](https://github.com/jonasasx/vaultwarden-mcp-broker); see [NOTICE](NOTICE).

Vaultusher is not affiliated with Bitwarden, Inc. or the Vaultwarden project.
