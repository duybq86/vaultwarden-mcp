# Vaultusher

An MCP server, written in Rust, that lets AI agents use credentials stored in Vaultwarden without reading them.

> **Status: early design. There is nothing to install yet. Do not use it with real credentials.**

The agent asks to sign in to a vault item. Vaultusher checks that the page belongs to that item, fills in the credentials itself, and hands back a signed-in browser.

## Planned

- Web sign-in with a password and one-time code
- Web sign-in with passkeys stored in the vault
- SSH keys, used through an SSH agent
- TLS certificates and keys, written to restricted files
- Runs as a desktop app, a Docker container, or a Kubernetes workload

## Limits

Vaultusher aims to keep secrets out of an agent's context, transcripts and logs. It cannot protect them from a hostile process running as the same operating system user.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

Vaultusher is not affiliated with Bitwarden, Inc. or the Vaultwarden project.
