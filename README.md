# Vaultwarden MCP

An MCP server, written in Rust, that lets AI agents sign in with credentials stored in Vaultwarden without putting them into the agent's context.

> [!WARNING]
> **This is an experimental version. Do not use it with real accounts that matter to you.** It was tested with made-up data only
> and had no security audit.

The agent names a site and one of the accounts that the vault has for it. Vaultwarden MCP checks that both belong together, fills in the credentials itself, and hands back a signed-in browser.

## What works

- MCP server with six tools, `status`, `find_items`, `web_login`, `ssh_identities`, `ssh_agent_info`, `tls_export`: over stdio, or over HTTP with a token (`vaultwarden-mcp daemon`), which also locks the vault when it is idle
- A small container image without a browser, for a server that agents reach over HTTPS, and a Kubernetes example that shares one host name with the vault
- A second image with Chrome, with a Docker Compose file and another Kubernetes example. There, a filtering proxy is the only way out for each of the two browsers. The sign-in gets to host and port of the item, and before the secret goes in also to the hosts the rule lists. The agent's browser gets to public addresses and to private ones you list, and never to an address that the name of the vault leads to
- Web sign-in with a password and one-time code, in a separate browser that opens no port and is not offered to the agent; only session cookies are then handed to the agent's browser, in a private window that closes when Vaultwarden MCP stops
- Web sign-in with a passkey stored in the item, for items whose rule says `passkey_login`; the private key stays in the separate browser and is removed after its use
- **Odoo 19 and 20 without a second browser:** with `site = "odoo"` in the rule, Vaultwarden MCP signs in over HTTP by itself (password, one-time code or passkey) and puts only the session cookie into the agent's browser. No script of the page runs near the password. The agent's browser is one with a DevTools port, or the one built into Orca
- SSH keys: `ssh` and `git` sign in through an SSH agent that never gives a key away. It signs only sign-ins at servers whose keys the rule lists, and logs each one
- TLS certificates: written to files that only the same user can read, for programs that need files. They are removed after an hour or when the program stops
- The agent finds accounts by the address of a site, and has to name both the site and the account to sign in. Nothing is chosen for it, and a site with a similar name does not count
- Everything is denied until you add a rule for an item, or open all items of the account for Odoo (`[all_items]`)
- From the moment a secret is filled in, Vaultwarden MCP stops the requests it sees in the separate browser that go to other origins than those stored in the item. This lowers the risk but is **not a network boundary**: some ways out are known to be open (see Limits). The network filter of the container closes the ones we know, but it cannot stop a page from sending data to the site itself

Linux only so far. Tested with Vaultwarden 1.38.0 and Chrome 159.

## Try it

1. Build: `cargo build --release`
2. Copy `config.example.toml`, fill it in, run `chmod 600` on it, and check it: `vaultwarden-mcp check --config <file>`
3. Start the browser the agent will use: `google-chrome --remote-debugging-port=9222 --user-data-dir=<separate directory>`
4. Register the MCP server, for example: `claude mcp add vaultwarden-mcp -- vaultwarden-mcp serve --config <file>`
5. Connect the agent's browser tool to the same browser, for example Playwright MCP with `--cdp-endpoint http://127.0.0.1:9222`

### Odoo, and the browser of Orca

```toml
[browser]
orca = "/home/you/.local/bin/orca"     # `command -v orca`. Leave it out to use cdp_endpoint

[[allow]]
item = "00000000-0000-4000-8000-000000000001"
actions = ["web_login"]                # or "passkey_login"
site = "odoo"
# internal = ["odoo.example.com=10.1.2.3"]    # a site on a private address has to be listed
# ca_file = "/etc/ssl/private-ca.pem"         # and its own authority, if it has one
```

- Nothing else is needed: no Chrome, and no `executable`. The item needs the address of the site, like `https://odoo.example.com`
- For Orca, register the MCP server over stdio, so that it runs in the workspace of the agent. The answer of `web_login` has the id of the tab, for `orca snapshot --page <id>`
- Every item gets a profile of its own in Orca, `vaultwarden-mcp <item id>`. **The session stays there until you sign out or delete the profile** (`orca tab profile list`, `orca tab profile delete --profile <id>`); with DevTools it ends with the MCP server
- A page that is not the login page of Odoo 19 or 20 gives `site_unsupported`, and no password is sent. So do captchas, a choice between databases, and the versions in between. The same error for the page of the one-time code comes after the site has taken the password; then no code is sent, and the session is ended
- To try it with a made-up Odoo: `scripts/odoo.sh keep` starts two and says how to sign in and how to remove them

[The design](docs/design.md#sign-in-over-http) says how it works and what is left open.

### All items of the account

Instead of a rule for each item, the agent can use every Odoo item that the account of Vaultwarden MCP sees. You then share and take away items in the web vault, and a change counts for sign-ins that begin a minute later, without a restart.

```toml
[all_items]
site = "odoo"
# internal = ["odoo.example.com=10.1.2.3"]    # as in a rule
```

- **Whoever has the token gets into every one of these accounts.** Whoever can edit an item there can change its address, and so where the password goes
- So give Vaultwarden MCP an account of its own that is in one collection only, made for it and read only for it. Its personal vault counts too: leave it empty. `find_items` shows all it can see
- A rule for an item comes first, also when it has expired. SSH keys and TLS certificates always need one
- A sign-in that is under way goes on with the item as it was when it began, and sends the old password to the old address only
- An item with a passkey is signed in with that, else with the password. Prefer passkeys: they cannot be sent to a wrong site
- Taking an item away does not end sessions that exist. Sign them out in Odoo

[The design](docs/design.md#all-items-of-the-account) has the details.

## SSH keys and TLS certificates

Both are off until you name a directory, `[share] directory`, for the socket and the files. It should be in memory, like `/run/user/1000/vaultwarden-mcp`, and is made if it is missing.

**SSH.** Store the key as an item of the type "SSH key" (Ed25519, or RSA from 2048 bits, without a passphrase). Add a rule with `actions = ["ssh_sign"]` and, in `host_keys`, the public keys of the servers it may be used at. The agent asks for `ssh_agent_info`, and then:

```sh
SSH_AUTH_SOCK=<path from ssh_agent_info> git clone git@git.example.com:team/project.git
```

It needs `ssh` from OpenSSH 8.9 or later. It does not sign commits or files, and agent forwarding does not work.

**TLS.** Store everything in the notes of a **secure note**, as PEM and in this order: certificate, intermediate certificates, private key (`cat fullchain.pem privkey.pem`). Custom fields and attachments are not read. Add a rule with `actions = ["tls_export"]`. The agent calls `tls_export` and gets two paths, for example for `curl --cert <certificate_file> --key <key_file>`.

In Docker, the agent needs the same directory and the same numeric user: [deploy/compose.share.yaml](deploy/compose.share.yaml). In Kubernetes this works only within one pod, and the example does not have it. [The design](docs/design.md#9-ssh-keys) has the reasons and the limits.

## Kubernetes, without a browser

[deploy/kubernetes](deploy/kubernetes) runs Vaultwarden MCP as an HTTP server at `https://vault.example.com/mcp`, the address of the vault itself, behind Traefik. The files say what to fill in.

- The image has no browser, no shell and about 60 MB. It needs no root, no capability, no writable file system and nothing on the nodes
- **Without a browser, `web_login` gives `no_browser`** to an agent that speaks to this server directly, and no password is sent. `status` and `find_items` work. To sign in, turn on `connect` and see the next section
- `https://vault.example.com/mcp` is open to whoever can reach the vault, and the token is all that protects it: keep it like a password. [The design](docs/design.md#an-address-shared-with-the-vault) says what was done for that

## A server elsewhere, the browser here

`vaultwarden-mcp connect` runs next to the agent's browser and asks a server without a browser to sign in. The server uses the password, the code or the passkey; **only the session comes here**, and `connect` puts it into the browser. Neither the token nor the session is in what `connect` tells the agent. An agent can still get at both by other ways: whoever controls the browser through DevTools can read its cookies, and a shell of the same user can read the token file. It works for rules with `site` and for `[all_items]`, on Linux and on Windows (x86_64).

On the server: `connect = true` under `[daemon]`, and no `[browser]` section. **Whoever has the token can then get the session of every item with `site` in its rule, and with `[all_items]` of every Odoo item the account sees**, with a program of their own if they want: the token is as good as those accounts.

The agent gets `connect` as an MCP server over stdio, and not the address of the server:

```json
{"mcpServers": {"vaultwarden-mcp": {"command": "/path/to/vaultwarden-mcp", "args": ["connect",
  "--server", "https://vault.example.com/mcp", "--token-file", "/home/you/.config/vaultwarden-mcp/token",
  "--site", "https://odoo.example.com", "--devtools", "http://127.0.0.1:9222"]}}}
```

`--site` names a site that `connect` may open, by scheme, host and port; give it once for each site. Other sites are not asked for, and a session for one is not opened and signed out again. So a server in wrong hands cannot lead your browser elsewhere, for example into your network. An `http` or internal address works only when it is named here as it is.

**Linux.** Build the program as above, or take it out of the image: `docker cp $(docker create <image>):/usr/local/bin/vaultwarden-mcp .` The token file needs `chmod 600`. With Orca, use `"--orca", "/absolute/path/to/orca"` instead of `--devtools`.

**Windows.** Each run of the workflow "CI" on `main` has `vaultwarden-mcp-connect-windows-x86_64` with the program, and its SHA-256 in the summary. In PowerShell:

```powershell
$d = "$env:LOCALAPPDATA\vaultwarden-mcp"; New-Item -ItemType Directory -Force $d | Out-Null
# put vaultwarden-mcp.exe there, and compare: Get-FileHash "$d\vaultwarden-mcp.exe"
New-Item -ItemType File -Force "$d\token" | Out-Null
icacls "$d\token" /reset; icacls "$d\token" /inheritance:r /grant:r "$(whoami):F"
$t = Read-Host 'Token' -AsSecureString
[IO.File]::WriteAllText("$d\token", [Net.NetworkCredential]::new('', $t).Password)
# a browser with a profile of its own; Edge works the same way
& "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 "--user-data-dir=$d\browser"
```

`connect` refuses a token file that others can read, and says how to mend it. The file has to be on a disk of the machine, not on a network share. **Use this only on a machine that nobody else uses**: every user of it can connect to port 9222 and take the sessions, or take the port before the browser does and be given them. Orca on Windows is not supported: that was never tried.

The server and `connect` have to speak the same version of the protocol between them, which changes less often than the program. If they do not, calls give `version_mismatch`: update the older one. With the same protocol an older `connect` works on. Only an error that it does not know yet, such as the codes of the vault [below](#when-the-vault-does-not-open), shows up there as `server_unavailable`; the log of the server has the code.

[The design](docs/design.md#sessions-for-a-browser-elsewhere) has the steps of the hand-over and what is left open.

## Docker and Kubernetes, with browsers

[deploy/compose.yaml](deploy/compose.yaml) runs Vaultwarden MCP and a browser for one agent. It says which files it needs; in short:

1. `docker build -t vaultwarden-mcp-chrome --target with-chrome .` The image has Google Chrome in it, which you may use but not hand on, so do not publish it. Rebuild it often for security updates
2. In `deploy/`: `.env` with `VAULT_HOST=` and the host name of the vault, `config.toml` (from `config.example.toml`), `master-password` and `token` (`openssl rand -hex 32`), each with `chmod 600`
3. `docker compose up -d` in `deploy/`
4. Put the agent on the network `agents` and give it the token only. MCP is at `http://vaultwarden-mcp:8787/mcp`, for example: `claude mcp add --transport http vaultwarden-mcp http://vaultwarden-mcp:8787/mcp --header "Authorization: Bearer <token>"`
5. The agent's browser is at `http://vaultwarden-mcp:8787`, with the same header, for example in Playwright: `chromium.connectOverCDP(url, { headers })`

[deploy/kubernetes-with-browsers.yaml](deploy/kubernetes-with-browsers.yaml) is the same as one pod, with TLS in front. It was checked against the schemas, and its TLS part runs in the container test, but the whole was never run on a cluster. [The checklist](docs/cluster-checklist.md) says what to try first, and in which order.

Both need [deploy/seccomp.json](deploy/seccomp.json), which allows three more kernel calls than Docker does, two of them only in part. [The design](docs/design.md#network-filter) explains why, and what it costs. The Compose file uses HTTP, which is not encrypted, on a network inside one machine. If it leaves the machine, put a TLS proxy in front, as the Kubernetes example does, and set `url` in `[daemon]` to its `https://` address. Otherwise the answers lead clients back to HTTP, and they send the token there. The proxy has to pass the `Host` header on.

Both proxies refuse private addresses. A site on one has to be listed with host, port (443 if none is given) and address: `internal` in the rule, and `--internal` for the agent's browser. Loopback, link-local and metadata addresses stay closed, and for the agent's browser every address of the vault. The one exception is a site that is itself `localhost` with `site = "odoo"`: `[all_items]` needs it in `internal`, and where it is listed only the addresses listed are used. So a site that shares its address with the vault, for example behind the same ingress, cannot be used in the agent's browser.

### If you tried it under its old name

It was called Vaultusher until December 2026, and nothing carries over by itself. Stop the old program, register the MCP server again as `vaultwarden-mcp`, and rename your files and paths. In `[daemon]`, `address = "host:port"` is now `url = "http://host:port"`. After a crash the old program may have left directories `/tmp/vaultusher-*`; the new one does not know their marker and leaves them alone, so delete them once the old one is stopped. In Vaultwarden the program shows up as a new device, and you can remove the old one.

## When the vault does not open

The call gives one of these codes, and the log of Vaultwarden MCP has a line with it, `{"data":{"result":"<code>"},"event":"vault",...}`:

| Code | What it means | What to do |
|---|---|---|
| `vault_login_refused` | The server did not accept the email address with the master password or the API key, or the account is disabled | Correct them |
| `vault_client_too_old` | The server wants a newer client for this account | Update Vaultwarden MCP |
| `vault_two_step` | The server asks for a code or for the confirmation of a new device | Put the personal API key of the account into `client_id` and `client_secret_file` |
| `vault_format_unsupported` | The account uses an encryption that this version does not know | Look for a newer version of Vaultwarden MCP |
| `vault_keys_refused` | The keys of the account do not fit together or have a wrong signature. Nothing was opened with them | Find out who changed them: the account itself, or the server |
| `unlock_failed` | The master password or the API key could not be read, or the server announces a weak key derivation | Check the files and commands in the configuration, and the settings of the account |
| `vault_unavailable` | The server did not answer, or not in a usable way: also when a proxy refused the sign-in, or the server with a text that is not known | Nothing, if it passes: it is tried again. If it stays, look at the server and what is in front of it |
| `bad_vault_data` | A stored value could not be decrypted | Save the item again in the web vault |

The first six stay until Vaultwarden MCP is restarted: it does not sign in again, so that the server does not lock the account. After the other two it leaves the server alone for 5 seconds, then for twice as long after each further failure, up to 5 minutes. Calls in between get the same code at once.

Accounts of both versions of Bitwarden's encryption work, also those that the web vault of Vaultwarden 1.38.0 makes. An item that cannot be read is missing in `find_items`. With `[all_items]` the log then says how many such items the account has (`unreadable_items`). With `[[allow]]` rules only, the log says nothing about them.

## Limits

Vaultwarden MCP aims to keep secrets out of an agent's context, transcripts and logs. It lowers the risk; it is not a wall:

- **Same user:** any process of the same operating system user can get at the secrets, and so can an agent with an unrestricted shell. Running it as another user (`vaultwarden-mcp daemon`), in the container or on another machine takes these ways away. It is still no proof against bugs in Chrome, the kernel or Vaultwarden MCP itself, and an agent with rights over the container (Docker, `kubectl exec`) is not kept out.
- **The site:** the site sees the password, and in the private browser so does every script on its login page (not with `site` in the rule). They can send it out in ways Vaultwarden MCP does not see (WebTransport, WebRTC over TCP, name lookups, and maybe others we do not know), or put a changed copy of it into a cookie or a page the agent then sees.
- **Passkeys:** only P-256 keys without a use counter, which is what Bitwarden clients create today. The site has to show a passkey button, ask for the user name first, or ask by itself when the page loads. Two limits to know: [frames that the page fills itself](docs/design.md#steps-of-a-passkey-sign-in) can ask for the passkey too, and [the number of signatures has no hard limit](docs/design.md#limits-of-passkeys).
- **SSH:** whoever can open the socket can sign in at the listed servers while Vaultwarden MCP runs, as any account there that accepts the key. Use a key made for the agent, and limit it on the server.
- **TLS files:** whoever can read an exported key file has the key, for good. An agent with a shell and the same user can. Use only certificates made for the agent, with a short life. After `kill -9` the files stay until the next start with the same `[share]` directory; if you remove or change that setting, remove the old directory yourself.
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
- `scripts/e2e.sh` runs the tests with a browser, `sshd`, `git` and `curl`, one of them with accounts that Chrome makes in the web vault of a real server; it needs these, Docker, and Chrome or Chromium
- `scripts/odoo.sh` signs in at real Odoo 19 and 20 servers in Docker (about 7 GB of images)
- `scripts/kubernetes.sh` tries the image without a browser and its manifests with a real Kubernetes API server, Traefik and Vaultwarden in Docker
- `scripts/container.sh` builds the image with Chrome and tests the Compose file; it needs Docker with Compose

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

The vault client and the output scrubber come from [vaultwarden-mcp-broker](https://github.com/jonasasx/vaultwarden-mcp-broker); see [NOTICE](NOTICE).

Vaultwarden MCP is an independent project. It does not belong to Vaultwarden or Bitwarden, and is neither sponsored nor endorsed by them.
