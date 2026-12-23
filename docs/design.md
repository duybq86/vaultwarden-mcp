# Vaultusher design

Status: phase 1 works and is tested with fake data. No security audit has been done.

Vaultusher lets an AI agent (Claude Code, Codex, Orca and others) use credentials from a Vaultwarden vault without
putting their values into the agent's context. The main case is signing in to web sites, so that the agent does not have
to wait for a person.

## 1. Decisions

| Topic | Decision |
|---|---|
| Interface | MCP first (stdio now, HTTP later), then an HTTP API, then a command line |
| Vault access | Own Rust client, no `bw` program, read only |
| Default policy | Everything denied; each item needs a rule in a file the agent cannot change through MCP |
| Page binding | Exact origin of a URI stored in the item; the policy can narrow it, never widen it |
| Browser | **Isolated** by default: sign in inside a private browser, then hand over the session |
| Revealing values | No tool returns a value, and there is no switch to turn that on |

## 2. Threat model

### What is protected

Passwords, one-time codes, TOTP seeds, private keys and the master password must not reach the agent's context, its
transcript, MCP results, error texts or logs.

### Who we defend against

| Case | Isolated mode | Shared mode |
|---|---|---|
| The agent reads a value by accident (page snapshot, request list) | Protected | **Not protected** |
| A web page tells the agent to sign in somewhere else (prompt injection) | Protected by origin binding | Protected by origin binding |
| An injected agent uses its browser tools to steal the password | Protected | **Not protected** |
| An injected agent misuses the signed-in session | **Not protected** | **Not protected** |
| A look-alike site | Protected | Protected |
| The real site is compromised, or has script injection on its login page | **Not protected** | **Not protected** |
| A hostile process of the same operating system user | **Not protected** | **Not protected** |

### Limits, stated plainly

1. **Same user, no wall.** An agent with a shell that runs as the same user as Vaultusher can read the master password
   file, run the password command, start its own copy, change the configuration, or attach to the private browser.
   Vaultusher turns off core dumps and, on Linux, memory reading of its own process, but that only raises the effort. A
   real boundary needs another user, a container, or another machine (section 7).
2. **The session is the prize.** After a sign-in the agent holds session cookies and can do what the account can do,
   including changing the password on sites that do not ask for the old one. Give agents accounts with few rights.
3. **The site gets the password.** Any script on the login page can read it. Origin binding proves the address, not that
   the page is honest.
4. **The vault server is trusted for integrity.** Bitwarden fields are encrypted one by one, and the format does not tie a
   URI to a password. A hostile server that knows which ciphertext is which could swap fields under the same key.
5. **Shared items.** Anyone who can edit an organization item can add a URI and so widen the binding. Use `origins` in the
   rule for such items.
6. **Memory.** Keys and values sit in buffers that are wiped, but copies made by the TLS, JSON and WebSocket libraries and
   by the browser are not.
7. **Scrubbing is the second line.** Results are built from fixed texts and metadata. The scrubber catches mistakes in
   about 40 encodings; it cannot catch every transformation, and it ignores values shorter than four bytes.
8. **Kill -9.** The private browser ends when its pipes close, but its temporary profile (mode 0700) stays on disk.

The most useful measure is outside this program: **a separate Vaultwarden account for agents** that sees only the items
agents need, through an organization collection with read-only access.

## 3. What is reused

Licenses were read in the repositories on 2026-12-23.

| Project | License | Taken | Why |
|---|---|---|---|
| jonasasx/VaultwardenMCPBroker | MIT OR Apache-2.0 | Crate `vwclient` (login, KDF, sync, decryption, TOTP, test kit) and the scrubber, as code | Small, no unsafe code, good tests. Its own tests pass here, and its live tests pass against Vaultwarden 1.38.0 |
| same | same | Not taken: daemon, approval window, placeholders, `exec`, MCP wrapping | Built around Windows and around HTTP requests, not browser sign-in. Placeholders for `exec` give an agent many ways to print a value |
| doy/rbw | MIT | Nothing yet; its SSH agent is the model for phase 3 | Uses `ssh-agent-lib`, which we can use directly |
| icoretech/warden-mcp | MIT | Ideas: tests against a real Vaultwarden container, layout of the threat model | TypeScript around `bw`; can reveal values |
| metodex-tech/vaultwarden-mcp | MIT | Ideas: deny by default, `max_uses`, `expires` | TypeScript around `bw` |
| bitwarden/agent-access | Apache-2.0 | Nothing | Early preview. It hands a credential to the remote side, which is what we avoid. Worth another look as a source for single items |
| bitwarden/clients, vaultwarden | GPL / AGPL | No code; read to learn data formats | License |

Written new: page binding, policy, DevTools client, private browser and hand-over, sign-in logic, MCP server, passkey
conversion.

Two parts are small on purpose instead of using a library. The DevTools client (`cdp.rs`) carries passwords, and general
libraries log or keep messages. The MCP layer (`mcp.rs`) needs four methods, and one exit for all output is easier to
check. The official Rust MCP SDK should be considered again for HTTP in phase 2.

## 4. MCP tools

| Tool | Phase | Returns |
|---|---|---|
| `status` | 1 | Version, locked or not, browser mode and endpoint, number of rules |
| `find_items(query?)` | 1 | Id, name, origins, which sign-in methods exist. Only items with a rule |
| `web_login(item_id, url?)` | 1 | `signed_in`, tab id, address without query, browser endpoint |
| `web_login` with passkeys | 2 | The same |
| `ssh_identities`, `ssh_agent_info` | 3 | Public keys and the socket path |
| `tls_export(item_id)` | 3 | Paths of the written files, never their content |

Rules for every tool:

- Errors are a fixed code and a fixed sentence. No server text, page text or argument is repeated.
- **Arguments are never echoed.** Scrubbing an echoed argument would tell the caller whether a guess equals a secret.
- An item without a rule gives the same answer as an item that does not exist.
- User names are not returned, but they are not treated as secret: the agent can see them on the page.

## 5. Policy

One TOML file, read at start (`config.example.toml`). It refuses unknown fields, so a misspelt rule is an error and not a
silent gap. A rule names one item id, its actions, and optionally `origins`, `expires` and `max_uses` (default 20 per run).
A restart resets the count, so `max_uses` limits runaway loops and is not a hard quota.

Page binding (`origin.rs`):

- A URI allows its own scheme, host and port. Bitwarden's default, the whole base domain, is **not** followed: on
  `example.com` it would also cover every user-controlled subdomain.
- "Starts with" and "exact" are honoured. "Regular expression" and "never" allow nothing.
- Plain `http` works on loopback only, unless the rule sets `allow_http`.
- If the site signs in on another host, add that host to the item as a URI.

The address is checked before opening the page, on every look at the page, and once more **inside the page in the same
script turn that writes the value**, so a navigation cannot slip in between. The script runs in an isolated world, where
page scripts cannot replace the built-ins it uses. It also refuses a form that posts to a foreign origin, a form with
`method=get`, pages with several password fields, and frames.

## 6. Web sign-in

The sign-in looks at the page, takes one step, and looks again. It handles user name and password together or one after the
other, a one-time code on the same or the next page, and pages without a `<form>`. The password and the code are each sent
**at most once** per call, to avoid locking accounts.

Success means: the values were sent, and for 1.2 seconds the page shows no login field. That is a heuristic. A site that
shows an error page without a form would be reported as signed in, so the agent should check the page.

### Shared mode and why it is not the default

Vaultusher and the agent use the same browser over the DevTools protocol, for example with Playwright MCP
(`--cdp-endpoint`). We tested what Playwright MCP 0.0.88 sees when another client fills in a password:

| Playwright MCP tool | Sees the password |
|---|---|
| `browser_snapshot` while the field is filled in | **Yes**, in plain text |
| `browser_evaluate` on the field | **Yes** |
| `browser_network_requests` (list) | No |
| `browser_network_request`, part `request-body`, **after** the sign-in | **Yes** |

Clearing the field afterwards does not help with the last row. Vaultusher cannot filter the output of another MCP server.
An injected agent can go further: record keys with an init script, or answer requests itself and show a fake page at the
right address. Shared mode is therefore only for cases where the hand-over fails and the owner accepts the risk.

### Isolated mode (default)

1. Vaultusher starts its own browser with an empty temporary profile, controlled through two pipes
   (`--remote-debugging-pipe`). There is no port that another program could connect to.
2. The sign-in happens there.
3. The cookies of the item's hosts, and local and session storage of the final origin, are copied into a new tab of the
   agent's browser. Entries that contain the password or the code are left out.
4. The private browser is killed and its profile removed.

Known weak points: sites that tie a session to the device (device-bound session credentials, strict fingerprinting), sites
that keep the session in IndexedDB, and bot detection against headless browsers (`headless = false` can help). The private
browser uses the user agent text of the agent's browser. Windows needs another way to pass the pipes and is not supported
yet.

### Setting up the agent's browser

Start it with `--remote-debugging-port=9222 --user-data-dir=<separate directory>`; Chrome ignores the port for the default
profile. On Linux without an unlocked desktop keyring, add `--password-store=basic`, or cookie access can hang. The endpoint
comes from the configuration and never from the agent: a browser chosen by the caller would receive the session.

## 7. Ways to run, unlock, and where the key lives

| | Desktop, stdio | Daemon (phase 2) | Container or Kubernetes (phase 2) |
|---|---|---|---|
| Transport | Child process of the agent | Unix socket or loopback HTTP, with a small stdio bridge | HTTP |
| Caller check | None needed | Socket owner; token for HTTP | **Required**: bearer token at least, mTLS or OIDC in front. No token, no start |
| Listens on | Nothing | Loopback | Loopback by default; another address needs an explicit setting |
| Master password from | Command (OS keyring) or private file | Prompt at start, OS keyring, or systemd credential | Mounted secret file |
| Unlocked key | Memory of the process | Memory; locked after idle time | Memory of the pod |
| Separation from the agent | None (same user) | Good when run as another user | Good: other container, no shared volume or process namespace |
| Browser | Local | Local | Browser container in the same pod, reached over loopback |

Notes:

- Secrets are not accepted in environment variables or arguments: both are visible to other processes and end up in MCP
  client configuration files. World-readable secret files are refused. In Kubernetes set `defaultMode: 0440` with `fsGroup`.
- An account with two-factor login needs its personal API key (`client_id`, `client_secret_*`).
- A refused master password is not tried again until restart.
- HTTP mode must also check the `Origin` and `Host` headers against DNS rebinding, and keep `max_uses` per caller.
- For the desktop, the recommended target is the daemon under its own user. Stdio is the quick start.

## 8. Passkeys

Question: can a passkey stored by Bitwarden clients be used through the virtual authenticator of the DevTools protocol?

**Result: yes**, for the stored format as we understand it. `crates/vaultusher/tests/passkey.rs` stores a passkey in an
item, reads it back through the client, passes it to `WebAuthn.addCredential`, and signs in to a page whose server checks
challenge, origin, relying party, flags and signature. Chrome 159, Vaultwarden 1.38.0.

| Case | Result |
|---|---|
| Discoverable, UUID credential id, empty `allowCredentials` | Signed in |
| Not discoverable, `b64.` credential id, listed in `allowCredentials` | Signed in |
| Control: the site knows another public key | Refused, bad signature |
| Another DevTools client of the same browser calls `WebAuthn.getCredentials` | **Gets the private key** |

What it means:

- The conversion is simple: `keyValue` is a base64url PKCS#8 key, `credentialId` is a UUID or `b64.` text.
- Passkey sign-in must run in **isolated mode only**. In a shared browser the agent could take the private key.
- Not tested: a passkey created by a real Bitwarden client. The test builds the item itself, from the published client
  source. This has to be checked before phase 2 ships.
- Only ECDSA P-256 works. Newer clients also know ML-DSA keys; those are refused.
- Keys with a counter above zero need the new counter written back, which a read-only client cannot do. Bitwarden creates
  passkeys with counter 0.
- Playwright 1.61 and later offers `context.credentials` for the same purpose. We do not need it: the protocol calls are
  enough and avoid a Node.js dependency.

## 9. SSH keys (phase 3)

An SSH agent on a Unix socket (mode 0600) offers only keys that have a rule. The private key stays in the process; the
agent program gets signatures. Plan: `ssh-agent-lib`, a use count, an audit line for each signature, and support for the
OpenSSH `session-bind` extension to limit a key to known hosts. Limit: whoever can reach the socket can sign with the key
while it is offered.

## 10. TLS certificates (phase 3)

Certificate and key are written to files because servers and tools expect files. Files are created with mode 0600 in a
directory named in the rule, never at a path chosen by the agent, without following symbolic links, and replaced
atomically. Where possible the directory is on `tmpfs`. The tool returns paths only. Limit: an agent with a shell and the
same user can read the file, so the target directory should belong to the service user. Keys stored as attachments need
attachment support in the client.

## 11. Logs

One JSON line per event on standard error: time, item id, result code. Page addresses, queries and arguments are not
logged. Logs of dependencies are not connected, and a panic reports its place without its message.

## 12. Tests

`cargo test --workspace` needs neither browser nor Docker. `scripts/e2e.sh` runs the real program with real Chrome, a fake
site, a fake attacker site and a throwaway Vaultwarden 1.38.0 container on loopback.

The end-to-end tests check that:

- sign-in works in both modes, also step by step without a form, and the agent's own browser is signed in afterwards;
- the password, the TOTP seed, codes and the master password appear nowhere in MCP output or logs, in any encoding the
  scrubber knows. This was confirmed by planting a leak, which the tests caught;
- copies of the password that a careless site puts into its address and cookies do not reach the agent's browser;
- a foreign origin, a redirect to one, a form that posts to one, and `method=get` are refused, and the attacker's server
  receives nothing;
- a refused password is sent once, uses are counted, and a client that hangs up leaves no browser and no profile behind.

The leak check uses the same encoder list as the scrubber, so an encoding unknown to both would be missed.

## 13. Phases

1. **Done:** workspace, stdio server, vault client, policy, sign-in with password and TOTP in both modes, tests, passkey
   experiment.
2. Passkey sign-in in isolated mode; daemon; HTTP with required authentication; container image; idle lock; CI with
   dependency and license checks; codes split over several boxes; login forms in frames.
3. SSH agent; TLS files; attachments; approval by a person for chosen items.
4. HTTP API and command line; Windows and macOS builds; outside security review before a stable release.
