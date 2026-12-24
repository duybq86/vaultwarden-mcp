# Vaultwarden MCP design

Status: sign-in with password, one-time code and passkey, through a private browser or (Odoo) over HTTP, the SSH agent and the TLS export work and are tested with fake data, over
stdio, HTTP and in a container.
No security audit has been done.

Vaultwarden MCP lets an AI agent (Claude Code, Codex, Orca and others) use credentials from a Vaultwarden vault without
putting their values into the agent's context. The main case is signing in to web sites, so that the agent does not have
to wait for a person.

## 1. Decisions

| Topic | Decision |
|---|---|
| Interface | MCP first (stdio and HTTP), then an HTTP API, then a command line |
| Vault access | Own Rust client, no `bw` program, read only |
| Default policy | Everything denied; each item needs a rule in a file the agent cannot change through MCP |
| Page binding | Exact origin of a URI stored in the item; the policy can narrow it, never widen it |
| Sign-in | Outside the agent's browser; then only the session is handed over. A rule that names a kind of site (`site`) signs in over HTTP, in this process; other rules use a private browser, which is to go away once HTTP covers enough sites |
| Options | Few. A choice that weakens the protection is left out, not offered with a warning |
| Revealing values | No tool returns a value, and there is no switch to turn that on |

## 2. Threat model

### What is protected

Passwords, one-time codes, TOTP seeds, private keys and the master password must not reach the agent's context, its
transcript, MCP results, error texts or logs.

### Who we defend against

| Case | Protected |
|---|---|
| The agent reads a value by accident (page snapshot, request list) | Yes |
| A web page tells the agent to sign in somewhere else (prompt injection) | Yes, by page binding |
| An injected agent uses its browser tools to steal the password | Yes, if it has no shell of the same user (limit 1) |
| A look-alike site | Yes |
| The login form or a redirect of the real site sends the password to another host | Yes, by the network gate |
| Third-party scripts on the login page copy the input to another host | In part: the requests the network gate sees, WebSockets and WebRTC over UDP are blocked; WebTransport, WebRTC over TCP and its name lookups are not, and there may be other ways (section 6). With the network filter: yes, except to the site itself (section 7) |
| An injected agent misuses the signed-in session | **No** |
| The real site is compromised, or puts the secret into its own pages or cookies | **No** |
| A hostile process of the same operating system user | **No** |

With `site` in the rule (section 6, sign-in over HTTP) no script of the site runs near the password, so the row about third-party
scripts does not apply: the password goes into one request to one fixed address of the item, and nowhere else.

### Limits, stated plainly

1. **Same user, no wall.** An agent with a shell that runs as the same user as Vaultwarden MCP can read the master password
   file, run the password command, start its own copy, change the configuration, or attach a debugger to the private
   browser.
   Vaultwarden MCP turns off core dumps and, on Linux, memory reading of its own process, but that only raises the effort. A
   stronger separation needs another user, a container, or another machine (section 7, with what each leaves open).
2. **The session is the prize.** After a sign-in the agent holds session cookies and can do what the account can do,
   including changing the password on sites that do not ask for the old one. Give agents accounts with few rights.
3. **The site gets the password.** Any script on the login page can read it, and the site can send it back. A copy in an
   unknown form inside a session cookie, or on a page the agent opens later, cannot be recognised. Vaultwarden MCP therefore
   hands over as little as possible: cookies, and nothing else (section 6).
4. **The vault server is trusted for integrity.** Bitwarden fields are encrypted one by one, and the format does not tie a
   URI to a password. A hostile server that knows which ciphertext is which could swap fields under the same key.
5. **Shared items.** Anyone who can edit an organization item can add a URI and so widen the binding. Use `origins` in the
   rule for such items.
6. **Memory.** Every heap buffer is overwritten when it is freed, and the secrets of a sign-in are freed when it ends.
   Not covered: stack and registers, the memory of the browser until it is killed, and swap. The vault key stays in memory
   while the vault is open.
7. **Scrubbing is the second line.** Results are built from fixed texts and metadata. The scrubber catches mistakes in
   about 40 encodings plus any percent encoding; it cannot catch every change, and it ignores values under four bytes.
8. **Sign-in over HTTP parses answers of the site in this process,** which also holds the vault key. The parsers are small or widely
   used, are memory safe, run no script and have limits for size and time. But there is no sandbox around them, as Chrome has one.
9. **Orca.** A session that is put into Orca's browser is stored there, in a profile on disk, and outlives Vaultwarden MCP. Only signing
   out or deleting the profile ends it.
10. **Kill -9.** The private browser ends when its pipes close, and the agent's browser removes the handed-over sessions.
   The directory of the private browser stays until the next `serve` or sign-in removes it. It holds no cookies or storage of the site, because the sign-in runs in an in-memory browser context.

The most useful measure is outside this program: **a separate Vaultwarden account for agents** that sees only the items
agents need, through an organization collection with read-only access.

## 3. What is reused

Licenses were read in the repositories on 2026-12-23.

| Project | License | Taken | Why |
|---|---|---|---|
| jonasasx/VaultwardenMCPBroker | MIT OR Apache-2.0 | Crate `vwclient` (login, KDF, sync, decryption, TOTP, test kit) and the scrubber, as code | Small, no unsafe code, good tests. Its own tests pass here, and its live tests pass against Vaultwarden 1.38.0 |
| same | same | Not taken: daemon, approval window, placeholders, `exec`, MCP wrapping | Built around Windows and around HTTP requests, not browser sign-in. Placeholders for `exec` give an agent many ways to print a value |
| doy/rbw | MIT | Nothing | Its SSH agent was looked at as a model; ours is limited to listed servers (section 9) |
| icoretech/warden-mcp | MIT | Ideas: tests against a real Vaultwarden container, layout of the threat model | TypeScript around `bw`; can reveal values |
| metodex-tech/vaultwarden-mcp | MIT | Ideas: deny by default, `max_uses`, `expires` | TypeScript around `bw` |
| bitwarden/agent-access | Apache-2.0 | Nothing | Early preview. It hands a credential to the remote side, which is what we avoid. Worth another look as a source for single items |
| bitwarden/clients, vaultwarden, Bitwarden SDK | GPL / AGPL / SDK license | No code; read to learn data formats | License. Two test vectors that upstream had taken from the SDK were replaced by our own |

The HTTP client of the sign-in is `reqwest` with `rustls`, both MIT or Apache-2.0. It was taken because `vwclient` already brings it: no new
crate, and one TLS stack to keep up to date. A client on top of `hyper` alone would have meant writing our own handling of TLS and time limits.
`p256` now also signs (its feature `ecdsa`), which was in the tree for the SSH agent. Odoo is under the LGPL; its login was read to learn what
is sent, and none of its code is here.

Written new: page binding, policy, DevTools client, network gate, private browser and hand-over, sign-in logic, MCP
server, passkey conversion, SSH agent, TLS export.

Two parts are small on purpose instead of using a library. The DevTools client (`cdp.rs`) carries passwords, and general
libraries log or keep messages. The MCP layer (`mcp.rs`) needs four methods, and one exit for all output is easier to
check. HTTP needed only one more file (`http.rs`), so the official Rust MCP SDK was not taken for it either.

## 4. MCP tools

| Tool | Phase | Returns |
|---|---|---|
| `status` | 1 | Version, locked or not, which browser gets the sessions and its endpoint, number of rules, whether `all_items` is on |
| `find_items(url?, query?, offset?)` | 1 | Id, name, user name, type, origins, which sign-in methods exist, what the item may be used for. With `url` only the accounts for that site. 50 at a time, with the total and the next offset. Only items with a rule, or with `all_items` all the account sees |
| `web_login(url, item_id or username)`, with password or passkey | 1, 2 | `signed_in` and the user name of the account; `session_in`: `devtools` or `orca`, so where the session was put; the id of the tab there; its address; browser endpoint, or the profile in Orca. Never the cookie |
| `ssh_identities` | 3 | Item id, public key and fingerprint of each key with a rule, or a code why it cannot be used |
| `ssh_agent_info` | 3 | The path of the socket |
| `tls_export(item_id)` | 3 | Paths of the written files and when they are removed, never their content |

Rules for every tool:

- Errors are a fixed code and a fixed sentence. No server text, page text or argument is repeated.
- **Arguments are never echoed.** Scrubbing an echoed argument would tell the caller whether a guess equals a secret.
- An item that may not be used gives the same answer as an item that does not exist.
- User names are returned, since an agent has to choose between accounts and can see them on the page anyway. Notes and custom fields are not, nor are their names. So nothing secret belongs into the name or the user name of an item.
- Names and user names are text of whoever can edit the item. They can try to talk to the agent; the instructions say that they are data.
- An item with a rule for one action gives `not_allowed` for every other.
- Without `all_items`, only items with a rule are decrypted, and without any rule the vault is not opened at all.

**Site and account.** `web_login` needs both, and chooses neither. Without `url` it gives `url_required` and does not open the vault. Without an account it gives `account_required` and lists the accounts of that site,
also when there is only one: which account to use is for the agent to say, and for the user when the agent cannot know. A user name will do when exactly one account of the site has it, letter for letter; else `account_ambiguous` or `account_unknown`
come with the list. `no_account` says that there is none, and names no other site. Item and `url` have to belong together, else `origin_mismatch`. All this is decided before a password, a code or a key is read, and before anything is sent to the site.

A site is scheme, host and port, compared whole with the addresses of the item as in section 5, so a site with a similar name never turns up. `url` may be any page of it. With `site` only its origin counts, since the pages of the sign-in are known.
In the private browser the sign-in starts at `url` when it names a page where the item may be used, else at the address in the item.

## 5. Policy

One TOML file, read at start (`config.example.toml`). It must belong to the user or root, and nobody else may be able to
change it. The file is opened once and the open file is checked, so it cannot be swapped in between. It refuses unknown fields, so a misspelt rule is an error and not a
silent gap. A rule names one item by its id, exactly one action, and optionally `expires` and `max_uses` (default 20 per run). The actions are `web_login` and
`passkey_login` (section 8), `ssh_sign` (section 9) and `tls_export` (section 10). Settings that belong to another action are refused. For web sites, `site` says what kind of site it is; without it the private browser is used.
The id is a UUID with its hyphens and nothing around it; any other text is refused at start. It is kept in lower case, and rules, the count of uses, `web_login` and `connect` all compare this one form.
A restart resets the count, so `max_uses` limits runaway loops and is not a hard quota.

### All items of the account

With the table `[all_items]` an agent may use every item that the account of the server can see. Then the vault says what is allowed: whoever shares an item with that account, or takes it away, does what a rule in the file did before. It is off when the table is missing.

- It is for web sign-ins only, and only for the kind of site that `site` names, for now Odoo. An item with a passkey is used with that, else with its password. Any other site gives `site_unsupported` at its login page, and no password is sent. SSH keys and TLS certificates still need a rule.
- **A rule that names an item comes first, whatever it says.** When it has expired, is used up or is for something else, the table does not help. The table lends it nothing either, neither `internal` nor `ca_file`.
- `expires` and `max_uses` have the same meaning as in a rule. Uses are counted for each item, by its id in the vault, and the log names that id.
- `internal` opens private addresses as in a rule. An item for `localhost` has to be listed too, unlike in a rule: else an item could lead the server to its own machine. In both cases, when the host and port are listed, only the addresses listed are used.
- A sign-in begins with a copy of the vault that was fetched at most 60 seconds before, counted from the end of that fetch. So an item that was shared, changed or taken away can go unnoticed for a minute, and no restart is needed. A sign-in that has begun does not look again (see below). When the vault cannot be asked, the call fails; an older copy is not used. **A session that was made before stays**: to end it, sign it out at the site or change the password there.

**What it costs.** Two groups get more than with rules:

- Whoever has the token can use every such item the account sees. With `connect` they get the sessions of all of them. A new item in the collection is open to them without another step.
- Whoever can edit an item in the collection can change its address, and the password goes there at the next sign-in, if that place looks like the login page of Odoo. A passkey does not have this problem: its signature is for one site only. With a rule, `origins` can hold the address; here nothing does.

So the account of the server should be one of its own, a member of one collection that is made for it, read only, and few should be able to edit that collection. Its personal vault counts too and should be empty. `find_items` without arguments lists all it sees, so it is the way to check.

### One state of the vault for each sign-in

Only one sign-in runs at a time. When its turn comes, it takes everything from one state of the vault: which item is meant and that the user name is the only one of its kind, the rule, the addresses, the kind of sign-in, and the user name with the password and the seed of the codes, or the passkey (`vault::View`, `vault::Account`). No new copy can come in between. After that it does not read the vault again.

- **An old password goes to the old address only.** When the item gets another address, name or password meanwhile, or is taken away, the sign-in that runs ends as it began, and the next one sees the change. Never does a password of one state go to an address of another.
- What was looked at before the turn came only serves to refuse early. It is thrown away.
- The price: password and seed are in memory from the start of the sign-in until they are used, and not only at the moment of use. Each is handed out once and wiped after that, or at the end of the sign-in. Taking an item away does not stop a sign-in that runs; stopping the server does.

Page binding (`origin.rs`):

- A URI allows its own scheme, host and port. Bitwarden's default, the whole base domain, is **not** followed: on
  `example.com` it would also cover every user-controlled subdomain.
- "Starts with" and "exact" are honoured. "Regular expression" and "never" allow nothing.
- Plain `http` works on loopback only.
- If the site signs in on another host, add that host to the item as a URI.

The rule is checked before opening the page, on every look at the page, and once more **inside the page, after the field got
the focus and in the same script turn that writes the value**. This last check only reads. Everything that can run code of the
page comes before it: focusing the field (event handlers) and naming the method of the form (custom elements). So neither a
navigation nor a script of the page can slip in between. The check runs in an isolated world, where page scripts cannot
replace the built-ins it uses.

Before a secret is written, the form is judged the way the browser would send it: relative addresses count from the
document's base address, and the button can override the form. A form that points to a foreign origin or names `get` is
refused. A form that names no valid method would be sent with GET; many pages leave the method out because a script sends the
form, so Vaultwarden MCP sets it to POST. Pages with several password fields are refused, and frames are ignored.

## 6. Web sign-in

The sign-in looks at the page, takes one step, and looks again. It handles user name and password together or one after the
other, a one-time code on the same or the next page, and pages without a `<form>`. The password and the code are each sent
**at most once** per call, to avoid locking accounts.

Success means three things: the values were sent, the page then shows no login field for 1.2 seconds, and the same holds
in the agent's browser after the hand-over. That is a heuristic; the agent should look at the page.

### Steps

1. Vaultwarden MCP starts its own browser with an empty temporary profile, controlled through two pipes
   (`--remote-debugging-pipe`). There is no port that another program could connect to. The sign-in runs in an in-memory
   browser context. The browser gets a short list of environment variables and no others: `SSLKEYLOGFILE`, for one, would
   make it write the TLS keys of the sign-in to a file.
2. The sign-in happens there, behind the network gate.
3. The session cookies are put into a **new browser context** of the agent's browser, like a private window, and a tab is
   opened on the root address of the site.
4. If that tab still asks for a sign-in, the call fails.
5. The private browser is killed and its directory removed.

The context in step 3 is bound to the DevTools connection that made it (`disposeOnDetach`): the agent's browser removes it,
with its cookies, when that connection ends. Vaultwarden MCP keeps the connection only after success, and only until the last tab
of the context is closed. So a failed or cancelled call
and a killed Vaultwarden MCP leave no session behind, without any clean-up code that would have to run.

Directories of private browsers that were left behind are recognised by name, owner, mode 0700, a marked lock file nobody
holds, and no foreign content. The mark is written under the lock, so this also covers one that was given up before the lock
file got its final name. An empty directory with such a name is removed when it is ten minutes old, since nothing is lost with
it. Anything else stays. They are removed by `serve` and before a sign-in; `check` removes nothing.

### Network gate

The gate lowers the risk. **It is not a network boundary**: it stops what DevTools shows it, and Chrome has ways to the network
that DevTools does not show. The list below holds those we know. There may be more, and a new version of Chrome can add some. The
filter that covers those ways is outside the browser (section 7), which is on in the container and off by default on the
desktop. Without it, add rules only for sites whose login pages and their scripts you trust.

Checking the form is not enough: a server can answer the POST with a 307 or 308 redirect, and the browser then sends the
password on. So the browser holds back the requests that DevTools `Fetch` covers until Vaultwarden MCP has judged them (enabled on the
browser and not on the tab). Before the first secret is written, everything passes. After that:

- requests to origins other than those of the item are stopped; a stopped document also ends the sign-in;
- a request whose address contains a secret is stopped, also on the right site, and ends the sign-in.

We tested which requests pass through the gate in Chrome 159: redirects, frames, popups, beacons, images, dedicated, shared
and service workers do. Enabled on the tab only, it missed popups and shared and service workers. WebSockets never pass
through it, so the private browser cannot open any: a proxy setting sends them to a closed port.

Ways to the network that the gate does not see, measured in the same Chrome with local servers for each and Chrome's own network
log:

| Way | State |
|---|---|
| WebRTC over UDP (STUN, peers) | Off, by `--webrtc-ip-handling-policy=disable_non_proxied_udp` |
| `dns-prefetch`, `preconnect` | Off; Chrome ignores them in an in-memory context |
| Pages fetched ahead of time (speculation rules) | Off, by the preference `network_prediction_options`. A policy of the machine can override it, so the value in effect is read once at each start of the browser, and not again during the sign-in; if it is not "never", or cannot be read, the call fails with `unsafe_browser` |
| Fetches named by an answer "103 Early Hints" | Off, by `--disable-http2`: Chrome uses such answers with HTTP/2 and HTTP/3 only. HTTP/3 is turned off as well (`--disable-quic`), but was not tested. The preference above has no effect here |
| Questions of Chrome's own autofill to Google about a login form: the version of Chrome and a hash of the form, before anything is filled in | Off, by `--disable-features=AutofillServerCommunication`. The gate does not see them. The network log of Chrome shows none |
| WebTransport | **Open.** Its UDP packets reached a server of another origin, also with `--disable-quic`, and we found no flag that turns it off. Closed by the network filter |
| WebRTC to a TURN server over TCP, and the name lookup for it | **Open.** No flag or policy we found turns it off. Closed by the network filter |

The old `<link rel=prerender>` ignores the preference too. Its page and what that page loads did pass the gate; it is turned off
anyway (`NoStatePrefetchHoldback`).

A hostile script on the login page can use the open ways to send out what is typed, unless the network filter is on.

That a policy overrides the preference, and that the check sees it, was tried by hand with a policy file in a container. The test
suite changes the preference instead, since a policy needs root.

Consequences: a site that signs in through another host needs that host as a URI in the item. Third-party scripts that load
after the password was typed are missing, which can break some sites. HTTP proxies are not supported, nor are sites that only
speak HTTP/2 or HTTP/3.

### What is handed over

Only cookies of the item's own hosts. Cookies that contain a secret in a known encoding stay behind. Not handed over, because
the site may have put the secret there in a form nobody recognises: the address the site ended on, local and session storage,
and the page itself. A session cookie can contain such a copy too; that risk remains, since the cookie is the session.

The separate context means that sessions the agent's browser already has are not changed, and that a cookie for a parent
domain does not reach other tabs. The price: tabs the agent opens itself do not share the session. It has to go on in the tab
it was given. Playwright MCP 0.0.88 lists and drives such a tab. The session also ends when the MCP server stops, which for
stdio means with the agent's own session, or when the agent closes its last tab in that window; a later one signs in again.

Known weak points: sites that keep the session in web storage only (reported as `session_not_transferred`), sites that tie a
session to the device, and bot detection against headless browsers (`headless = false` can help). The private browser uses
the user agent text of the agent's browser.

### Why there is no shared mode

An earlier version could sign in inside the agent's own browser. We tested what Playwright MCP 0.0.88 sees when another client
fills in a password there:

| Playwright MCP tool | Sees the password |
|---|---|
| `browser_snapshot` while the field is filled in | **Yes**, in plain text |
| `browser_evaluate` on the field | **Yes** |
| `browser_network_requests` (list) | No |
| `browser_network_request`, part `request-body`, **after** the sign-in | **Yes** |

Vaultwarden MCP cannot filter the output of another MCP server, and an injected agent could also answer requests itself and show a
fake page at the right address. The mode was removed.

### Setting up the agent's browser

Start it with `--remote-debugging-port=9222 --user-data-dir=<separate directory>`; Chrome ignores the port for the default
profile. On Linux without an unlocked desktop keyring, add `--password-store=basic`, or cookie access can hang. The endpoint
comes from the configuration and never from the agent: a browser chosen by the caller would receive the session. The
connection is not encrypted, so only a loopback address written as a number is accepted. An endpoint with a user name, path or
query is refused, since it could hold a credential and agents see the endpoint.

### Sign-in over HTTP

For rules with `site = "odoo"`: Odoo 19 and 20, with password, one-time code or passkey. Vaultwarden MCP speaks to the site itself (`site.rs`,
`odoo.rs`) and no private browser starts. What stays the same: the page binding, `expires`, `max_uses`, one use of each secret per call, and
that nothing but the session is handed over.

**The kind of site is in the rule and is never guessed.** Before a secret is used, the site has to show that it is what the rule says: one form of
the class and target that Odoo uses, with a token of its format; an answer that names version 19 or 20; for a passkey the field for it; and no
key of a captcha. Anything else is `site_unsupported`, and no secret was sent. The page for the one-time code is checked in the same way. When it is not known, the error is the same, but the site has already accepted the password: no code is sent, and the session is ended. This keeps passwords away from pages that we do not
understand. It is no proof that the site is honest: what makes the site the right one is its address and certificate.

Steps:

1. Look for the agent's browser. Without it there is no reason to use a secret.
2. Look up the name of the site once. Public addresses are used, private ones only when `internal` in the rule lists them for this host and
   port, and `localhost` only when the item itself says `localhost`; when `internal` lists that host and port, only the addresses it lists. No other address is ever connected to. Loopback, link-local and metadata
   addresses stay closed for every other name, as in the network filter (section 7).
3. Get the login page and check it, as above.
4. Send user name and password, or a signature of the passkey, to `/web/login`. The target is fixed here; what the form says does not count,
   it only has to agree. If Odoo then asks for a code, send it to `/web/login/totp`. Each address has to be allowed by the item, so an item for exactly
   `/web/login` cannot be used with a code.
5. Ask the site who is signed in. Without an answer there is no session.
6. Put the session cookie, and no other, into the agent's browser. If that fails, take it out again and end the session at the site.

Whenever a sign-in ends without success after the site accepted a secret, the session is ended at the site and removed from the browser: also
when the time is over, the client goes away, or Vaultwarden MCP gets `SIGTERM`. This takes at most 10 seconds, and the program waits for it before it
ends. A client that kills the program sooner cuts it short. When the time is over while the request with the password is still
under way, there is no session id yet, so a session that the site then makes cannot be ended from here.

Rules for the requests:

- No redirect is followed. After a secret was sent, 302 and 303 to the same origin count as "accepted", and the next address is again a fixed one. Any
  other redirect ends the sign-in with `request_blocked`: 307 and 308 ask to send the password again, and another origin gets nothing.
- Every request has a connection of its own and is never repeated by the client. A refused password, code or passkey is not tried again.
- A one-time code is used once in its period. A second sign-in waits for the next one, up to 33 seconds with the usual period. Two
  Vaultwarden MCP processes do not know of each other's codes; Odoo then refuses the second use.
- The certificate has to be valid. `ca_file` in a rule names the authority of an internal site, and then only that one counts for it. There
  is no switch to turn the check off. Without `ca_file` the authorities of the system count; `SSL_CERT_FILE` and `SSL_CERT_DIR` in the environment
  change which ones those are, so whoever starts the program decides that. Proxies and `SSLKEYLOGFILE` from the environment have no effect.
- At most 2 MiB per answer, 20 seconds per request, and `login_timeout_seconds` for the whole sign-in. Handing the session over may take that long
  again, and then the first page 15 seconds.
- The passkey is signed in this process, for the relying party of the key and the origin of the item only, with the same flags and the
  counter 0 as in section 8. The key never leaves it.

**DevTools.** As above: a new window of its own that ends with Vaultwarden MCP. The cookie is `HttpOnly`, for this host only. As with Orca below, the tab asks Odoo who is signed in
before it goes on, and the answer sets the cookie again the way Odoo does it: with `HttpOnly`, without `Secure`.

**Orca** (`browser.orca`). The browser that is built into Orca has no DevTools port, so the `orca` program is used. Two things pull in opposite
directions there: `orca cookie set` keeps `HttpOnly`, but takes the value on its command line, which every user of the machine can read; `cookies
set --curl` reads a file, but loses `HttpOnly`. What we do gets both:

1. Each item has an isolated profile of its own in Orca, `vaultwarden-mcp <item id>`. The user's profiles, cookies and tabs are not touched. A new tab opens
   in it at `/web/health`, a page of Odoo without any script.
2. The cookie goes through a file (mode 0600, in a private directory in `XDG_RUNTIME_DIR` if there is one), which is deleted at once.
3. The tab asks Odoo who is signed in. Odoo sets the same cookie again with every such answer, now with `HttpOnly`. If a script can still
   read it afterwards, or nobody is signed in, the cookie is deleted, the tab is closed, and the call fails.
4. Only then does the tab go to `/odoo`.

What is left: for a fraction of a second the cookie is there without `HttpOnly`. The new tab shows a page without scripts then, but the profile is
the same at every sign-in with the item. So a tab from an earlier sign-in that is still open can read the new cookie in that moment, if a script on
it looks, and it goes on with the new session. That tab is on the same site and the agent could read the cookie anyway. `cookies set --curl` ignores a path and
`HttpOnly`, so there is no simple way around this; closing old tabs first avoids it. Odoo does not mark its cookie
`Secure`, so neither is the one that it sets again. The tab opens in the workspace that Vaultwarden MCP runs in, so
it has to be started there, over stdio, and `[daemon]` with `orca` is refused. The file has to be readable for Orca, so both run on one
machine. If Vaultwarden MCP is killed in the middle (`kill -9`), the session may stay in the profile, without `HttpOnly`, and the file
with it stays until the next start removes it. An agent can read the cookie with `orca cookie get`, as an
agent with DevTools can: the session is what it was given.

Not supported: other versions, among them the ones in between that Odoo Online uses; a choice between databases; captchas; sign-in through
another provider; codes by mail. Odoo asks for the password again before some actions, such as a new API key, and the agent cannot go on there.

## 7. Ways to run, unlock, and where the key lives

There are two images. The default one has no browser: glibc, the public certificate authorities and the program, no shell and no package manager. It runs with any user, read-only, without
capabilities and with the usual seccomp profile. The licenses of all linked crates are in it, so it may be published. The other one (`--target with-chrome`) has Google Chrome, for the private browser and
the agent's browser. Unless something else is said, "container" below means that one.

Without a `[browser]` section there is no browser. Then `web_login` ends with `no_browser` before the vault is opened, and DevTools are not passed on.

| | Desktop, stdio | Daemon | Container or Kubernetes |
|---|---|---|---|
| Command | `vaultwarden-mcp serve` | `vaultwarden-mcp daemon` | `vaultwarden-mcp daemon` |
| Transport | Child process of the agent | Streamable HTTP on loopback | Streamable HTTP |
| Caller check | None needed | Token, `Host` and `Origin` | The same |
| Master password from | Command (OS keyring) or private file | The same | Mounted secret file |
| Unlocked key | Memory of the process | Memory; locked after idle time | The same |
| SSH agent and TLS files | Off unless `[share]` is set | The same; they need the same user as the agent | Off; need a shared volume (section 10) |
| Separation from the agent | None (same user) | By the operating system, when run as another user | By the container: no shared volume or process namespace. Not from whoever may control containers |
| Network filter around the private browser | **Off** unless `confine_network` is set and the system allows it | The same | On |
| Agent's browser | Local, network not limited | The same | Container of the same pod with a filter of its own, reached through Vaultwarden MCP |

Notes:

- Secrets are not accepted in environment variables or arguments: both are visible to other processes and end up in MCP
  client configuration files. Secret files must belong to the user or root, and
  only the owner and group may read them. In Kubernetes set `defaultMode: 0440` with `fsGroup`.
- An account with two-factor login needs its personal API key (`client_id`, `client_secret_*`).
- When the vault cannot be opened for a reason that stays, it is not tried again until restart. A refused sign-in is such a reason only if the server says so with a known code or, since Vaultwarden has none for most of them, a known text. Its other errors, one of its database among them, come with the same status, and so does the page of a proxy: after those there is a pause, which grows from 5 seconds to 5 minutes. The [codes](../README.md#when-the-vault-does-not-open) tell the reasons apart, and the log gets one line with the code.
- The connection to the vault never uses a proxy, whatever the environment says.
- For the desktop, the recommended target is the daemon under its own user. Stdio is the quick start.

### Versions of the encryption

Bitwarden has a second version of its encryption, and the web vault of Vaultwarden 1.38.0 makes only accounts of that version. The server lets a client sign in to them only if it says that it is from 2026.10.1 or later. `vwclient` says 2026.11.0 since it can read both versions.

What is different in version 2, as far as it matters here:

| Part | Version 1 | Version 2 |
|---|---|---|
| User key | AES-256-CBC with HMAC, 64 bytes | A `COSE_Key` for XAES-256-GCM. Accounts from before have one for XChaCha20-Poly1305 |
| Private key, folder names, keys of the own items | Encrypted with it, type 2 | Encrypted with it, type 7: a `COSE_Encrypt0` that also says what its content is |
| Own items | Each field encrypted for itself | One encrypted value, CBOR, with a key of its own (AES-256-GCM) |
| Organizations and their items | Version 1 | Still version 1. A key of version 2 would work too |
| Signatures | None | A signing key (ML-DSA-44) of the account signs its public key and its security state |

The server stores all of this and could change it. So before anything is opened, these have to hold, else the sign-in ends with `vault_keys_refused`:

- Every key is there. The signing key and the private key can be opened with the user key, which the master password opens
- The verifying key that the server sends belongs to that signing key
- The security state is signed with it, for this purpose, and names the version that the server names. Any version but 2 gives `vault_format_unsupported`
- The public key is signed with it, for this purpose, and belongs to the private key
- An account whose user key is of version 1 has no security state

An encrypted value says which cipher and key it is for, and what is in it. All of that has to be what the place needs: the server cannot give out a signing key as a private key, or a text as a key. A header or a cipher that is not known is refused. In an item, the type inside has to be the type the server names. What is not detected: an older state of an item or of the whole vault, or an item that the server leaves out.

The format is in Bitwarden's documentation and in the source of its SDK. That source was read to learn the format, and none of it is here. The ciphers and signatures come from RustCrypto (`aes-gcm`, `chacha20poly1305`, `ml-dsa`; MIT or Apache-2.0). `ml-dsa` has not had an independent audit. It is used for these signatures only, and no secret can get out if it accepts a wrong one: a server could then present an own public key for the account, which this client never uses, or another security state. Written here are the reader for CBOR and COSE (`cbor.rs`, `cose.rs`), so that a secret in an item is not copied by a library, with limits on the depth, on the length of lists and maps and on the number of values, since a value takes far more memory than its one byte in the input, and the derivation of the key in XAES-256-GCM, a few lines, checked with the vectors of its specification.

### HTTP

`daemon` speaks MCP over one address, `POST /mcp`, and answers with plain JSON. There are no sessions and no event stream, since
no tool needs them. When the client hangs up, a running sign-in is cancelled.

- **Token.** Read from `token_file`, at least 32 characters. Without it the program does not start. The hashes of the two tokens
  are compared in constant time. There is one token, so all callers share rules and `max_uses`; run one Vaultwarden MCP per agent.
- **`Host`** must be the address it listens on, or that of the configured `url`. **A request with an `Origin` is refused**, whatever
  it says: no web page has a reason to call. Together they stop DNS rebinding.
- It listens on `127.0.0.1` by default. Any other address needs `listen` and `url` in the configuration.
- It does not speak TLS. Over a network, the token and the traffic of the agent's browser are readable for whoever can listen in.
  Inside one Docker network or an encrypted cluster network that may be fine; anywhere else, put a TLS proxy in front.
- **`url`** is where agents reach it. Every address in an answer starts with it: `browser_endpoint`, and the WebSocket addresses of
  DevTools (`wss` for `https`). Clients follow these and send the token along, so with a TLS proxy it must be the `https` address. A
  test follows them through a TLS proxy.
- **The Kubernetes example with browsers** encrypts both ways. A small TLS container in the pod takes the requests and passes them on over the
  loopback of the pod, so this program listens on loopback only. The way to the vault needs `https` in any case: http is accepted for
  loopback only. An ingress in front would work too, but leaves the way from the ingress to the pod open, unless it encrypts that again.
- **`--vault-host`** has to be given to the daemon when it shares the agent's browser and `confine_network` is on. When it is not the host of
  `vault.url`, the daemon does not start. The examples give the daemon and `agent-browser` the same one setting.
- **Limits.** 64 connections of callers with the token, 512 of others that have waited for more than a second and 4,096 in all (or half of the files the process may open), 16 WebSockets to the agent's browser, 16 KB and 10 s for the head of a
  request, 1 MB and 10 s for its body. With the token, 50 calls at once and 10 more in each second; then 429. A caller without the token is
  disconnected after the answer. Dead connections end after about two minutes.

### An address shared with the vault

With `url = "https://vault.example.com"` and an ingress that sends the path `/mcp` there, Vaultwarden MCP answers at the address of the vault, also on the
internet. That saves a name and a certificate. It also means that both have one **origin**: to a browser, `/mcp` is a page of the web vault. And everybody
can send requests. What follows from that:

- **No answer is of use to a page.** Answers are JSON or empty, never HTML. Every one has `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` and
  a `Content-Security-Policy` that allows nothing and puts it into a sandbox. None sets a cookie, redirects, or has a CORS header. What a caller sent does not come back, but for the `id` of
  a call that JSON-RPC wants, inside JSON. Requests that are no HTTP are refused by the library with an empty answer.
- **No page may call,** also none of the web vault: a request with `Origin` gets 403, whatever token it has. Cookies are never read, so the session of a
  user in the web vault is of no use here.
- **Strangers learn nothing.** Without the right token the answer is 401 without content, the same for every path, whether the token is missing or wrong. It is given before the
  body is read, does not touch the vault and does not open it.
- **Strangers have a hard time to get in the way of a user.** Wrong tokens are not counted and lock nobody out: with 256 random bits there is nothing to guess, and a
  lock would be a way to shut out the user. Only calls with the right token count for the limit. A connection is closed after a refusal. When more than 512 have not shown the token, those
  go that have waited for more than a second. Only when somebody opens thousands within that second, a new call of a user can be cut off as well, and has to be
  repeated. Calls that are running are never cut off. A request with two `Authorization` headers is refused.
- **The ingress must not count by token.** The first example did that, with a `rateLimit` of Traefik by the `Authorization` header. Traefik keeps every value it sees, up to
  1 MB each: about 1,000 requests of a stranger used up 1 GiB, and with Traefik every site behind it went away. Now the ingress remembers nothing about a caller. What a stranger can still do is what
  he can do to any site there: send much, to an ingress that has no limit for all of them together.
- **`X-Forwarded-*` and `Forwarded` are ignored.** Only `Host` counts, with the name in `url`, with or without `:443`.
- **Only this path.** The rule for the ingress names `/mcp` exactly, and without a browser there is nothing else: `/json` and `/devtools` give 404 even with the token.

What is left: the token is the only lock. Whoever has it can use every rule until it is changed. The way from the ingress to the pod is plain HTTP. The ingress sees the token too, so
its access log must not have the header; Traefik leaves it out by default, and the example turns the log off for this route. If Traefik drops the route because no pod is ready,
the call goes to the vault, token included; the example says which setting prevents that. The server of the vault gets the traffic of both, so a flood hits both.

`scripts/kubernetes.sh` checks this with a real Traefik and Vaultwarden, `tests/http.rs` without them.

### Sessions for a browser elsewhere

`vaultwarden-mcp connect` is an MCP server over stdio next to the agent's browser. It has no vault, and offers `status`, `find_items` and `web_login`. The other tools make files and
sockets on the machine of the server, where they are of no use to this agent.

1. `connect` compares the site in `url` with its list (`--site`). When it is not there, the agent hears `site_not_listed`, and nothing is asked. Then it checks that its browser is there. Without one it asks for no session.
2. It sends `vaultwarden-mcp/login` with the address, the account and the number of this protocol. Without an account the server answers with those of the site. The server signs in over HTTP as always, with the same rules, counts and log, and answers with the session cookie, three addresses of the site and a ticket.
3. `connect` checks that the session is for the site and the item it asked for. When it is not, the browser gets nothing and `connect` sends `drop` at once. Else it opens the session as the server would in a browser of its own: DevTools with a context of its own, or a profile in Orca. The site is asked there whether the session works.
4. It sends `vaultwarden-mcp/keep` with the ticket. Only after the answer does the tab go on to the site, and the agent hears that it is signed in.

Both sides have to know the same protocol. When one of them is from before accounts were chosen by address, `connect` or the server gives `version_mismatch`; an older `connect` does not know that code and says `server_unavailable`.

**Until step 4 the server holds on to the session too.** It signs the session out when `connect` sends `vaultwarden-mcp/drop`, when nothing comes within 60 seconds, and when the server itself ends. So a
crash or a cut on either side leaves no session behind. `connect` takes at most 45 seconds for steps 3 and 4. When it hears no answer to `keep`, it asks up to three times, then takes the session out of the browser and
sends `drop`, which counts within the 60 seconds also after `keep`. The server holds at most 16 sessions that nobody has kept yet; a further sign-in waits. A kept session takes no place. What is left: the answer to `keep` is lost and no `drop` gets through either. Then the session lives on at the site until it expires there, but nobody has it.

**Who gets a session.** The three requests are no tools: they are not in `tools/list`, and `tools/call` does not know them. The client of an agent sends only tool calls for its model, so an agent
that is connected to the server directly gets `no_browser`. **This is no lock.** Whoever has the token can send the same requests with a program of his own and gets the session of every item with
`site` in its rule, and with `all_items` of every item for such a site that the account sees. The server cannot tell such a program from `connect`. Therefore `connect = true` has to be set under `[daemon]`, and is refused together with `[browser]`. Password, code and passkey do not leave the server either way.

**A server in wrong hands** has the accounts, but must not get the machine of the agent. Without a limit, it could have `connect` open any address that the browser reaches, also in the internal network, set a cookie there and send a POST. Therefore:

- `connect` opens only the origins named with `--site`; at least one is required, and there are no patterns. `http` and internal addresses are not special: they work only when they are named like any other. What a name leads to is not checked: it was chosen by the
  operator, and the server has no say in it. The addresses go to the browser whole, as they were checked: a path alone, like `//10.0.0.1/x`, would be read as another host. On a listed site the server still chooses the paths and the cookie, and where a listed site itself leads the browser is not limited.
- Of the answers to `status` and `find_items` only known parts are passed on, each in its own form: numbers, yes or no, words of a fixed list, ids, and those origins of an item that are listed. After a sign-in the agent hears the origin, without the path that the server chose. Of an error only a known code, with the text of `connect`, and the accounts of the site that was asked for. The only free texts are the name and the user name of an item: at most 100 characters each, without
  invisible ones. Such a text can still try to talk to the agent, as with a server on the same machine.

**What the agent can reach** is more than what it is told. With DevTools it can read the cookies of its browser. With a shell of the same user it can read the token file, and then get the session of every item that the server may use, past `--site`. Against that only accounts with few rights help.

**The token** is in a file, not on the command line or in a variable. On Linux the file has to have mode 600 or less and belong to this user or root. On Windows its access list is read from the
open file: only this user, SYSTEM and the administrators may be on it, and one of them has to be the owner. Whatever is not known there counts as access for others. The file has to be on a drive of the machine: with a network path, another machine would decide who may read it. The path is checked before the file is opened, and the open file once more, for links and the letters of network drives. The token goes to the one `https` address that is given, without
redirects and proxies, and only after the system has accepted the certificate. `http` is refused, also for this machine.

**The session** is only in the memory of `connect` and goes to the browser over the loopback address. It is in no answer, log, command line or variable. With DevTools it is in no file either; with Orca it is for a moment in the private file that is described
under [Sign-in over HTTP](#sign-in-over-http). Whoever can connect to the port of the browser gets it, as always. That is every user of the machine, and one who takes the port before the browser does is given the session. So this is for machines with one user, on Windows as on Linux.

**On Windows** only `connect` runs, with Chrome or Edge. The modules of the server are not compiled there. The questions for Windows itself, who may use an open file, where it is and who runs this program, are in a small crate, `winacl`, since they need
`unsafe`, which the main one forbids. Crates that wrap these calls exist, but had no release since 2021. Whether the `orca` command works the same way on Windows could not be tried, so `--orca` is refused there.

### Idle lock

After `idle_lock_minutes` (default 15) without use, the daemon locks the vault. The next call that needs it unlocks again, without asking
anybody.

- **What counts as use:** a call that succeeds, and one that opens the vault. A call that is refused does not extend the time, and
  neither does a program that lists the keys of the SSH agent. The vault is never locked in the middle of a call.
- **SSH:** the socket stays while the vault is locked. A program that lists the keys gets the public keys as they were last read, and requests
  that would be refused are refused without opening the vault. A sign-in that is allowed opens it. Only the first question after the start
  opens the vault in any case, because the keys are not known before.
- **TLS:** exported files are not touched by the lock. They go when their own time is over (section 10).

- **Wiped:** the vault key, the keys of organizations, the access and refresh tokens and the API secret are overwritten. The synced
  items, which are kept encrypted, are freed, and the allocator overwrites what it frees. The master password is not kept after an
  unlock in any case.
- **Not covered:** stack and registers, swap, copies in the kernel (network buffers, file cache), keys of open TLS connections to the
  vault, the account's e-mail address, and the public SSH keys with a SHA-256 of the stored
  private ones.
- **Not touched:** the master password file, the session tokens on the side of the vault server, and the signed-in sessions in the
  agent's browser.

So it shortens the time in which somebody who gets to read the memory finds the vault key. It is no barrier for someone who can read
the master password file, or for a caller with the token. The tests check that the vault gets locked, not during a call, and unlocks
again. A search through the memory was only done for the secrets of a sign-in, not for the vault key after a lock.

### Containers: who can reach what

One pod for each agent, or the same with Docker Compose. The two containers share the network of the pod, its loopback interface
included. They share no volume and no processes. Neither of the two browsers sees that network.

```
 agent (other pod or container)
   |  token: /mcp, and DevTools of the agent's browser. TLS in the Kubernetes example, ended by a container of the pod
   v
 +-- pod --------------------------------------------------------------------+
 |  vaultwarden-mcp --127.0.0.1:9222--> agent-browser (launcher, proxy)     |
 |     |  pipes, and a proxy                |  DevTools, and a proxy        |
 |     v                                    v                               |
 |  private browser                      browser of the agent               |
 |  own network, no way out              own network, no way out            |
 |  proxy: hosts of the item             proxy: public addresses, no vault  |
 +--------------------------------------------------------------------------+
```

**The hand-over between containers.** A browser's DevTools port has no password: who reaches it owns the browser and every session
in it. Chrome opens it on loopback only, and that stays so. Vaultwarden MCP reaches it because both are in one pod. The agent reaches it
through Vaultwarden MCP, which passes DevTools on at its own address, behind the same token. So nothing without a password is on the
network. DevTools clients have to send the header; Playwright can (`connectOverCDP` with `headers`).

Two other ways were left out. Opening the DevTools port to the network with a network policy in front makes the policy the only
lock, and many clusters do not enforce one. Putting the agent into the pod works too, and needs nothing from us, but then the agent
shares a loopback with the pod.

| The agent must not reach | What stops it | Shown by a test |
|---|---|---|
| The private browser | It is controlled through pipes. It has no port, and a network of its own | No port of it answers from outside |
| Master password, vault key, configuration | Other container: no shared volume, no shared processes. Both containers run without root and without capabilities | The agent's browser cannot open these files; privileges are read from `/proc` |
| The DevTools port without a token | It listens on the loopback of the pod | The port is closed for the agent, and for its browser |
| From its browser: the loopback and the address of the pod | Network namespace, and the proxy refuses these addresses | By number, by name, by a name of an attacker that leads to loopback, and with a proxy setting that says "direct" |
| From its browser: the vault | The proxy refuses the host `--vault-host` and every address this name leads to, also when `--internal` lists them | By name with and without TLS, by a second name, and by address, each listed with `--internal` |
| From its browser: private addresses | The proxy refuses them unless `--internal` lists them for this host and port | A second name and a second port of a listed address |
| From its browser: link-local, metadata and other special addresses | The proxy refuses them, and `--internal` cannot open them | Only in tests of the rules, not over a network |

The test runs with Docker Compose. It opens the same addresses in a plain browser of a second "pod", where all of them answer.

**The agent's browser** needs this because the agent controls it fully, and because a `NetworkPolicy` judges the pod and cannot tell its
containers apart. `vaultwarden-mcp agent-browser` starts it in the way described below for the private browser. The browser has no
route, whatever the agent sets through DevTools. No privilege is needed beyond what its own sandbox needs. A pod of its own was the
other choice, but then DevTools, which have no password, would have to be on the network between the pods.

What stays open:

- The agent can still go where its own pod may go. Keep it from the vault with a network policy of its own.
- The agent can open every public address with this browser, which includes services of yours on public addresses.
- The proxy knows the vault by the addresses that the name `--vault-host` leads to at that moment, looked up anew for each connection. A
  second way to the vault is not recognised: another public name with an address of its own, another edge of a content delivery
  network, a gateway. On private addresses such a way is closed as long as `--internal` does not list it. A site that shares its address
  with the vault is refused, since the proxy cannot see which name is asked for inside a connection.
- If the name of the vault cannot be looked up, nothing can be reached.
- **An address can lead somewhere else than it says.** The proxy refuses the ranges known to lead to IPv4 addresses (NAT64 with the
  standard prefixes `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4, Teredo, mapped addresses), shared address space (`100.64.0.0/10`) and the
  platform services we know of (link-local; Azure `168.63.129.16`; Alibaba Cloud, Oracle, AWS and Google at their fixed addresses). It cannot
  tell from inside the pod: NAT64 with a prefix of the network's own, addresses that the network plugin or a cloud load
  balancer translates to something inside, public addresses that are routed privately, and platform services we do not know. The
  network policy has to cover those, and [the checklist](cluster-checklist.md) has a step for it.
- Both proxies are ordinary programs in their containers. A bug in Chrome that gives control over its main process, together with one in
  the kernel or the proxy, would get past them.

### Network filter

This does what the gate of section 6 cannot: it is outside of the browser. With `confine_network = true`:

1. The private browser starts in a **new network namespace**. It holds a loopback interface and nothing else: no route, no name
   server. Whatever Chrome tries, with UDP, TCP or name lookups, ends there. The kernel enforces this, not Chrome.
2. A small proxy (SOCKS 5) is the only way out. Its socket is made inside the namespace and handed to Vaultwarden MCP, which accepts
   connections from it and dials from outside. Host names go to the proxy as text; Vaultwarden MCP looks up only those it lets through.
3. The proxy lets through **host and port of the item's origins**. If a login page needs scripts from elsewhere, the operator lists those
   origins in the rule (`load_from`). They are open only until the first secret goes in; then their connections are cut before the
   secret is written. Hosts refused before that moment are logged, so that the operator can see what a page lacks.
4. **Addresses count too.** The proxy looks a name up once, drops every address that is not public (loopback, private, link-local, those
   of this machine, platform services and other special ranges, for IPv4 and IPv6), and connects to exactly what is left. So a name server that gives
   another answer the next time (DNS rebinding) gains nothing. A site on a private address needs `internal = ["host=address"]` in the
   rule, or `host:port=address/bits`. It opens these addresses for this host and this port (443 if none is given), and never loopback,
   link-local, platform services or an address of this machine. An address of the vault is not refused here, unlike in the
   agent's browser: only origins of the item can be reached, and the operator chose the item.
5. At most 128 connections are open at once.

If the namespace cannot be made, Vaultwarden MCP does not start. There is no fallback.

What it does not stop: a script can still send what it reads to the site itself, for instance into a public comment. The
filter judges host and port, not content; the gate still judges addresses. Before the secret goes in, a page can reach the
`load_from` hosts.

**What it costs.** Making a namespace without root needs unprivileged user namespaces, exactly what Chrome's own sandbox needs.
The default seccomp profile of Docker and Kubernetes forbids them. `deploy/seccomp.json` is the profile of Docker plus three
rules. `clone` and `unshare` may make user, process and network namespaces, and no mount, IPC, host name, cgroup or time namespaces; a test
tries each. `chroot` has no condition, because seccomp cannot look at a path. The kernel allows it only to a process
with `CAP_SYS_CHROOT`, which here exists only inside a user namespace. `clone3` stays off, since seccomp cannot see its flags. The container needs no capability, no root and no privileged mode.
The price is that a hostile process in the container can reach more kernel code, which has had bugs. The gain is that Chrome keeps
its sandbox: without the profile it would have to run with `--no-sandbox`, and a single bug in the page renderer would then reach the
passwords. We judge that worse. In Kubernetes the profile has to be on the node (`localhostProfile`), which takes an administrator.

Other ways we looked at:

| Way | Why not |
|---|---|
| Firewall rules in the container | Needs `NET_ADMIN`, and applies to all of the pod |
| `NetworkPolicy` | Judges pods, not the one process; knows addresses and not names; not enforced everywhere |
| Private browser in a pod of its own behind a proxy | DevTools with the password in it would have to go over the network |
| Proxy setting alone | Chrome uses it for requests only. WebTransport and name lookups went past it |

**On the desktop** the filter is off by default. Some systems forbid user namespaces for programs without a profile of their own
(Ubuntu since 24.04). There the gate of section 6 is all there is, with the open ways listed there.

### Image

- Runs as a numeric user without root. The root file system can be read-only; `/tmp` and `/dev/shm` have to be writable and in memory.
- Holds no secret and takes none from the environment. Configuration and secrets are mounted files.
- Has Google Chrome, because the Chromium of Debian was three versions behind when we looked. Google's terms do not
  allow handing Chrome on, so **an image built from this file is for your own use**. Publishing one needs another browser.

## 8. Passkeys

A passkey stored in an item signs in through the virtual authenticator of the DevTools protocol, in the private browser. The
hand-over is the same as for a password (section 6).

### Which way to sign in

The rule of the item decides, and nothing else: `actions = ["web_login"]` uses the password and the one-time code,
`actions = ["passkey_login"]` uses the passkey. A rule with both is refused at start. There is no fallback from one to the
other, neither on failure nor because the page offers it, and the agent cannot choose. So for an item that holds both, the
operator can tell from the rule what a site will get. A rule written before passkeys were supported still means the password.

### Who checks what

| Check | By | When |
|---|---|---|
| The relying party id is the host of an allowed address of the item, or a parent domain of one | Vaultwarden MCP | Before a browser starts (`passkey_mismatch`) |
| The page is allowed by the rules, including "exact" and "starts with", and **its own** host is the relying party id or below it | Vaultwarden MCP | Before the key goes in, and before any document loads in the tab while it is in |
| The relying party id is not a public suffix such as `co.uk`, and fits the origin that asks | Chrome | At each request of a page |
| Related origins (a site lets other domains use its passkeys) | Never reached | The second check refuses such pages, although Chrome would allow them |
| Key: PKCS#8, elliptic curve P-256, parsed as a whole; counter 0; one fitting passkey in the item for the site where the sign-in starts, or in the private browser, when that site has none, one for its other addresses | Vaultwarden MCP | Before a browser starts (`unsupported_passkey`) |

A counter above 0 would have to be written back to the vault, which is read only here. A missing or unreadable counter is
refused with `bad_vault_data`; the official browser extension stores a counter of 0. An item without a passkey gives `no_passkey`.

`find_items` tells whether an item has a passkey (`has_passkey`), and nothing about it.

### Steps of a passkey sign-in

1. The private browser gets an empty authenticator, since many sites offer passkeys only when there is one. The page loads.
2. If there is a passkey button, the user name is filled in where asked, and the button is pressed. If the page wants only a user
   name, that is sent. If there is neither, the page is loaded once more: a page that asks by itself did so before the key was
   there.
3. The key goes in right before that step, and with it the network gate closes, as for a password. It goes in only if the
   document that was checked is still there and no other one is on its way.
4. While the key is in, the gate holds back every document for the tab, both the request and the answer. If the address is
   outside the rules, the key is taken out first. Then the page may load; it finds no key.
5. After a signature, the gate holds back the requests it sees until the key and then the authenticator are removed. The key goes
   first, and the empty authenticator stays for 20 ms: Chrome does not report a signature that ends while its authenticator is
   being removed, and the limit below depends on the reports. A site that gets the signature through the gate can then not ask
   for another one, or create a new passkey.
6. When the sign-in fails, runs out of time or is cancelled, or when Vaultwarden MCP is killed, the private browser is killed. The key
   was only in its memory: a test searches the files it left behind. There is no command to remove the key in these cases,
   since waiting for its answer could exceed the time limit. The limit counts from the first page, not from the start of the
   browser.

The authenticator belongs to the whole tab, so frames need a rule of their own: the gate adds a `Permissions-Policy` header to
every document that comes through it. A frame loaded from the network can then not ask for a passkey, whatever the page grants it.
This does **not** cover frames without an answer of their own. Frames with `about:blank`, `srcdoc` or a `blob:` address that a
page fills itself follow the policy of that page: in the tab's own page they can ask, and got a signature in our test. They hold
only what a script of the page put there, and that script could ask itself.

### Values we assume

The signature carries the counter 0, as those of Bitwarden clients do. Chrome would count up by itself. A site that compares
counters would then refuse the next sign-in with the same passkey, also from Bitwarden.

It also carries the flags "may be backed up" and "is backed up" (BE and BS). **This is an assumption**: Bitwarden synchronises its
passkeys and declares them so, which we saw with the browser extension, but the vault does not store the flags. If a passkey was
registered without them, for example one that was imported from elsewhere, a strict site refuses the signature.

### Why only in the private browser

Any DevTools client of a browser can call `WebAuthn.getCredentials` and **gets the private key**. In the agent's browser there
is no authenticator of ours and no key; the tests look for it there.

### Tried with a real Bitwarden client

On 2026-12-23 the official browser extension 2026.11.2, connected to a throwaway Vaultwarden 1.38.0, created a passkey for a test
site and stored it in a new item. Vaultwarden MCP signed in with it twice. The site saw the same flags (`1d`), counter (0) and user
as in a signature made by the extension itself, and the extension could still sign in afterwards. This was done by hand and is
not part of the test suite. Not tried: passkeys made by the mobile or desktop clients, and real web sites.

### Limits of passkeys

- **The number of signatures has no hard limit.** The authenticator signs whatever the page asks until the key is out, so a
  quick page can hold several signatures. What is limited are the requests the gate sees: it lets them go when Chrome reported one
  or two signatures, and stops them all with `request_blocked` when it reported more. It is not one, since Chrome reports a
  sign-in with a list of credentials twice. The limit depends on Chrome's reports, and does not hold for the ways past the gate
  (section 6).
- **Addresses are checked for documents, not for scripts.** A page inside an "exact" rule can change its shown address without
  loading anything. Frames and pages of the same origin can call each other's functions. An "exact" rule therefore does not
  protect against another page of the same origin that already runs code in the tab.
- A script on the login page can ask for the signature itself. The signature is valid only for this site and this challenge,
  but whoever can send it to the site first gets the session. The gate stops that as far as it stops anything (section 6).
- The passkey button is found by its words ("passkey", "security key", "WebAuthn", "FIDO"), in English only.
- Pages that ask by themselves work if they load without scripts from other origins, because the gate is closed when they are
  loaded again.
- A passkey as a second step after a password is not supported.
- A start page that also shows a passkey button to signed-in users is taken for a refusal. Give `url` or store the address
  of the login page.
- Keys of other kinds, such as ML-DSA, are refused.

## 9. SSH keys

Vaultwarden MCP is an SSH agent for `ssh`, `git` and other programs of OpenSSH. They ask it for signatures over a Unix socket. The
private key stays in the process, and no message of the protocol that would hand it out is supported.

### Rule

```toml
[share]
directory = "/run/user/1000/vaultwarden-mcp"

[[allow]]
item = "..."
actions = ["ssh_sign"]
host_keys = ["ssh-ed25519 AAAA... git.example.com"]
```

- `ssh_sign` needs `host_keys`, the public keys of the servers the key may be used at. There is no way to leave them out: a rule
  without them is refused at start. `expires` and `max_uses` work as for a sign-in; **each signature is one use**, and a refused
  request is none.
- The socket exists only when a rule says `ssh_sign`.

### Which keys

Items of the type "SSH key": the private key in OpenSSH format, without a passphrase, Ed25519 or RSA with 2048 to 8192 bits, counted
exactly. Others
(ECDSA, DSA, security keys, certificates) are listed with the code `unsupported_ssh_key` and never used. The public key is worked out from the private
one; the copy in the item is not trusted. RSA signs with SHA-256 or SHA-512, and a request for SHA-1 is refused.

### What is signed

The agent signs one thing only: the sign-in of an SSH session at a listed server. It has to be shown, in this order, on one connection:

1. **`session-bind@openssh.com`**, which `ssh` sends by itself since OpenSSH 8.9: the key of the server, the id of the session, and the server's
   signature of that id. The signature has to be valid. A second binding, a binding for forwarding, or one that fails makes the connection useless.
2. **A sign request** whose data is a public key sign-in (RFC 4252) with the id of that session, the same key, an algorithm that fits the
   request, and for `publickey-hostbound-v00@openssh.com` the same server key. The server key has to be in the rule.

So a program with access to the socket cannot sign a file, a Git commit or a sign-in at another server. A hostile server
cannot pass the request on to a listed one, because the session id differs. Agent forwarding (`ssh -A`) does not work, and neither do programs
that send no binding: OpenSSH before 8.9 and most SSH libraries. Servers that show a host certificate are not supported.

Every sign request writes one log line with item, fingerprint of the server key, algorithm and result, also one that cannot be read
(`malformed`). So does a message with an impossible length (`bad_length`), which ends the connection. The user name in the request is text
chosen by the caller, so it is not logged. The caller of the protocol only learns that it failed.

### Limits of the SSH agent

- **Whoever can open the socket can sign in at the listed servers while the program runs**, as any account there that accepts the key. The socket has
  mode 0600 in a directory with mode 0700: that keeps other users out, and no program of the same user.
- The binding proves which server key is used, not which address or account. What the key may do on the server is decided there. Use a
  key of its own for the agent, and limit it on the server (deploy key, `restrict,command=...`).
- `max_uses` starts anew with each run.
- A listed server sees everything done in the session.
- The first client that asks for the keys opens the vault, and so does each allowed sign-in when it is locked. While it is locked,
  clients see the keys as they were last read. A key that was changed in the vault since then is not used: the sign-in fails once, and the
  next one sees the new key. `ssh_identities` reads them again at any time.
- 16 connections at a time. One that sends nothing is closed after 5 s, and after 30 s of silence later on.

`ssh-agent-lib` was the plan and was not taken: the version that fits our crates is a release candidate, reads messages without a limit of
their size, and writes them to a log. Three kinds of message are enough, on top of `ssh-key` for keys and signatures.

## 10. TLS certificates

Servers and tools expect certificate and key as files. `tls_export(item_id)` writes them and returns their paths, never their content.

### How to store them

**A secure note, with everything in its notes field, as PEM: the certificate, then the intermediate certificates, then the private key.** For example
the output of `cat fullchain.pem privkey.pem`. The rule says `actions = ["tls_export"]`.

- Exactly one private key, without a passphrase (PKCS#8, PKCS#1 or SEC1), which has to belong to the first certificate. Every
  certificate has to be readable as one. Any other PEM block, such as a second key, one with a passphrase, or `EC PARAMETERS`, gives
  `bad_tls_item`, and nothing is written. Text outside the PEM blocks is ignored and not written to the files.
- **Not custom fields:** the clients keep them on one line, which breaks PEM. **Not attachments:** the vault client here does not read them yet.
- Vaultwarden takes notes up to 10,000 characters after encryption, which is about 7,400 before. ECDSA keys and chains fit easily; an RSA key with 4096 bits
  and a chain may not.

### Where the files go

Into a new directory for each call, inside the directory of this run (below), whose path is never used again in that run, as `cert.pem` and `key.pem`, mode 0600. The agent
cannot choose a path. A file that exists is never opened, let alone overwritten, and no symbolic link is followed: files and directories are made
new, relative to an open directory.

They are removed **after one hour**, or when the rule expires if that comes first, or when the program ends. The answer says when (`removed_at`). A program that reads
its certificate once, at its start, is not disturbed. One that reads it again needs a new export.

### Limits of the TLS export

- **Whoever can read the files has the private key**, also after they are gone. An agent with a shell and the same user can read them. This is weaker than
  everything else here: use it only for certificates made for the agent, with a short life, and never for the key of a public server.
- After `kill -9` the files stay until the next start with the same `[share] directory`, also when no rule needs it any more. **If you remove
  `[share]` or change its directory after a crash, remove the old directory by hand**: the program no longer knows it. On `tmpfs` they are gone after a restart of the machine at the latest. Removing a file does
  not overwrite the disk, so the directory should be on `tmpfs`.
- Copies made by others are not found.

### The shared directory

`[share] directory` is the one place where Vaultwarden MCP leaves something for other programs. Without this section there is none, and a rule with
`ssh_sign` or `tls_export` is refused at start. It is made with mode 0700 if it is missing. In it, each run makes a directory of its own with a random name and mode 0700, so two runs do not meet. The tools
give the paths.

`directory` has to belong to the user of the program or to root, and group and others must not be able to write to it; otherwise the program
does not start. When no rule needs the directory, it starts, but cleans nothing there and logs `shared_directory_not_safe`. Its parent
directories are not checked.

At the start, the directories of runs that were killed are cleaned, recognised by their lock file as described in section 6. Certificates, keys and
the socket are removed one by one, whatever else is there. Files that others put next to them stay, and with them the directory; the log says
`foreign_files_left`. When a file cannot be removed, the log says `exported_files_not_removed`, and it is tried again: every second while
the program runs, and at the next start.

After it is made, the directory of the run is only used through an open handle. Somebody who can write to `directory` can put
another one in its place. That misleads the agent, but not Vaultwarden MCP.

### In a container

The directory has to be on a volume that both containers mount at the same path, and the agent has to run with the same numeric user, because of the modes.
**This is off in the examples.** It is the first thing the two share, and it is worth it only for these two features.

- **Docker Compose:** a volume on `tmpfs` between Vaultwarden MCP and the agent. The browser of the agent does not get it. `deploy/compose.share.yaml`
  does this.
- **Kubernetes:** a socket and a volume in memory work only inside one pod. So the agent would have to be a container of the Vaultwarden MCP pod. It
  then shares the loopback interface and the network policy of that pod: it reaches the DevTools of its own browser without the token, and the vault where the
  policy lets the pod go there. It still cannot read the master password or the configuration, which are not mounted for it. The
  example does not do this and says so.

## 11. Logs

One JSON line per event on standard error: time, item id, result code. Page addresses, queries and arguments are not
logged. Logs of dependencies are not connected, and a panic reports its place without its message.

## 12. Tests

`cargo test --workspace` needs neither browser nor Docker. `scripts/e2e.sh` runs the real program with real Chrome, a fake
site, a fake attacker site and a throwaway Vaultwarden 1.38.0 container on loopback.

`tests/site.rs`, part of the first command, signs in over HTTP at a made-up Odoo, with a stand-in for `orca` that writes down its arguments. It checks
that only the session cookie arrives and is in no argument; that a refused password is sent once, and a code once in its period; that 307, 308 and a 303 to another host end the
sign-in, and that the other host hears nothing; that a page which is no login page of Odoo 19 or 20, or has a captcha, gets no secret; the
address rule at each step; limits of size and time; private addresses; certificates with and without `ca_file`; that a session which Orca
does not keep safe is removed and ended; and that the same happens after `SIGTERM`, when the client goes away, when Orca hangs, and when the time is over after
the password was accepted.

It also puts the real daemon and the real `connect` together, with a TLS proxy between them that loses messages: each of `login`, `keep` and `drop`, on its way or on the way back. Whatever is lost, a session is either in
the browser and kept, or signed out. The same for a session of a site that is not listed, of which the browser hears nothing, and when `connect` gets `SIGTERM`, loses its client, or is killed. `tests/connect.rs` tries `connect` against a made-up server, on Linux and Windows: that the token goes nowhere else, that text of the server does not reach the agent, that a token file
which others can read or that is on a network share is refused, that a site which is not listed is not opened, and that a session gets into a real browser or leaves nothing there. CI runs it on Windows with the browser of the machine.

`scripts/kubernetes.sh` tries the image without a browser. A real API server (k3s without a node) takes the manifests of `deploy/kubernetes`, with the
"restricted" rules for pods, and a real Traefik reads its routes from there. Vaultwarden and Vaultwarden MCP run as plain containers with user, limits and files as in the manifest. It checks that the web
vault works as before at the same host name; that only `/mcp` leads to Vaultwarden MCP, with the certificate of the vault's route; each kind of answer, also those of Traefik itself; 3,600 calls with wrong tokens while a user works; 3,200 more with
1 MB in the `Authorization` header, half of them with a second one, on which a Traefik with 1 GiB of memory must not grow; the limits for calls and for size; that the token is in no log; and what happens without a pod. The NetworkPolicy is not enforced there.

`scripts/odoo.sh` starts Odoo 19 and 20 with a temporary database in Docker and signs in with password, code and passkey, also twice in one period, and with a
wrong password. It reads the tab, its storage and all cookies the way an agent can, and looks for the secrets there, in the answers and in
the log. It does this directly and through `connect`. With `VAULTWARDEN_MCP_TEST_ORCA` it does the same in Orca, there also in the lists of requests and messages.

The end-to-end tests check that:

- sign-in works, also step by step without a form and with forms that name no method, and the tab in the agent's browser is
  signed in afterwards;
- the agent's existing sessions stay as they were, and address, storage and cookies of the new tab hold no copy of the
  password, also when the site makes one in an unknown form;
- the password, the TOTP seed, codes and the master password appear nowhere in MCP output or logs, in any encoding the
  scrubber knows;
- foreign origins, forms that point to one (also through `<base>`) and `get` forms are refused before anything is filled in;
- a page fetched ahead of time does not carry a copy of the input away, the hints of an answer 103 fetch nothing, and a browser
  that may fetch ahead is not used;
- 307 and 308 redirects, a redirect after the sign-in, and a script that puts the password into an address are stopped. The
  attacker's server records every request and receives none; the same for a page that copies its input through fetch,
  beacon, image, WebSocket and worker;
- a page that changes its address when the field gets the focus, or changes address or form target from a custom element while
  Vaultwarden MCP prepares the form, gets nothing;
- the private browser gets no environment variable outside the list, sends no WebRTC packet over UDP and looks up no name for
  STUN, `dns-prefetch` or `preconnect`;
- when the item gets another address, name, password or seed, or is taken away while the browser loads the login page or the page for the code, the sign-in ends as
  it began, and the new address gets nothing;
- a refused password is sent once, and uses are counted;
- after a client hangs up, and after `kill -9`, also in the middle of the hand-over, no session is left in the agent's browser;
- in the same cases no process of the private browser is left. Its directory is gone at once in
  the first case, and at the next start in the second.

`tests/webvault.rs` makes its accounts in the web vault of Vaultwarden 1.38.0, with Chrome: one makes an organization with two collections, imports items and invites the other, which may look
at one of the collections. That one is read then: names, passwords, seeds, passkeys, SSH keys, notes and fields, those of the organization and its own. Items of the other collection are not there. The
other suites make their accounts themselves, of version 2 or, in a part of them, of version 1. `vwclient` has the answers about such an account of the web vault as a file, and tries every
change of the keys that a server could make, and a change of every byte of a message.

`tests/passkey.rs` does the same as the first for passkeys, with a site that checks challenge, origin, relying party, flags, counter, user and
signature: pages with a button, with the user name first, and that ask by themselves; keys that must be refused before a
browser starts; a password rule on a passkey page and the reverse; a site that refuses; a site that wants more signatures; a
script that sends the signature elsewhere; frames that ask, and those that are known to get a signature; pages outside an "exact" rule, reached by a button, by a navigation
that was already under way, ahead of time, and through a service worker; a session that does not work in the agent's browser;
a call that runs out of time, breaks off, is cancelled or killed, each with proof that the key was loaded; and an agent that
looks for the key in its own browser.

`tests/http.rs` starts the daemon and checks the token, `Host`, `Origin`, a missing or weak token, the idle lock, and DevTools
passed on to a real browser. By hand, on 2026-12-24: the MCP SDK for TypeScript 1.32.3 and Playwright 1.66.1 worked with it.

`tests/share.rs` checks the SSH agent and the TLS export. With messages made by hand: no binding, a wrong, forwarded or second one, servers and keys
that are not listed, the id of another session, data that is no sign-in or a changed one, SHA-1, expired and used-up rules, messages of any
other kind, and one log line for each. Of fifteen requests at the same time with `max_uses = 5`, five are signed. Refused requests do not keep the
vault open, and do not open it once it is locked. With a temporary `sshd`: `ssh` and `git` sign in with Ed25519 and RSA, not at a server that is not listed, a
forwarded agent shows no key, and `ssh-keygen` gets no signature for a file. With a temporary server that asks for a certificate: `curl` gets in with exported
files, and not with those of another issuer. The files have mode 0600 and go away when the rule expires, on `TERM`, `INT` and `HUP`, and after
`kill -9` at the next start, also when the rule is gone and somebody put a file next to them. That no path is used twice, that links are not followed and nothing is overwritten is tested in `share.rs` itself.

`scripts/container.sh` builds the image and runs `deploy/compose.yaml` with a fake shop, an attacker and a throwaway Vaultwarden.
The login page sends out what is typed through WebTransport, WebRTC over TCP and name lookups, by name and by address. With the
filter the sign-in works and the attacker gets nothing. **A second Vaultwarden MCP without the filter signs in at the same page, and all
three arrive.** The script also checks that a script from `load_from` loads, that Chrome's sandbox is on, that agents
reach no other port, that a client that hangs up ends its sign-in, that the process has no capability and cannot write to its
root file system, that no process and no profile is left, that no secret is in log, environment or image, that nothing starts
with Docker's own seccomp profile, that an agent in another container gets a signature and an exported file through the shared volume, which
the agent's browser does not have, and the readiness probe and the IPv6 listener of the Kubernetes example.

Not tested: Odoo behind a proxy or with extra modules on its login page; Orca on a desktop, and tabs that a desktop shows for a server; other SSH servers than
OpenSSH 9.6, the hour after which files are removed (only an earlier end by the rule), a real cluster (the manifest is only checked against the schemas), arm64 (the image is for amd64), and user
namespaces on desktop systems.

`tests/memory.rs` searches the memory of its own process for a secret after use. The gate, the check at the moment of filling
in, the order of the last check, the base address, the WebSocket block, the WebRTC flag, the bare environment, the binding of
the session to the connection, its end with the last tab, the check of the relying party, the removal of the key, the gate for
passkeys, the counter, the flags, the checks of documents, frames and service workers, the limit of signatures, the block on
fetching ahead, its check at the start, the block on HTTP/2 and on the old prerender, the allocator and the killing of the browser were each removed once to see that a
test fails. The same was done with the checks of the SSH agent (binding, session, server, key, algorithm, SHA-1, uses, size of a message), the modes, the removal of
files, and the checks of a TLS item, and with the checks of the sign-in over HTTP.

The leak check for MCP output uses the same encoder list as the scrubber, so an encoding unknown to both would be missed.

## 13. Phases

1. **Done:** workspace, stdio server, vault client, policy, sign-in with password and TOTP, tests.
2. **Done:** passkey sign-in; daemon with HTTP and idle lock; container image with a network filter; CI with dependency and
   license checks. Next: a try on a real cluster; codes split over several boxes; login forms in frames.
   Also to do: more tests of response headers, links and popups as ways past the gate; a
   directory whose `lock.new` has no mark, because the process was killed between making and marking the file, is never removed.
   In progress: sign-in over HTTP instead of the private browser. **Done:** Odoo, DevTools and Orca, also from a server elsewhere (`connect`). Next: Authentik; plain login forms;
   then Chrome, `agent-browser` and the seccomp profile can go.
3. **Done:** SSH agent; TLS files. Next: attachments; approval by a person for chosen items.
4. HTTP API and command line; Windows (only `connect` so far) and macOS builds; outside security review before a stable release.
