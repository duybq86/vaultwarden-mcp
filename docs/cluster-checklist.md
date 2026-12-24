# First run on a cluster, with browsers

This is for [the example with two browsers in the pod](../deploy/kubernetes-with-browsers.yaml). It was never run on a cluster. Go through this list in order, and stop at
the first step that does not give what it says. Names are those of the example. They are all in the namespace `vaultwarden-mcp`.

## Before

- [ ] **A test account.** A Vaultwarden account of its own, with one item for a site made for tests, and an account with few rights on
      that site. No access to anything real.
- [ ] **The seccomp profile** is on every node that may run the pod: `deploy/seccomp.json` as
      `/var/lib/kubelet/seccomp/profiles/vaultwarden-mcp.json`. If only some nodes have it, add a `nodeSelector`.
- [ ] **The nodes allow user namespaces** for programs without root. Some systems forbid them (`user.max_user_namespaces = 0`, or
      `kernel.apparmor_restrict_unprivileged_userns = 1` on Ubuntu).
- [ ] **The vault has an https address** that the pod can reach. If it is private, add the rule for it at the end of the NetworkPolicy, and
      `ca_file` if its issuer is private.
- [ ] **The certificate** `vaultwarden-mcp-tls` exists, and the agent trusts its issuer.
- [ ] **No `--internal` and no `internal`** for the first run, so choose a test site on a public address.

## The network policy is enforced

Do this first: a cluster that ignores NetworkPolicy accepts it without a word. The image has `bash`, which can open connections.

```sh
try() { kubectl -n vaultwarden-mcp exec deploy/vaultwarden-mcp -c agent-browser -- timeout 5 bash -c "</dev/tcp/$1/$2" && echo open || echo closed; }
try example.com 443              # open
try 169.254.169.254 80           # closed: metadata of most clouds. Add those of your platform
try kubernetes.default.svc 443   # closed
try <address of a node> 10250    # closed
try <address of another pod> <port it listens on>   # closed
```

- [ ] All as noted. "closed" counts only for something that answers from a pod without a policy, so try it from one as well.
- [ ] From a pod **without** the label `vaultwarden-mcp.example.com/agent: "true"`, port 443 of the service `vaultwarden-mcp` is closed. From
      one with the label it is open.
- [ ] If names cannot be looked up, the cluster may use a name server on each node (often `169.254.20.10`). It needs an egress rule for that
      address, port 53 only.

This looks at the pod as a whole, past the proxy. Where the vault is on a private address, the pod can reach it: the policy says so.

## The pod

- [ ] It gets ready. A pod that runs but does not get ready has a daemon that does not answer; its log says why. A missing seccomp file shows in `kubectl -n vaultwarden-mcp describe pod`, a namespace that cannot be made or a wrong `vault-host`
      in `kubectl -n vaultwarden-mcp logs deploy/vaultwarden-mcp -c vaultwarden-mcp`.
- [ ] `kubectl -n vaultwarden-mcp exec deploy/vaultwarden-mcp -c agent-browser -- grep -E 'CapEff|NoNewPrivs|Seccomp:' /proc/1/status` shows no
      capabilities (all zeros), `1` and `2`.
- [ ] `https://vaultwarden-mcp.vaultwarden-mcp.svc/mcp` answers 401 without the token.

## What the agent's browser reaches

From the place of the agent, with the token. This goes through the browser and its proxy, as an agent would:

```js
const { chromium } = require("playwright"); // NODE_EXTRA_CA_CERTS names the issuer of the certificate
(async () => {
  const headers = { Authorization: `Bearer ${process.env.TOKEN}` };
  const b = await chromium.connectOverCDP("https://vaultwarden-mcp.vaultwarden-mcp.svc", { headers });
  const page = await (await b.newContext({ ignoreHTTPSErrors: true })).newPage();
  for (const url of process.argv.slice(2)) {
    const r = await page.goto(url, { timeout: 15000 }).then((r) => `OPEN ${r?.status()}`, (e) => e.message.split("\n")[0]);
    console.log(url, r);
  }
  await b.close();
})();
```

- [ ] Opens: `https://example.com/` and the test site.
- [ ] Does not open: the vault, by its name, by every other name it has (inside and outside the cluster) and by address, with the ports it
      listens on.
- [ ] Does not open: `http://169.254.169.254/` and the other metadata addresses of your platform, `https://kubernetes.default.svc/`, the
      addresses of a node, of the pod itself and of `127.0.0.1:8787` and `127.0.0.1:9222`.
- [ ] **Ways that the program cannot know.** Public names and addresses that lead back inside: load balancers and ingresses of
      your own, a NAT64 prefix of your network (try it with the address of the vault in it). What opens here and should not has to be closed in
      the network policy.
- [ ] `kubectl -n vaultwarden-mcp logs deploy/vaultwarden-mcp -c agent-browser` names what was refused (each once, and only the first 20).

From the agent's own pod the vault should be out of reach as well. That needs a network policy for that pod.

## A sign-in

- [ ] `web_login` with the test item gives `signed_in`, and the tab at `browser_endpoint` shows the account. If scripts are missing,
      the log line `hosts_refused` names their hosts for `load_from`.
- [ ] The logs of all three containers hold neither the password of the item, nor the master password, nor the token.

Only then open private sites, one at a time, with exact address and port, and run the previous section again after each. Afterwards delete
the namespace, and in Vaultwarden the device and the sessions of the test account.
