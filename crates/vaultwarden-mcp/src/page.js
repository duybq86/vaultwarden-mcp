// Runs in an isolated world. Built-ins are pristine here; prototype getters are used where a form control or an image
// with a chosen name could shadow a property of the form or of the document.
function (op, rules, value) {
  const attr = (e, n) => Element.prototype.getAttribute.call(e, n);
  const all = (root, sel) =>
    Array.from((root === document ? Document : Element).prototype.querySelectorAll.call(root, sel));
  const text = (e) =>
    ["autocomplete", "name", "id", "placeholder", "aria-label"].map((n) => attr(e, n) || "").join(" ").toLowerCase();
  const usable = (e) => {
    const s = getComputedStyle(e);
    const r = e.getBoundingClientRect();
    return !e.disabled && !e.readOnly && s.visibility === "visible" && s.display !== "none" && r.width > 1 && r.height > 1;
  };
  const inputs = all(document, "input").filter(usable);
  const auto = (e) => (attr(e, "autocomplete") || "").toLowerCase();
  const plain = (e) => ["text", "email", "tel", "number", "url"].includes(e.type);
  const isOtp = (e) =>
    auto(e).includes("one-time-code") ||
    (plain(e) &&
      /\b(otp|totp|2fa|mfa|tfa|passcode)\b|one.?time|two.?factor|(auth\w*|verification|security|login).?code|(^|\s)code(\s|$)/.test(
        text(e).replace(/[_-]/g, " "),
      ));
  const otps = inputs.filter(isOtp);
  const passwords = inputs.filter((e) => e.type === "password" && !isOtp(e));
  const named = (e) => /user|login|e.?mail|account|identifier/.test(text(e)) || e.type === "email";
  const users = inputs.filter(
    (e) => plain(e) && !isOtp(e) && (passwords.length === 0 || e.form === passwords[0].form),
  );
  const user =
    users.find((e) => /username|email/.test(auto(e))) ||
    users.find(named) ||
    (passwords.length === 1
      ? users.filter((e) => e.compareDocumentPosition(passwords[0]) & Node.DOCUMENT_POSITION_FOLLOWING).pop()
      : undefined);

  // A button or link that starts a sign-in with a passkey, by its words. Short texts only: a paragraph that mentions
  // passkeys is no button.
  const label = (e) =>
    [e.textContent, ...["value", "aria-label", "title", "id", "name"].map((n) => attr(e, n))]
      .map((t) => (t || "").replace(/[\s_-]+/g, " ").trim())
      .filter((t) => t.length < 80)
      .join(" | ")
      .toLowerCase();
  const passkeys = all(document, "button, a[href], [role=button], input[type=button], input[type=submit]").filter((e) => {
    const l = label(e);
    return (
      /pass ?key|web ?authn|fido2?\b|security key/.test(l) &&
      !/creat|\badd\b|regist|enrol|set ?up|manage|delete|remove|learn|what|about|help/.test(l) &&
      usable(e)
    );
  });

  const offers = passkeys.some((e) => /\b(sign|log|use|with|continue|verify|unlock)\b/.test(label(e)));

  const pick = { username: user, password: passwords[0], otp: otps[0], passkey: passkeys[0] };
  const buttonOf = (e) => {
    const root = e.form || e.closest("[role=form], dialog, main, section") || document.body;
    const b = all(root, "button, input[type=submit], input[type=image]").filter(usable);
    return b.find((x) => x.type === "submit" || x.type === "image") || (b.length === 1 ? b[0] : undefined);
  };
  const here = () =>
    self === top &&
    self.origin === location.origin &&
    rules.some(
      (r) =>
        r.origin === location.origin &&
        (r.kind === "origin" || (r.kind === "exact" ? location.href === r.url : location.href.startsWith(r.url))),
    );
  // The attribute that counts: the button can override the form.
  const from = (e, n, f) => {
    const b = buttonOf(e);
    return b && b.form === e.form && Element.prototype.hasAttribute.call(b, f) ? [b, f] : [e.form, n];
  };
  const methodOf = (e) => (attr(...from(e, "method", "formmethod")) || "").toLowerCase();
  // Pages that send with a script often name no method. Should the script fail, the browser would put the password in
  // the address; naming POST prevents that and changes nothing for the script.
  const namePost = (e) => {
    if (e.form && !["get", "dialog", "post"].includes(methodOf(e)))
      Element.prototype.setAttribute.call(...from(e, "method", "formmethod"), "post");
  };
  // Where the browser itself would send the form, judged the way the browser does it: a relative address counts from the
  // base address of the document, and an empty one means the document.
  const unsafe = (e) => {
    if (!e.form) return false;
    const base = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI").get.call(document);
    let to;
    try {
      to = new URL((attr(...from(e, "action", "formaction")) || "").trim() || location.href, base);
    } catch {
      return true;
    }
    return methodOf(e) !== "post" || !rules.some((r) => r.origin === to.origin);
  };
  // The last word before a value is written or sent. It only reads, so no code of the page can run from here on. Focusing
  // a field and setting an attribute do run such code (event handlers, custom elements): do that before.
  const refusal = (e, secret) => {
    if (!here()) return "origin";
    if (!e.isConnected || e.ownerDocument !== document) return "gone";
    return secret && unsafe(e) ? "unsafe" : undefined;
  };

  if (op === "probe") {
    return {
      href: location.href,
      ready: document.readyState === "complete",
      user: !!user,
      passwords: passwords.length,
      otps: otps.length,
      passkey: passkeys.length > 0,
      offers,
      // the button that was pressed is still there: the same page still asks for the passkey
      waiting: !!globalThis.vaultwardenMcpPressed?.isConnected && usable(globalThis.vaultwardenMcpPressed),
      marked: globalThis.vaultwardenMcpMark || 0,
    };
  }
  const what = op.split(":")[1];
  const secret = what === "password" || what === "otp";
  const e = pick[what];
  if (!e) return here() ? "gone" : "origin";
  if (op.startsWith("fill:")) {
    e.focus();
    if (secret) namePost(e);
    const no = refusal(e, secret);
    if (no) return no;
    e.value = value;
    e.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText" }));
    e.dispatchEvent(new Event("change", { bubbles: true }));
    return "ok";
  }
  if (op.startsWith("submit:")) {
    if (secret) namePost(e);
    const no = refusal(e, secret);
    if (no) return no;
    globalThis.vaultwardenMcpMark = (globalThis.vaultwardenMcpMark || 0) + 1;
    const b = what === "passkey" ? (globalThis.vaultwardenMcpPressed = e) : buttonOf(e);
    if (b) b.click();
    else if (e.form) e.form.requestSubmit ? HTMLFormElement.prototype.requestSubmit.call(e.form) : 0;
    else {
      e.focus();
      return "enter";
    }
    return "ok";
  }
  return "gone";
}
