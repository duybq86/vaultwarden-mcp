// Runs in an isolated world. Built-ins are pristine here; prototype getters are used where a form control or an image
// with a chosen name could shadow a property of the form or of the document.
function (op, allowed, value) {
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

  const pick = { username: user, password: passwords[0], otp: otps[0] };
  const buttonOf = (e) => {
    const root = e.form || e.closest("[role=form], dialog, main, section") || document.body;
    const b = all(root, "button, input[type=submit], input[type=image]").filter(usable);
    return b.find((x) => x.type === "submit" || x.type === "image") || (b.length === 1 ? b[0] : undefined);
  };
  // Where the browser itself would send the form.
  const unsafe = (e) => {
    if (!e.form) return false;
    const b = buttonOf(e);
    const own = (n, f) => (b && b.form === e.form && attr(b, f)) || attr(e.form, n);
    let to;
    try {
      to = new URL(own("action", "formaction") || location.href, location.href);
    } catch {
      return true;
    }
    return !allowed.includes(to.origin) || (own("method", "formmethod") || "").toLowerCase() === "get";
  };

  if (op === "probe") {
    return {
      href: location.href,
      ready: document.readyState === "complete",
      user: !!user,
      passwords: passwords.length,
      otps: otps.length,
      marked: globalThis.vaultusherMark || 0,
    };
  }
  if (op === "clear") {
    for (const e of all(document, "input"))
      if (e.type === "password" || isOtp(e) || e.vaultusher) e.value = "";
    return true;
  }
  // This check and the write below happen in one turn of the event loop: the document cannot change in between.
  if (self !== top || self.origin !== location.origin || !allowed.includes(location.origin)) return "origin";
  const [what, secret] = op.split(":")[1] === "username" ? ["username", false] : [op.split(":")[1], true];
  const e = pick[what];
  if (!e) return "gone";
  if (secret && unsafe(e)) return "unsafe";
  if (op.startsWith("fill:")) {
    e.focus();
    e.value = value;
    e.vaultusher = true;
    e.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText" }));
    e.dispatchEvent(new Event("change", { bubbles: true }));
    return "ok";
  }
  if (op.startsWith("submit:")) {
    globalThis.vaultusherMark = (globalThis.vaultusherMark || 0) + 1;
    const b = buttonOf(e);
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
