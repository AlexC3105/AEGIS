// AEGIS partner console front end. Plain JavaScript, no framework, no external requests.
// Every value from the server is rendered with textContent. No innerHTML with data.
"use strict";

(function () {
  const HEADERS = { "X-AEGIS-Console": "1", "Content-Type": "application/json" };
  const POLL_MS = 1000;
  let config = null;
  let pollTimer = null;
  let pollToken = 0;

  function $(id) { return document.getElementById(id); }

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") n.className = v;
        else if (k === "text") n.textContent = v;
        else n.setAttribute(k, v === true ? "" : String(v));
      }
    }
    for (const kid of kids) {
      if (kid === null || kid === undefined) continue;
      n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function show(target, ...nodes) { clear(target); for (const x of nodes) target.append(x); }

  function ts(ms) {
    if (typeof ms !== "number") return "not set";
    return new Date(ms).toISOString().replace("T", " ").replace(".000Z", " UTC").replace(/\.\d{3}Z$/, " UTC");
  }

  async function api(method, path, body) {
    const opts = { method, headers: HEADERS, credentials: "same-origin", cache: "no-store" };
    if (body !== undefined) opts.body = JSON.stringify(body);
    let res;
    try {
      res = await fetch(path, opts);
    } catch (e) {
      return { ok: false, status: 0, data: { error: { code: "network", message: "The console server did not answer" } } };
    }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    return { ok: res.ok, status: res.status, data };
  }

  function errorBox(r) {
    const e = (r.data && r.data.error) || {};
    const parts = [e.message || "Request failed"];
    const meta = ["Console HTTP " + r.status];
    if (e.code) meta.push("code " + e.code);
    if (typeof e.backend_http_status === "number") meta.push("backend HTTP " + e.backend_http_status);
    return el("div", { class: "err", role: "alert", "data-error-code": e.code || "unknown" },
      el("p", { text: parts.join(" ") }),
      el("p", { class: "mono", text: meta.join(", ") }));
  }

  function okBox(...kids) { return el("div", { class: "ok" }, ...kids); }

  function kv(pairs) {
    const dl = el("dl", { class: "kv" });
    for (const [k, v, attrs] of pairs) {
      dl.append(el("dt", { text: k }));
      dl.append(el("dd", attrs || null, v instanceof Node ? v : String(v)));
    }
    return dl;
  }

  async function busy(button, target, fn) {
    const label = button.textContent;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    button.textContent = label + " (working)";
    if (target) show(target, el("p", { class: "loading", text: "Working" }));
    try { await fn(); } finally {
      button.disabled = false;
      button.removeAttribute("aria-busy");
      button.textContent = label;
    }
  }

  function partner() {
    const r = document.querySelector('input[name="partner"]:checked');
    return r ? r.value : null;
  }

  function hex32(v) { return /^[0-9a-fA-F]{32}$/.test(v.trim()); }

  function requireHex(input, what, out) {
    if (hex32(input.value)) { input.removeAttribute("aria-invalid"); return true; }
    input.setAttribute("aria-invalid", "true");
    show(out, el("div", { class: "err", role: "alert", "data-error-code": "client_validation" },
      el("p", { text: what + " must be 32 hexadecimal characters" })));
    input.focus();
    return false;
  }

  // Banner modes: "off", "demo" (trusted demonstration-profile assertion) or "rejected"
  // (the assertion was not trusted in this context, so it is never a demonstration result).
  function setBanner(mode) {
    const b = $("demo-banner");
    b.hidden = mode !== "demo" && mode !== "rejected";
    b.classList.toggle("rejected", mode === "rejected");
    b.dataset.mode = mode;
    $("banner-demo").hidden = mode !== "demo";
    $("banner-rejected").hidden = mode !== "rejected";
  }

  // ------------------------------------------------------------------ configuration

  async function loadConfig() {
    const r = await api("GET", "/api/config");
    if (!r.ok) {
      show($("partner-options"), errorBox(r));
      return;
    }
    config = r.data;
    $("cfg-profiles").textContent = config.accepted_profiles.join(", ") +
      (config.demo_profile_accepted ? " (demonstration accepted by explicit setting)" : " (strict only)");
    $("cfg-kid").textContent = config.pinned_kid;
    $("cfg-issuer").textContent = config.issuer;
    $("cfg-backend").textContent = config.backend_base_url;
    $("cp-dir").textContent = "Retained in the console state directory (owner-only, outside the repository).";
    const box = $("partner-options");
    clear(box);
    config.partners.forEach((p, i) => {
      const id = "partner-" + i;
      const input = el("input", { type: "radio", name: "partner", id, value: p.name, checked: i === 0 });
      input.addEventListener("change", () => stopPolling());
      box.append(el("label", { for: id }, input, p.name + " ", el("span", { class: "mono muted", text: "(" + p.partner_id_hex.slice(0, 8) + ")" })));
    });
  }

  // ------------------------------------------------------------------ partner actions

  function newUser() {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    $("enroll-user").value = hex;
    $("ch-user").value = hex;
  }

  async function onEnroll(ev) {
    ev.preventDefault();
    const out = $("enroll-out");
    const user = $("enroll-user");
    if (!requireHex(user, "User id", out)) return;
    await busy(ev.submitter || ev.target.querySelector("button[type=submit]"), out, async () => {
      const r = await api("POST", "/api/enrollments", { partner: partner(), user_id_hex: user.value.trim() });
      if (!r.ok) { show(out, errorBox(r)); return; }
      if (!$("ch-user").value) $("ch-user").value = r.data.user_id_hex;
      show(out, okBox(
        el("p", { text: "Enrollment code for " + r.data.partner + ". Single use. Give it to the simulated device." }),
        el("code", { class: "code-big", id: "enroll-code", text: r.data.enrollment_code }),
        kv([["User id", r.data.user_id_hex, { class: "mono" }], ["Expires", ts(r.data.expires_at_ms)]])));
    });
  }

  function syncAmount() {
    const t = $("ch-type").value;
    const needs = t === "payment" || t === "atm_withdrawal";
    $("amount-row").hidden = !needs;
  }

  async function onChallenge(ev) {
    ev.preventDefault();
    const out = $("challenge-err");
    if (!requireHex($("ch-user"), "User id", out)) return;
    if (!requireHex($("ch-device"), "Device id", out)) return;
    const body = {
      partner: partner(),
      user_id_hex: $("ch-user").value.trim(),
      device_id_hex: $("ch-device").value.trim(),
      intent_type: $("ch-type").value,
      party: $("ch-party").value,
    };
    if (!$("amount-row").hidden) {
      const a = Number($("ch-amount").value);
      if (!Number.isInteger(a) || a < 1) {
        $("ch-amount").setAttribute("aria-invalid", "true");
        show(out, el("div", { class: "err", role: "alert" }, el("p", { text: "Amount must be a positive whole number of minor units" })));
        $("ch-amount").focus();
        return;
      }
      $("ch-amount").removeAttribute("aria-invalid");
      body.amount_minor_units = a;
      body.currency = $("ch-currency").value;
    }
    stopPolling();
    show($("result"), el("p", { class: "loading", text: "Issuing challenge" }));
    await busy(ev.submitter || ev.target.querySelector("button[type=submit]"), out, async () => {
      const r = await api("POST", "/api/challenges", body);
      if (!r.ok) {
        clear(out);
        setBanner("off");
        renderRefused(r);
        return;
      }
      clear(out);
      for (const id of ["status-device", "revoke-device", "suspend-device"]) {
        if (!$(id).value) $(id).value = body.device_id_hex;
      }
      $("lookup-id").value = r.data.challenge_id_hex;
      setBanner("off");
      renderPending(r.data);
      startPolling(r.data.partner, r.data.challenge_id_hex);
    });
  }

  function renderRefused(r) {
    const e = (r.data && r.data.error) || {};
    const nodes = [el("h3", { text: "Challenge not issued" }), errorBox(r)];
    if (e.code === "challenge_refused") {
      nodes.push(labelTable("Assurance labels", [
        ["enrollment", "Enrollment authorization", pill("refused", "fail"), "The selected partner has no active link to this user and device"],
      ]));
      nodes.push(el("p", { class: "hint", text: "Revocation is a device lifecycle state. Check it in the Local demo operator section. It is never shown as a trust outcome." }));
    }
    if (e.code === "backend_challenge_inconsistent") {
      nodes.push(el("p", { class: "err", id: "inconsistent-note", text: "The backend returned a challenge that does not match the intent this console requested. Nothing was retained, nothing is polled and nothing can be approved for it." }));
    }
    show($("result"), el("div", { id: "result-card", "data-state": "refused", "data-refusal": e.code || "unknown" }, ...nodes));
  }

  function intentBlock(d) {
    const i = d.intent || {};
    const pairs = [
      ["Title", i.title || ""],
      ["Body", i.body || ""],
      ["Intent type", i.intent_type || ""],
    ];
    if (i.amount) pairs.push(["Amount", i.amount.formatted || (i.amount.value_minor_units + " " + i.amount.currency)]);
    if (i.party) pairs.push(["Party", i.party]);
    return el("div", null,
      el("h3", { text: "Intent" }),
      el("p", { class: "hint", text: "Decoded by the console from its own retained canonical challenge bytes. The display matches the signed fields." }),
      kv(pairs));
  }

  function idBlock(d) {
    return kv([
      ["Partner", d.partner],
      ["Challenge id", d.challenge_id_hex, { class: "mono", id: "challenge-id" }],
      ["User id", d.user_id_hex, { class: "mono" }],
      ["Device id", d.device_id_hex, { class: "mono" }],
      ["Issued", ts(d.issued_at_ms)],
      ["Expires", ts(d.expires_at_ms)],
    ]);
  }

  function renderPending(d) {
    const left = Math.max(0, Math.round((d.expires_at_ms - (d.now_ms || Date.now())) / 1000));
    const expired = d.state === "expired_undecided";
    show($("result"), el("div", { id: "result-card", "data-state": d.state },
      el("h3", { text: expired ? "Challenge expired without a decision" : "Waiting for the device decision" }),
      el("p", { id: "pending-status", class: expired ? "err" : "loading" },
        expired ? "No assertion was issued before expiry." : "Pending. About " + left + " seconds left. Checking every second."),
      idBlock(d),
      intentBlock(d)));
  }

  // Scrollable table wrapper, keyboard reachable and named after its caption.
  function wrap(name, table) {
    return el("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": name }, table);
  }

  function pill(text, kind) { return el("span", { class: "pill " + kind, text }); }

  function labelTable(caption, rows) {
    const tb = el("tbody", { role: "rowgroup" });
    for (const [key, name, value, detail] of rows) {
      // Explicit roles keep table semantics when narrow screens stack the cells.
      tb.append(el("tr", { "data-label": key, role: "row" },
        el("th", { scope: "row", role: "rowheader", text: name }),
        el("td", { "data-value": "", role: "cell" }, value),
        el("td", { class: "detail", role: "cell" }, detail || "")));
    }
    return wrap(caption,
      el("table", { class: "stack", role: "table" },
        el("caption", { text: caption }),
        el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, el("th", { scope: "col", role: "columnheader", text: "Label" }), el("th", { scope: "col", role: "columnheader", text: "Value" }), el("th", { scope: "col", role: "columnheader", text: "Detail" }))),
        tb));
  }

  function checkPill(c) {
    const good = c.status === "pass" || c.status === "authorized";
    return pill(c.status, good ? "pass" : "fail");
  }

  function renderDecided(d) {
    const ev = d.evaluation;
    const s = ev.signed;
    const trusted = ev.payload_trusted === true;
    setBanner(!trusted ? "rejected" : (ev.demo_banner ? "demo" : "off"));
    const unsigned = "Not shown. The signature did not verify";
    // Signed values from an untrusted payload are always neutral and marked as not used,
    // never with pass, warn or fail styling.
    const signedVal = (v, kind) => {
      if (!s) return el("span", { class: "muted", text: unsigned });
      if (!trusted) return el("span", { class: "pill untrusted", "data-trust": "untrusted", text: v + " (untrusted, not used)" });
      return pill(v, kind || "neutral");
    };
    const outcomeKind = s && s.policy_outcome === "denied" ? "fail" : (s && s.policy_outcome === "verified" ? "pass" : "warn");
    const expired = d.assertion_expired === true;
    const rows = [
      ["signature", "Signature verification", checkPill(ev.signature_verification), ev.signature_verification.detail],
      ["contextual", "Contextual verification", checkPill(ev.contextual_verification), ev.contextual_verification.detail],
      ["enrollment", "Enrollment authorization", checkPill(ev.enrollment_authorization), ev.enrollment_authorization.detail],
      ["intent", "Intent verification", checkPill(ev.intent_verification), ev.intent_verification.detail],
      ["hardware", "Hardware assurance", signedVal(s && s.hardware_assurance), "Attestation is not verified in this edition"],
      ["user_verification", "User-verification assurance", signedVal(s && s.user_verification_assurance), "The server cannot prove a biometric or OS user verification took place"],
      ["outcome", "Policy outcome", signedVal(s && s.policy_outcome, outcomeKind), s ? "Reason " + s.outcome_reason : ""],
      ["profile", "Demonstration profile", signedVal(s && s.demonstration_profile, s && s.demonstration_profile === "portfolio-demo-v1" ? "warn" : "neutral"), "Accepted by this console " + d.accepted_profiles.join(", ")],
    ];
    const nodes = [
      el("h3", { text: "Assertion received" }),
      el("div", { class: "decision", id: "partner-decision", "data-decision": ev.partner_decision, "data-assertion-expired": String(expired) },
        el("p", { class: "hint", text: "Synthetic partner decision, computed from the verified payload only" }),
        el("p", { class: "what", text: ev.partner_decision }),
        expired ? el("p", { class: "expired-note", id: "assertion-expired", text: "Assertion expired, decision no longer current. Expired at " + ts(d.assertion_expires_at_ms) + "." }) : null),
    ];
    if (ev.demo_banner && trusted) {
      nodes.push(el("div", { class: "inline-demo", id: "inline-demo" },
        el("p", { text: "Demonstration profile portfolio-demo-v1. Hardware not verified. Not a production approval." })));
    }
    if (!trusted) {
      nodes.push(el("p", { class: "err", id: "untrusted-note", text: s
        ? "Assertion rejected. It was not accepted in this context. Signed values below are shown for inspection only, marked untrusted and not used."
        : "Assertion rejected. The signature did not verify, so no signed value is shown." }));
    }
    nodes.push(labelTable("Assurance labels computed by this console", rows));
    nodes.push(el("p", { class: "hint", text: "Revocation is a device lifecycle state, shown in the Local demo operator section. It is never a fourth outcome." }));
    nodes.push(kv([
      ["Evaluated", ts(ev.evaluated_at_ms)],
      ["Assertion id", s ? s.assertion_id : "not shown", { class: "mono" }],
      ["Assertion expires", s ? ts(s.expires_at) + (expired ? " (expired)" : "") + (trusted ? "" : " (untrusted, not used)") : "not shown", { id: "assertion-expires" }],
    ]));
    nodes.push(idBlock(d));
    nodes.push(intentBlock(d));
    show($("result"), el("div", { id: "result-card", "data-state": "decided", "data-trusted": String(trusted), "data-assertion-expired": String(expired) }, ...nodes));
  }

  function stopPolling() {
    pollToken += 1;
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  }

  function startPolling(p, id) {
    stopPolling();
    const mine = pollToken;
    const tick = async () => {
      if (mine !== pollToken) return;
      const r = await api("GET", "/api/challenges/" + encodeURIComponent(id) + "?partner=" + encodeURIComponent(p));
      if (mine !== pollToken) return;
      if (!r.ok) {
        show($("result"), el("div", { id: "result-card", "data-state": "error" }, el("h3", { text: "Result unavailable" }), errorBox(r)));
        return;
      }
      if (r.data.state === "decided") {
        renderDecided(r.data);
        // Fetch the cached decision again once the signed assertion expires, so the result
        // is marked as no longer current. The server compares against its own clock.
        const d = r.data;
        if (d.assertion_expired === false && typeof d.assertion_expires_at_ms === "number" && typeof d.now_ms === "number") {
          pollTimer = setTimeout(tick, Math.max(0, d.assertion_expires_at_ms - d.now_ms) + 300);
        }
        return;
      }
      renderPending(r.data);
      if (r.data.state === "pending") pollTimer = setTimeout(tick, POLL_MS);
    };
    tick();
  }

  async function onLookup(ev) {
    ev.preventDefault();
    const input = $("lookup-id");
    if (!requireHex(input, "Challenge id", $("result"))) return;
    setBanner("off");
    show($("result"), el("p", { class: "loading", text: "Working" }));
    startPolling(partner(), input.value.trim().toLowerCase());
  }

  async function onSuspend(ev) {
    ev.preventDefault();
    const out = $("suspend-out");
    const dev = $("suspend-device");
    if (!requireHex(dev, "Device id", out)) return;
    await busy(ev.submitter || ev.target.querySelector("button[type=submit]"), out, async () => {
      const r = await api("POST", "/api/links/suspend", { partner: partner(), device_id_hex: dev.value.trim() });
      if (!r.ok) { show(out, errorBox(r)); return; }
      show(out, okBox(el("p", { text: "Link suspended for " + r.data.partner + "." })));
    });
  }

  // ------------------------------------------------------------------ operator

  async function onStatus(ev) {
    ev.preventDefault();
    const out = $("status-out");
    const dev = $("status-device");
    if (!requireHex(dev, "Device id", out)) return;
    await busy(ev.submitter || ev.target.querySelector("button[type=submit]"), out, async () => {
      const r = await api("GET", "/api/operator/devices/" + dev.value.trim());
      if (!r.ok) { show(out, errorBox(r)); return; }
      const d = r.data;
      const tb = el("tbody");
      for (const l of d.links) {
        tb.append(el("tr", null,
          el("td", { text: l.partner || "unknown partner" }),
          el("td", { text: l.status }),
          el("td", { text: ts(l.updated_at_ms) })));
      }
      show(out,
        kv([
          ["Lifecycle state", pill(d.lifecycle_state, d.lifecycle_state === "revoked" ? "fail" : "pass"), { id: "lifecycle-state", "data-state": d.lifecycle_state }],
          ["Revoked at", d.revoked_at_ms ? ts(d.revoked_at_ms) : "not revoked"],
          ["Revocation reason", d.revocation_reason || "none"],
          ["Enrolled", ts(d.enrolled_at_ms)],
          ["Hardware assurance", d.hardware_assurance],
        ]),
        wrap("Partner links", el("table", null,
          el("caption", { text: "Partner links" }),
          el("thead", null, el("tr", null, el("th", { scope: "col", text: "Partner" }), el("th", { scope: "col", text: "Link status" }), el("th", { scope: "col", text: "Updated" }))),
          tb)));
    });
  }

  async function onRevoke(ev) {
    ev.preventDefault();
    const out = $("revoke-out");
    const dev = $("revoke-device");
    if (!requireHex(dev, "Device id", out)) return;
    if (!$("revoke-confirm").checked) {
      show(out, el("div", { class: "err", role: "alert" }, el("p", { text: "Confirm that revocation cannot be undone" })));
      $("revoke-confirm").focus();
      return;
    }
    await busy(ev.submitter || ev.target.querySelector("button[type=submit]"), out, async () => {
      const r = await api("POST", "/api/operator/devices/" + dev.value.trim() + "/revoke", { reason: $("revoke-reason").value });
      if (!r.ok) { show(out, errorBox(r)); return; }
      $("revoke-confirm").checked = false;
      show(out, okBox(el("p", { id: "revoke-done", text: "Device lifecycle state is now revoked, at " + ts(r.data.revoked_at_ms) + "." })));
    });
  }

  async function onAuditVerify(ev) {
    const out = $("audit-out");
    await busy(ev.currentTarget, out, async () => {
      const r = await api("GET", "/api/operator/audit/verify");
      if (!r.ok) { show(out, errorBox(r)); return; }
      const d = r.data;
      show(out, kv([
        ["Chain", pill(d.valid ? "valid" : "invalid", d.valid ? "pass" : "fail"), { id: "audit-valid", "data-valid": String(d.valid) }],
        ["Entries", d.entries],
        ["Head", d.head_hex, { class: "mono" }],
        ["Problem", d.problem || "none"],
      ]), el("p", { class: "hint", text: d.note }));
    });
  }

  async function onAuditTail(ev) {
    const out = $("audit-out");
    await busy(ev.currentTarget, out, async () => {
      const r = await api("GET", "/api/operator/audit/tail?limit=8");
      if (!r.ok) { show(out, errorBox(r)); return; }
      const tb = el("tbody");
      for (const rec of r.data.records) {
        tb.append(el("tr", null,
          el("td", { class: "nowrap", text: rec.idx }),
          el("td", { class: "nowrap", text: rec.event_type }),
          el("td", { class: "nowrap", text: ts(rec.recorded_at_ms) }),
          el("td", null, el("code", { text: JSON.stringify(rec.event) }))));
      }
      show(out, wrap("Most recent audit entries", el("table", { id: "audit-tail-table" },
        el("caption", { text: "Most recent audit entries" }),
        el("thead", null, el("tr", null, el("th", { scope: "col", text: "Index" }), el("th", { scope: "col", text: "Event" }), el("th", { scope: "col", text: "Recorded" }), el("th", { scope: "col", text: "Content" }))),
        tb)));
    });
  }

  async function onCheckpointNew(ev) {
    const out = $("cp-out");
    await busy(ev.currentTarget, out, async () => {
      const r = await api("POST", "/api/operator/checkpoints", {});
      if (!r.ok) { show(out, errorBox(r)); return; }
      show(out, okBox(el("p", { id: "cp-retained", text: "Signed checkpoint retained. Signature verified with the pinned key." }),
        kv([["File", r.data.retained_as, { class: "mono" }], ["Index", r.data.index], ["Head", r.data.head_hex, { class: "mono" }], ["Time", ts(r.data.time_ms)]])));
    });
  }

  async function onCheckpointCompare(ev) {
    const out = $("cp-out");
    await busy(ev.currentTarget, out, async () => {
      const r = await api("GET", "/api/operator/checkpoints");
      if (!r.ok) { show(out, errorBox(r)); return; }
      if (!r.data.checkpoints.length) { show(out, el("p", { class: "muted", text: "No retained checkpoints yet." })); return; }
      const tb = el("tbody");
      for (const c of r.data.checkpoints) {
        const kind = c.comparison === "match" ? "pass" : "fail";
        tb.append(el("tr", { "data-comparison": c.comparison },
          el("td", { text: c.index }),
          el("td", null, pill(c.signature, c.signature === "pass" ? "pass" : "fail")),
          el("td", null, pill(c.comparison.replace("_", " "), kind)),
          el("td", null, el("code", { text: (c.head_hex || "").slice(0, 16) }))));
      }
      show(out, wrap("Retained checkpoints", el("table", { id: "cp-table" },
        el("caption", { text: "Retained checkpoints against the current chain head at each index" }),
        el("thead", null, el("tr", null, el("th", { scope: "col", text: "Index" }), el("th", { scope: "col", text: "Signature" }), el("th", { scope: "col", text: "Comparison" }), el("th", { scope: "col", text: "Head prefix" }))),
        tb)));
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("new-user").addEventListener("click", newUser);
    $("enroll-form").addEventListener("submit", onEnroll);
    $("challenge-form").addEventListener("submit", onChallenge);
    $("ch-type").addEventListener("change", syncAmount);
    $("lookup-form").addEventListener("submit", onLookup);
    $("suspend-form").addEventListener("submit", onSuspend);
    $("status-form").addEventListener("submit", onStatus);
    $("revoke-form").addEventListener("submit", onRevoke);
    $("audit-verify").addEventListener("click", onAuditVerify);
    $("audit-tail").addEventListener("click", onAuditTail);
    $("cp-new").addEventListener("click", onCheckpointNew);
    $("cp-compare").addEventListener("click", onCheckpointCompare);
    syncAmount();
    loadConfig();
  });
})();
