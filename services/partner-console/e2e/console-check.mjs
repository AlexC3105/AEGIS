// Headless browser check for aegis-partner-console (see docs/testing.md).
//
// Plain Node 22, no npm dependencies. Drives the system Chrome over the raw Chrome DevTools
// Protocol (--remote-debugging-port) and runs axe-core, loaded from a path given on the
// command line (never copied into the repository).
//
// Usage:
//   node console-check.mjs --target-dir <CARGO_TARGET_DIR> --axe <path/to/axe.min.js>
//        --evidence <dir> [--chrome <path>]
//
// It creates a mktemp work directory, runs `aegis-demo-backend init-dev` there, starts a strict
// backend and a demonstration-profile backend on loopback, a strict console and a console
// that explicitly accepts strict,portfolio-demo-v1, then drives scenarios A, B, C, E and F
// through the UI. The device side is the TEST ONLY software-key helper example
// `console_test_device` (not hardware-backed, no biometric or OS user verification).
// Screenshots go to <evidence>/screenshots and logs to <evidence>/logs.
//
// Review fixes: a third, strict-only console reaches the demonstration backend through a
// local tampering proxy written here with node:http. With tampering on, the proxy rewrites
// the challenge request (2500 USD at Synthetic Coffee Shop becomes 9999999 at Attacker Ltd)
// and the console must refuse the challenge (request matching). With tampering off, the strict console
// receives a demonstration assertion it does not accept, and every signed value must be
// shown neutral and marked untrusted, with a rejection banner (untrusted rendering). The cached decisions
// must then be marked once the signed assertion expires (assertion expiry).

import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import http from "node:http";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, all) => {
    if (a.startsWith("--")) acc.push([a.slice(2), all[i + 1]]);
    return acc;
  }, []),
);
const TARGET = args["target-dir"];
const AXE = args.axe;
const EVIDENCE = args.evidence;
const CHROME = args.chrome || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
if (!TARGET || !AXE || !EVIDENCE) {
  console.error("usage: node console-check.mjs --target-dir DIR --axe AXE_JS --evidence DIR [--chrome PATH]");
  process.exit(2);
}
const BACKEND_BIN = path.join(TARGET, "debug", "aegis-demo-backend");
const CONSOLE_BIN = path.join(TARGET, "debug", "aegis-partner-console");
const DEVICE_BIN = path.join(TARGET, "debug", "examples", "console_test_device");
const SHOTS = path.join(EVIDENCE, "screenshots");
const LOGS = path.join(EVIDENCE, "logs");
fs.mkdirSync(SHOTS, { recursive: true });
fs.mkdirSync(LOGS, { recursive: true });

const WORK = fs.mkdtempSync(path.join(os.tmpdir(), "aegis-console-check-"));
const transcript = [];
const results = [];
const axeResults = [];
const children = [];

function log(line) {
  const l = new Date().toISOString() + " " + line;
  transcript.push(l);
  console.log(l);
}

function check(scenario, what, expected, observed) {
  const pass = JSON.stringify(expected) === JSON.stringify(observed);
  results.push({ scenario, what, expected, observed, pass });
  log(`${pass ? "PASS" : "FAIL"} [${scenario}] ${what}: expected ${JSON.stringify(expected)} observed ${JSON.stringify(observed)}`);
  return pass;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
    s.on("error", reject);
  });
}

function startProc(name, bin, argv, env) {
  const out = fs.openSync(path.join(LOGS, `${name}.log`), "w");
  const p = spawn(bin, argv, { env: { ...process.env, ...env }, stdio: ["ignore", out, out] });
  children.push(p);
  log(`started ${name} pid ${p.pid}`);
  return p;
}

async function waitHttp(url, headers = {}) {
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(url, { headers });
      if (r.status < 500) return;
    } catch (e) { /* not up yet */ }
    await sleep(100);
  }
  throw new Error("timed out waiting for " + url);
}

function device(argv) {
  const out = execFileSync(DEVICE_BIN, argv, { encoding: "utf8" });
  const v = JSON.parse(out.trim().split("\n").pop());
  log("device helper: " + JSON.stringify(v));
  return v;
}

// ---------------------------------------------------------------------------- CDP client

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.events = [];
    ws.addEventListener("message", (m) => {
      const msg = JSON.parse(m.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method) {
        this.events.push(msg);
      }
    });
  }
  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    return new Cdp(ws);
  }
  send(method, params = {}) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
  async eval(expr) {
    const r = await this.send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error("page exception: " + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails.text));
    return r.result.value;
  }
}

let cdp;

async function launchChrome() {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "aegis-console-chrome-"));
  startProc("chrome", CHROME, [
    "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
    "--no-first-run", "--no-default-browser-check", "--disable-extensions",
    "--disable-background-networking", "--disable-sync", "--metrics-recording-only",
    "--disable-component-update", "--hide-scrollbars", "about:blank",
  ], {});
  const portFile = path.join(profile, "DevToolsActivePort");
  // A cold hosted runner can take well over 10 s to start Chrome. Wait up to 60 s for the
  // DevTools port file to exist and contain a port, then fail with a clear message.
  let port = "";
  for (let i = 0; i < 600 && !port; i++) {
    if (fs.existsSync(portFile)) port = fs.readFileSync(portFile, "utf8").split("\n")[0].trim();
    if (!port) await sleep(100);
  }
  if (!port) throw new Error("Chrome did not publish a DevTools port within 60 s");
  const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = list.find((t) => t.type === "page");
  cdp = await Cdp.connect(page.webSocketDebuggerUrl);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Log.enable");
  log(`chrome devtools on port ${port}, profile ${profile}`);
}

async function viewport(width, height = 900) {
  await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 600 });
}

async function navigate(url) {
  await cdp.send("Page.navigate", { url });
  await waitFor("document.readyState === 'complete' && !!document.querySelector('input[name=partner]')", 10000);
}

async function waitFor(expr, timeout = 15000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try { if (await cdp.eval(`Boolean(${expr})`)) return true; } catch (e) { /* retry */ }
    await sleep(100);
  }
  throw new Error("timed out waiting for " + expr);
}

async function screenshot(name) {
  const m = await cdp.send("Page.getLayoutMetrics");
  const w = Math.ceil(m.cssContentSize.width);
  const h = Math.ceil(m.cssContentSize.height);
  const r = await cdp.send("Page.captureScreenshot", {
    format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height: h, scale: 1 },
  });
  const file = path.join(SHOTS, name + ".png");
  fs.writeFileSync(file, Buffer.from(r.data, "base64"));
  log(`screenshot ${file} (${w}x${h})`);
}

const axeSource = fs.readFileSync(AXE, "utf8");

async function runAxe(state) {
  const loaded = await cdp.eval("typeof window.axe !== 'undefined'");
  if (!loaded) await cdp.eval(axeSource + "\n;true");
  const v = await cdp.eval(`axe.run(document, { resultTypes: ["violations"] }).then(r => r.violations.map(x => ({ id: x.id, impact: x.impact, help: x.help, nodes: x.nodes.length, targets: x.nodes.slice(0, 5).map(n => n.target.join(" ")) })))`);
  axeResults.push({ state, violations: v });
  const byImpact = {};
  for (const x of v) byImpact[x.impact] = (byImpact[x.impact] || 0) + 1;
  log(`axe [${state}] violations ${v.length} ${JSON.stringify(byImpact)}`);
  check("AXE", `no serious or critical violations in ${state}`, [], v.filter((x) => x.impact === "serious" || x.impact === "critical").map((x) => x.id));
  return v;
}

const q = (s) => JSON.stringify(s);
const setValue = (id, v) => cdp.eval(`(() => { const e = document.getElementById(${q(id)}); e.value = ${q(v)}; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); return true })()`);
const click = (id) => cdp.eval(`(() => { document.getElementById(${q(id)}).click(); return true })()`);
const submit = (id) => cdp.eval(`(() => { document.getElementById(${q(id)}).requestSubmit(); return true })()`);
const text = (sel) => cdp.eval(`(() => { const e = document.querySelector(${q(sel)}); return e ? e.textContent.trim() : null })()`);
const attr = (sel, a) => cdp.eval(`(() => { const e = document.querySelector(${q(sel)}); return e ? e.getAttribute(${q(a)}) : null })()`);
const choosePartner = (name) => cdp.eval(`(() => { const r = document.querySelector('input[name=partner][value=' + ${q(JSON.stringify(name))} + ']'); r.click(); return r.checked })()`);
const labelValue = (key) => text(`#result-card tr[data-label=${key}] td[data-value]`);
const bannerVisible = () => cdp.eval("!document.getElementById('demo-banner').hidden");

async function key(k, code, keyCode) {
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: k, code, windowsVirtualKeyCode: keyCode });
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: k, code, windowsVirtualKeyCode: keyCode });
}

// Enroll a fresh synthetic user with the selected partner through the UI, then enroll the
// test-only device with the displayed code.
async function enrollViaUi(base, partnerName, stateFile, backend) {
  await choosePartner(partnerName);
  await click("new-user");
  const user = await cdp.eval("document.getElementById('enroll-user').value");
  await submit("enroll-form");
  await waitFor("document.getElementById('enroll-code')");
  const code = await text("#enroll-code");
  const d = device(["enroll", "--base", backend, "--state", stateFile, "--code", code, "--user", user]);
  return { user, device: d.device_id_hex };
}

async function issueViaUi(user, dev) {
  await setValue("ch-user", user);
  await setValue("ch-device", dev);
  await setValue("ch-type", "payment");
  await setValue("ch-amount", "2500");
  await setValue("ch-currency", "USD");
  await setValue("ch-party", "Synthetic Coffee Shop");
  await submit("challenge-form");
  await waitFor("document.getElementById('result-card')");
  await waitFor("['pending','refused','error'].includes(document.getElementById('result-card').dataset.state)");
  return cdp.eval("document.getElementById('result-card').dataset.state");
}

async function decide(backend, stateFile, fixture) {
  const cid = await text("#challenge-id");
  device(["approve", "--base", backend, "--state", stateFile, "--challenge", cid, "--fixture", fixture]);
  await waitFor("document.getElementById('result-card') && document.getElementById('result-card').dataset.state === 'decided'");
  return cid;
}

// ---------------------------------------------------------------------------- main

async function main() {
  const cfg = path.join(WORK, "cfg");
  execFileSync(BACKEND_BIN, ["init-dev", "--dir", cfg], { env: { ...process.env, AEGIS_ISSUER: "aegis-local-dev" }, stdio: ["ignore", "pipe", "inherit"] });
  log(`init-dev in ${cfg} (tokens stay in that mktemp directory)`);
  const [pStrict, pDemo, cStrict, cDemo] = [await freePort(), await freePort(), await freePort(), await freePort()];
  const bStrict = `http://127.0.0.1:${pStrict}`;
  const bDemo = `http://127.0.0.1:${pDemo}`;
  const common = { AEGIS_CONFIG_DIR: cfg, AEGIS_ISSUER: "aegis-local-dev", RUST_LOG: "warn" };
  startProc("backend-strict", BACKEND_BIN, ["serve"], { ...common, AEGIS_BIND_ADDR: `127.0.0.1:${pStrict}`, AEGIS_ASSURANCE_PROFILE: "strict", AEGIS_DATABASE_URL: `sqlite://${WORK}/strict.db?mode=rwc` });
  startProc("backend-demo", BACKEND_BIN, ["serve"], { ...common, AEGIS_BIND_ADDR: `127.0.0.1:${pDemo}`, AEGIS_ASSURANCE_PROFILE: "portfolio-demo-v1", AEGIS_DATABASE_URL: `sqlite://${WORK}/demo.db?mode=rwc` });
  await waitHttp(bStrict + "/health");
  await waitHttp(bDemo + "/health");
  startProc("console-strict", CONSOLE_BIN, ["--bind", `127.0.0.1:${cStrict}`, "--base-url", bStrict, "--state-dir", path.join(WORK, "console-strict-state")], common);
  startProc("console-demo", CONSOLE_BIN, ["--bind", `127.0.0.1:${cDemo}`, "--base-url", bDemo, "--state-dir", path.join(WORK, "console-demo-state"), "--accept-profiles", "strict,portfolio-demo-v1"], common);
  // Tampering proxy in front of the demonstration backend (request matching) and untrusted rendering.
  const [pProxy, cProxy] = [await freePort(), await freePort()];
  const proxyState = { tamper: false, lastIssued: null };
  const proxySrv = http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      let body = Buffer.concat(chunks);
      if (proxyState.tamper && req.url === "/v1/challenges/request") {
        const v = JSON.parse(body.toString("utf8"));
        v.amount = { currency: "USD", value_minor_units: 9999999 };
        v.party = "Attacker Ltd";
        body = Buffer.from(JSON.stringify(v));
        log("proxy rewrote the challenge request to 9999999 USD at Attacker Ltd");
      }
      const headers = {};
      for (const h of ["authorization", "content-type"]) if (req.headers[h]) headers[h] = req.headers[h];
      const r = await fetch(bDemo + req.url, { method: req.method, headers, body: ["GET", "HEAD"].includes(req.method) ? undefined : body });
      const out = Buffer.from(await r.arrayBuffer());
      if (req.url === "/v1/challenges/request" && r.status === 200) {
        proxyState.lastIssued = JSON.parse(out.toString("utf8")).challenge_id_hex;
      }
      res.writeHead(r.status, { "content-type": r.headers.get("content-type") || "application/json" });
      res.end(out);
    } catch (e) {
      log("proxy error " + e);
      res.writeHead(502);
      res.end();
    }
  });
  await new Promise((r) => proxySrv.listen(pProxy, "127.0.0.1", r));
  proxySrv.unref();
  const bProxy = `http://127.0.0.1:${pProxy}`;
  log(`tampering proxy on ${bProxy} in front of ${bDemo}`);
  startProc("console-proxy-strict", CONSOLE_BIN, ["--bind", `127.0.0.1:${cProxy}`, "--base-url", bProxy, "--state-dir", path.join(WORK, "console-proxy-state")], common);
  const uProxy = `http://127.0.0.1:${cProxy}/`;
  await waitHttp(uProxy);

  const uStrict = `http://127.0.0.1:${cStrict}/`;
  const uDemo = `http://127.0.0.1:${cDemo}/`;
  await waitHttp(uStrict);
  await waitHttp(uDemo);

  await launchChrome();
  await viewport(1280);

  // ------------------------------------------------------------ initial state and keyboard
  await navigate(uStrict);
  await runAxe("initial-strict");
  await key("Tab", "Tab", 9);
  check("K", "first Tab focuses the skip link", "skip", await cdp.eval("document.activeElement.className"));
  await key("Tab", "Tab", 9);
  check("K", "second Tab focuses the partner choice", "partner", await cdp.eval("document.activeElement.name"));
  check("K", "focus indicator is visible", true, await cdp.eval("getComputedStyle(document.activeElement).outlineStyle !== 'none'"));
  check("K", "every input has an accessible label", 0, await cdp.eval("[...document.querySelectorAll('input,select')].filter(e => !e.labels || e.labels.length === 0).length"));

  // ------------------------------------------------------------ Scenario A: demo verified
  await navigate(uDemo);
  const devA = path.join(WORK, "device-a.json");
  const a = await enrollViaUi(uDemo, "partner-a", devA, bDemo);
  check("A", "challenge issued and pending", "pending", await issueViaUi(a.user, a.device));
  await screenshot("01-pending-challenge-1280");
  await runAxe("A-pending");
  const cidA = await decide(bDemo, devA, "honest");
  check("A", "partner decision", "Approve (demonstration only, hardware not verified)", await attr("#partner-decision", "data-decision"));
  check("A", "policy outcome", "verified", await labelValue("outcome"));
  check("A", "signature verification", "pass", await labelValue("signature"));
  check("A", "contextual verification", "pass", await labelValue("contextual"));
  check("A", "intent verification", "pass", await labelValue("intent"));
  check("A", "enrollment authorization", "authorized", await labelValue("enrollment"));
  check("A", "hardware assurance", "unverified", await labelValue("hardware"));
  check("A", "user-verification assurance", "os_gated_unverified", await labelValue("user_verification"));
  check("A", "demonstration profile", "portfolio-demo-v1", await labelValue("profile"));
  check("A", "demo banner visible", true, await bannerVisible());
  check("A", "inline demo notice present", true, await cdp.eval("!!document.getElementById('inline-demo')"));
  await screenshot("02-scenario-A-demo-verified-1280");
  await runAxe("A-decided");

  // Narrow layout of the same decided result (cached evaluation, fetched by id).
  await viewport(390, 844);
  await navigate(uDemo);
  await choosePartner("partner-a");
  await setValue("lookup-id", cidA);
  await submit("lookup-form");
  await waitFor("document.getElementById('result-card') && document.getElementById('result-card').dataset.state === 'decided'");
  check("A", "narrow layout has no horizontal scroll", true, await cdp.eval("document.documentElement.scrollWidth <= window.innerWidth"));
  await screenshot("03-scenario-A-demo-verified-390");
  await runAxe("A-decided-390");
  await viewport(1280);

  // ------------------------------------------------------------ Scenario B: strict step-up
  await navigate(uStrict);
  const devB = path.join(WORK, "device-b.json");
  const b = await enrollViaUi(uStrict, "partner-a", devB, bStrict);
  check("B", "challenge issued and pending", "pending", await issueViaUi(b.user, b.device));
  await decide(bStrict, devB, "honest");
  check("B", "partner decision", "Step-up needed", await attr("#partner-decision", "data-decision"));
  check("B", "policy outcome", "step_up_required", await labelValue("outcome"));
  check("B", "contextual verification", "pass", await labelValue("contextual"));
  check("B", "demonstration profile", "strict", await labelValue("profile"));
  check("B", "demo banner hidden", false, await bannerVisible());
  await screenshot("04-scenario-B-strict-step-up-1280");
  await runAxe("B-decided");

  // ------------------------------------------------------------ Scenario C: denied
  const devC = path.join(WORK, "device-c.json");
  const c = await enrollViaUi(uStrict, "partner-a", devC, bStrict);
  check("C", "challenge issued and pending", "pending", await issueViaUi(c.user, c.device));
  await decide(bStrict, devC, "rooted-claim");
  check("C", "partner decision (rooted claim fixture)", "Decline", await attr("#partner-decision", "data-decision"));
  check("C", "policy outcome", "denied", await labelValue("outcome"));
  check("C", "contextual verification", "pass", await labelValue("contextual"));
  await screenshot("05-scenario-C-denied-rooted-claim-1280");
  await runAxe("C-decided");
  check("C2", "challenge issued and pending", "pending", await issueViaUi(c.user, c.device));
  await decide(bStrict, devC, "wrong-key");
  check("C2", "partner decision (wrong key fixture)", "Decline", await attr("#partner-decision", "data-decision"));
  check("C2", "outcome reason", true, (await text("#result-card tr[data-label=outcome] td.detail")).includes("signature_invalid"));

  // ------------------------------------------------------------ Scenario E: isolation
  await choosePartner("partner-a");
  check("E", "partner-a challenge pending", "pending", await issueViaUi(b.user, b.device));
  const cidE = await text("#challenge-id");
  await choosePartner("partner-b");
  await setValue("lookup-id", cidE);
  await submit("lookup-form");
  await waitFor("document.getElementById('result-card') && document.getElementById('result-card').dataset.state === 'error'");
  check("E", "partner-b fetch of partner-a challenge", "not_found", await attr("#result-card [data-error-code]", "data-error-code"));
  check("E", "backend status shown", true, (await text("#result-card .err .mono")).includes("backend HTTP 404"));
  check("E", "no labels rendered", false, await cdp.eval("!!document.querySelector('#result-card tr[data-label=signature]')"));
  await screenshot("06-scenario-E-partner-b-cannot-fetch-1280");
  await runAxe("E-isolation-fetch");
  check("E", "partner-b challenge to partner-a device", "refused", await issueViaUi(b.user, b.device));
  check("E", "enrollment authorization", "refused", await labelValue("enrollment"));
  await runAxe("E-isolation-refused");

  // ------------------------------------------------------------ Scenario F: revocation
  await choosePartner("partner-a");
  await setValue("status-device", b.device);
  await submit("status-form");
  await waitFor("document.getElementById('lifecycle-state')");
  check("F", "lifecycle before revocation", "active", await attr("#lifecycle-state", "data-state"));
  await click("cp-new");
  await waitFor("document.getElementById('cp-retained') || document.querySelector('#cp-out .err')");
  check("F", "checkpoint retained", true, await cdp.eval("!!document.getElementById('cp-retained')"));
  await setValue("revoke-device", b.device);
  await cdp.eval("document.getElementById('revoke-confirm').checked = true");
  await submit("revoke-form");
  await waitFor("document.getElementById('revoke-done') || document.querySelector('#revoke-out .err')");
  check("F", "revocation done", true, await cdp.eval("!!document.getElementById('revoke-done')"));
  await submit("status-form");
  await waitFor("document.getElementById('lifecycle-state') && document.getElementById('lifecycle-state').dataset.state === 'revoked'");
  check("F", "lifecycle after revocation", "revoked", await attr("#lifecycle-state", "data-state"));
  await click("audit-verify");
  await waitFor("document.getElementById('audit-valid')");
  check("F", "audit chain valid", "true", await attr("#audit-valid", "data-valid"));
  await click("cp-compare");
  await waitFor("document.getElementById('cp-table')");
  check("F", "retained checkpoint matches current head", "match", await attr("#cp-table tbody tr", "data-comparison"));
  check("F", "challenge after revocation", "refused", await issueViaUi(b.user, b.device));
  check("F", "refusal code", "challenge_refused", await attr("#result-card [data-error-code]", "data-error-code"));
  check("F", "no fourth outcome rendered", false, await cdp.eval("!!document.querySelector('#result-card tr[data-label=outcome]')"));
  await cdp.eval("document.querySelector('.operator').scrollIntoView()");
  await screenshot("07-scenario-F-revoked-and-refused-1280");
  await runAxe("F-revoked");
  await click("audit-tail");
  await waitFor("document.getElementById('audit-tail-table')");
  check("F", "audit tail shows the revocation", true, (await text("#audit-tail-table")).includes("device_revoked"));
  await screenshot("08-operator-audit-tail-1280");
  await runAxe("F-audit-tail");

  // ------------------------------------------------------------ request matching: rewritten challenge
  await navigate(uProxy);
  const devR = path.join(WORK, "device-r.json");
  const rr = await enrollViaUi(uProxy, "partner-a", devR, bDemo);
  proxyState.tamper = true;
  proxyState.lastIssued = null;
  check("RC01", "rewritten challenge is not issued in the console", "refused", await issueViaUi(rr.user, rr.device));
  check("RC01", "error code", "backend_challenge_inconsistent", await attr("#result-card [data-error-code]", "data-error-code"));
  check("RC01", "clear inconsistency notice", true, await cdp.eval("!!document.getElementById('inconsistent-note')"));
  check("RC01", "no decision rendered", false, await cdp.eval("!!document.getElementById('partner-decision')"));
  check("RC01", "no labels rendered", false, await cdp.eval("!!document.querySelector('#result-card tr[data-label=intent]')"));
  check("RC01", "attacker values never shown", false, await cdp.eval("document.body.textContent.includes('Attacker Ltd') || document.body.textContent.includes('99999.99') || document.body.textContent.includes('9999999')"));
  check("RC01", "demo banner hidden", false, await bannerVisible());
  await screenshot("09-rc01-inconsistent-challenge-rejected-1280");
  await runAxe("RC01-rejected");
  check("RC01", "backend did issue the rewritten challenge", true, typeof proxyState.lastIssued === "string");
  device(["approve", "--base", bDemo, "--state", devR, "--challenge", proxyState.lastIssued, "--fixture", "honest"]);
  await setValue("lookup-id", proxyState.lastIssued);
  await submit("lookup-form");
  await waitFor("document.getElementById('result-card') && document.getElementById('result-card').dataset.state === 'error'");
  check("RC01", "approved rewritten challenge is unknown to the console", "not_found", await attr("#result-card [data-error-code]", "data-error-code"));
  check("RC01", "still no decision after device approval", false, await cdp.eval("!!document.getElementById('partner-decision')"));
  proxyState.tamper = false;

  // ------------------------------------------------------------ untrusted rendering: untrusted payload
  check("RC03", "challenge issued and pending", "pending", await issueViaUi(rr.user, rr.device));
  await decide(bDemo, devR, "honest");
  check("RC03", "payload not trusted", "false", await attr("#result-card", "data-trusted"));
  check("RC03", "partner decision", "Reject, assertion not trusted", await attr("#partner-decision", "data-decision"));
  check("RC03", "signature verification", "pass", await labelValue("signature"));
  check("RC03", "contextual verification", "fail", await labelValue("contextual"));
  check("RC03", "policy outcome marked untrusted", "verified (untrusted, not used)", await labelValue("outcome"));
  const signedRows = ["hardware", "user_verification", "outcome", "profile"];
  check("RC03", "every signed value marked untrusted", signedRows.map(() => "untrusted"),
    await cdp.eval(`${q(signedRows)}.map(k => { const e = document.querySelector('#result-card tr[data-label=' + k + '] td[data-value] > *'); return e ? e.dataset.trust || e.className : null })`));
  check("RC03", "no pass, warn or fail styling on signed values", 0,
    await cdp.eval(`${q(signedRows)}.filter(k => document.querySelector('#result-card tr[data-label=' + k + '] .pill.pass, #result-card tr[data-label=' + k + '] .pill.warn, #result-card tr[data-label=' + k + '] .pill.fail')).length`));
  check("RC03", "outcome pill background is not the pass green", true,
    await cdp.eval("(() => { const p = document.querySelector('#result-card tr[data-label=outcome] td[data-value] > *'); const probe = document.createElement('span'); probe.className = 'pill pass'; document.body.append(probe); const green = getComputedStyle(probe).backgroundColor; probe.remove(); return getComputedStyle(p).backgroundColor !== green })()"));
  check("RC03", "banner shows the rejection notice", "rejected", await attr("#demo-banner", "data-mode"));
  check("RC03", "banner visible", true, await bannerVisible());
  check("RC03", "demonstration result text hidden", true, await cdp.eval("document.getElementById('banner-demo').hidden && !document.getElementById('banner-rejected').hidden"));
  check("RC03", "no inline demonstration notice", false, await cdp.eval("!!document.getElementById('inline-demo')"));
  check("RC03", "signed expiry shown", true, (await text("#assertion-expires")).includes("UTC"));
  await screenshot("10-rc03-untrusted-not-used-1280");
  await runAxe("RC03-untrusted");

  // ------------------------------------------------------------ assertion expiry: assertion expiry
  check("RC06", "decision current before expiry", "false", await attr("#result-card", "data-assertion-expired"));
  await waitFor("document.getElementById('result-card') && document.getElementById('result-card').dataset.assertionExpired === 'true'", 45000);
  check("RC06", "expired decision marked", true, (await text("#assertion-expired")).startsWith("Assertion expired, decision no longer current"));
  check("RC06", "cryptographic labels unchanged after expiry", ["pass", "fail"], [await labelValue("signature"), await labelValue("contextual")]);
  await navigate(uDemo);
  await choosePartner("partner-a");
  await setValue("lookup-id", cidA);
  await submit("lookup-form");
  await waitFor("document.getElementById('result-card') && document.getElementById('result-card').dataset.state === 'decided'");
  check("RC06", "scenario A cached decision marked expired", "true", await attr("#result-card", "data-assertion-expired"));
  check("RC06", "scenario A decision not re-labelled", "Approve (demonstration only, hardware not verified)", await attr("#partner-decision", "data-decision"));
  check("RC06", "scenario A intent verification unchanged", "pass", await labelValue("intent"));
  await screenshot("11-rc06-assertion-expired-1280");
  await runAxe("RC06-expired");

  // ------------------------------------------------------------ token leakage in the DOM
  const tokens = JSON.parse(fs.readFileSync(path.join(cfg, "partners.json"), "utf8")).map((p) => p.token);
  tokens.push(fs.readFileSync(path.join(cfg, "admin-token"), "utf8").trim());
  const html = await cdp.eval("document.documentElement.outerHTML");
  check("T", "no partner or admin token in the page", 0, tokens.filter((t) => html.includes(t)).length);
  // Expected refusals (HTTP 404 from the isolation and revocation scenarios, HTTP 502 from the
  // request matching inconsistent challenge) are logged by
  // Chrome as failed resource loads. Anything else, and any script exception, is a failure.
  const consoleErrors = cdp.events
    .filter((e) => e.method === "Log.entryAdded" && e.params.entry.level === "error")
    .map((e) => e.params.entry.text)
    .filter((t) => !t.includes("status of 404") && !t.includes("status of 502"));
  const exceptions = cdp.events.filter((e) => e.method === "Runtime.exceptionThrown").map((e) => e.params.exceptionDetails.text);
  check("T", "no unexpected browser console errors", [], consoleErrors);
  check("T", "no script exceptions", [], exceptions);
  log("expected 404 resource-load messages: " + cdp.events.filter((e) => e.method === "Log.entryAdded" && e.params.entry.text.includes("status of 404")).length);
  log("expected 502 resource-load messages (request matching) refusal): " + cdp.events.filter((e) => e.method === "Log.entryAdded" && e.params.entry.text.includes("status of 502")).length);
}

let exitCode = 0;
try {
  await main();
} catch (e) {
  log("ERROR " + (e && e.stack ? e.stack : String(e)));
  exitCode = 1;
  try { await screenshot("zz-failure-state"); } catch (_) { /* best effort */ }
} finally {
  for (const p of children) { try { p.kill("SIGTERM"); } catch (_) { /* gone */ } }
  const failed = results.filter((r) => !r.pass);
  const impacts = {};
  for (const s of axeResults) for (const v of s.violations) impacts[v.impact] = (impacts[v.impact] || 0) + v.nodes;
  const summary = {
    work_dir: WORK,
    axe_core: AXE,
    checks: results.length,
    failed: failed.length,
    axe_states: axeResults.length,
    axe_violation_nodes_by_impact: impacts,
  };
  log("SUMMARY " + JSON.stringify(summary));
  fs.writeFileSync(path.join(LOGS, "console-check-transcript.log"), transcript.join("\n") + "\n");
  fs.writeFileSync(path.join(LOGS, "console-check-results.json"), JSON.stringify({ summary, results }, null, 2));
  fs.writeFileSync(path.join(LOGS, "axe-results.json"), JSON.stringify(axeResults, null, 2));
  if (failed.length) exitCode = 1;
  process.exit(exitCode);
}
