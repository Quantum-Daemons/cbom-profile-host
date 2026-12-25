// Browser check of the cbom-profile-host page, over the Chrome DevTools
// protocol, with Node.js's own WebSocket and fetch (Node.js 22 or later):
//
//   node check.mjs <devtools-port> <base-url> <password-file> <fixtures-dir> <shots-dir> \
//     <scanner-fixtures-dir> <invite-link>
//
// It logs in as "tester", runs each fixture (and, with answers, two of
// scanner_to_profile.py's own: one it converts, one it refuses), deletes the
// history, and checks
// at 320, 375 and 1280 px that nothing scrolls sideways, that keyboard focus
// is visible, and that no Content Security Policy violation is reported (and,
// as a control, that one is when an inline style is added). Screenshots and
// results.json go to <shots-dir>. tests/browser/run.sh starts everything.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [devPort, base, passwordFile, fixtures, shots, scannerFixtures, inviteLink] = process.argv.slice(2);
const password = readFileSync(passwordFile, "utf8").trim();
const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: !!ok, detail: detail === undefined ? "" : String(detail) });
  console.log((ok ? "PASS " : "FAIL ") + name + (detail !== undefined ? "  [" + detail + "]" : ""));
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const target = await (await fetch(`http://127.0.0.1:${devPort}/json/new?about:blank`, { method: "PUT" })).json();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
let nextId = 1;
const pending = new Map();
const logs = [];
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) reject(new Error(JSON.stringify(msg.error))); else resolve(msg.result);
  } else if (msg.method === "Log.entryAdded") {
    logs.push(msg.params.entry.level + " " + msg.params.entry.source + " " + msg.params.entry.text);
  } else if (msg.method === "Runtime.consoleAPICalled") {
    logs.push("console." + msg.params.type + " " + msg.params.args.map((a) => a.value).join(" "));
  } else if (msg.method === "Runtime.exceptionThrown") {
    logs.push("exception " + JSON.stringify(msg.params.exceptionDetails.text));
  }
};
function send(method, params = {}) {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}
async function js(expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(expr + ": " + JSON.stringify(r.exceptionDetails));
  return r.result.value;
}
async function waitFor(expr, ms = 60000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { if (await js(expr)) return true; } catch (_e) { /* the page is still loading */ }
    await sleep(100);
  }
  return false;
}
async function viewport(width) {
  await send("Emulation.setDeviceMetricsOverride",
    { width, height: 800, deviceScaleFactor: 1, mobile: width < 500 });
  await sleep(200);
}
async function noHorizontalScroll(label) {
  const r = await js(`(() => { const d = document.documentElement;
    return { sw: d.scrollWidth, cw: d.clientWidth, bw: document.body.scrollWidth,
             wide: [...document.querySelectorAll("body *")].filter(e => {
               const b = e.getBoundingClientRect();
               return b.width > 0 && b.right > d.clientWidth + 1 && !e.closest("pre");
             }).slice(0, 5).map(e => e.tagName + "#" + e.id + "." + e.className) }; })()`);
  check("no horizontal scroll: " + label, r.sw <= r.cw && r.bw <= r.cw && r.wide.length === 0,
        `scrollWidth ${r.sw}, clientWidth ${r.cw}${r.wide.length ? ", wide: " + r.wide.join(" ") : ""}`);
}
async function shot(name) {
  const m = await send("Page.getLayoutMetrics");
  const { width, height } = m.cssContentSize;
  const r = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true,
    clip: { x: 0, y: 0, width, height: Math.min(height, 12000), scale: 1 } });
  writeFileSync(join(shots, name + ".png"), Buffer.from(r.data, "base64"));
}
async function setFile(selector, path) {
  const doc = await send("DOM.getDocument", { depth: 0 });
  const node = await send("DOM.querySelector", { nodeId: doc.root.nodeId, selector });
  await send("DOM.setFileInputFiles", { nodeId: node.nodeId, files: path ? [path] : [] });
}
async function tab(shift = false) {
  const mod = shift ? 8 : 0;
  await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, modifiers: mod });
  await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, modifiers: mod });
  await sleep(50);
  return js(`(() => { const e = document.activeElement; const s = getComputedStyle(e);
    const b = e.getBoundingClientRect();
    return { tag: e.tagName, id: e.id, text: (e.textContent || "").trim().slice(0, 40),
             inView: b.left >= 0 && b.top >= 0 && b.right <= innerWidth,
             outline: s.outlineStyle + " " + s.outlineWidth + " " + s.outlineColor,
             visible: e.matches(":focus-visible") && s.outlineStyle !== "none" && parseFloat(s.outlineWidth) >= 2 }; })()`);
}

await send("Page.enable");
await send("Runtime.enable");
await send("Log.enable");
await send("DOM.enable");
await send("Page.addScriptToEvaluateOnNewDocument", { source: `
  window.__csp = [];
  document.addEventListener("securitypolicyviolation",
    (e) => window.__csp.push("event " + e.violatedDirective + " " + e.blockedURI), true);
  try {
    new ReportingObserver((reports) => { for (const r of reports) window.__csp.push(
      "report " + r.type + " " + JSON.stringify(r.body)); }, { buffered: true }).observe();
  } catch (e) { window.__csp.push("no ReportingObserver"); }` });

async function load() {
  await send("Page.navigate", { url: base + "/" });
  await waitFor(`document.readyState === "complete" && (!document.getElementById("login").hidden || !document.getElementById("app").hidden)`);
}

// 1. The login page at three widths.
for (const w of [320, 375, 1280]) {
  await viewport(w);
  await load();
  check(`login page renders at ${w}px`, await js(`!document.getElementById("login").hidden && document.getElementById("app").hidden && !!document.querySelector("#login-form button")`));
  await noHorizontalScroll(`login at ${w}px`);
  await shot(`01-login-${w}`);
}

// Keyboard: the skip link, then the fields, each with a visible focus ring.
await viewport(1280);
await load();
// The page puts focus in the name field; Tab goes on from there, leaves the
// page (BODY) after the last control and comes back to the skip link.
const focusTrail = [];
for (let i = 0; i < 6; i++) focusTrail.push(await tab());
const onPage = focusTrail.filter((f) => f.tag !== "BODY");
check("keyboard focus is visible on the login page", onPage.every((f) => f.visible),
      onPage.map((f) => f.tag + "#" + f.id + "(" + f.outline + ", " + f.text.slice(0, 12) + ", inView " + f.inView + ")").join(", "));
const skip = focusTrail.find((f) => f.tag === "A" && f.text.startsWith("Skip"));
check("Tab reaches the skip link, shown in the viewport while focused", skip && skip.visible && skip.inView, JSON.stringify(skip));

// 2. Log in.
await js(`(() => { const f = document.getElementById("login-form");
  f.name.value = "tester"; f.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
check("login shows the application", await waitFor(`!document.getElementById("app").hidden`));
const sandboxLine = await js(`document.getElementById("sandbox-line").textContent`);
check("the sandbox line says Landlock and its ABI", /Landlock ABI \d+/.test(sandboxLine) && sandboxLine.includes("network namespace"), sandboxLine);
const sandboxRows = await js(`[...document.querySelectorAll("#sandbox dt")].map(e => e.textContent)`);
check("the sandbox detail lists what is read, written and denied",
      ["Network namespace", "Landlock", "The tools can read", "They can write", "Denied", "Not covered"].every((k) => sandboxRows.includes(k)), sandboxRows.join(" | "));
const status = await js(`fetch("/api/status").then(r => r.json())`);
const denied = await js(`[...document.querySelectorAll("#sandbox dd")][4].textContent`);
check("the page says what Landlock denies", denied.includes("anything outside these paths") &&
      (status.sandbox.landlock.abi < 4 || denied.includes("TCP bind and connect")), denied.slice(0, 120));
const answers = await js(`(() => { const a = document.querySelector("#answers-note a");
  return { disabled: document.getElementById("answers-file").disabled, note: document.getElementById("answers-note").textContent, link: a && a.href }; })()`);
check("the answers input is enabled, and its note links to the format at the pinned commit",
      !answers.disabled && answers.note.includes(status.limits.answersBytes + " bytes") &&
      answers.link === `https://github.com/pkic/cbom/blob/${status.toolCommit}/docs/methodology/scanner-to-profile.md`,
      JSON.stringify(answers));
check("the flow image has loaded", await js(`(() => { const i = document.querySelector(".flow img"); return i.complete && i.naturalWidth > 0; })()`));
check("history starts empty", await js(`document.getElementById("history").hidden && !document.getElementById("history-empty").hidden && document.getElementById("delete-history").disabled`));
for (const w of [320, 375, 1280]) {
  await viewport(w);
  await noHorizontalScroll(`application at ${w}px`);
  await shot(`02-app-${w}`);
}

// 3. A run with each fixture, and one with answers. The first two declare no
// interface, so the page must say that they were not assessed.
const notAssessed = "Result: input_rejected.";
const fixtureRuns = [[join(fixtures, "tls-lab-x25519.cdx-1.7.json"), null, notAssessed, ["cdx17_to_20.py", "validate_cbom.py", "validate_cbom.py", "evaluate_policy.py"]],
                     [join(fixtures, "pki-lab-mldsa44.cdx-2.0.json"), null, notAssessed, ["validate_cbom.py", "validate_cbom.py", "evaluate_policy.py"]],
                     [join(scannerFixtures, "source-scan-1.6.cdx.json"), join(scannerFixtures, "answers-complete.json"), "Done",
                      ["scanner_to_profile.py", "validate_cbom.py", "validate_cbom.py", "evaluate_policy.py"]]];
let n = 0;
for (const [path, answersPath, starts, tools] of fixtureRuns) {
  const file = path.split("/").pop() + (answersPath ? " with " + answersPath.split("/").pop() : "");
  n += 1;
  await viewport(1280);
  await setFile("#cbom-file", path);
  await setFile("#answers-file", answersPath);
  await js(`document.getElementById("run-form").requestSubmit()`);
  const done = await waitFor(`document.getElementById("run-status").textContent.startsWith(${JSON.stringify(starts)})`, 120000);
  const warned = await js(`!document.getElementById("report-warning").hidden`);
  check(`a run with ${file} shows the report`, done && warned === (starts === notAssessed), await js(`document.getElementById("run-status").textContent + " " + document.getElementById("run-error").textContent`));
  const steps = await js(`[...document.querySelectorAll("#report-steps .step h3")].map(h => h.textContent)`);
  check(`the report has one section per tool (${file})`, JSON.stringify(steps) === JSON.stringify(tools.map((t, i) => (i + 1) + ". " + t)), steps.join(", "));
  const parts = await js(`[...document.querySelectorAll("#report-steps .step")].map(a => ({
      args: a.querySelector("dd code") && a.querySelector("dd code").textContent,
      exit: [...a.querySelectorAll("dt")].filter(d => d.textContent === "Exit status").map(d => d.nextElementSibling.textContent).join(),
      blocks: [...a.querySelectorAll("h4")].map(h => h.textContent + ": " + (h.nextElementSibling.tagName === "PRE" ? "pre" : h.nextElementSibling.textContent)),
      scroll: [...a.querySelectorAll("pre")].every(p => ["auto", "auto auto"].includes(getComputedStyle(p).overflow) && p.tabIndex === 0) }))`);
  check(`each tool shows its arguments, exit status, output and errors (${file})`,
        parts.every((p) => p.args && p.exit !== "" && p.blocks.length === 2 && p.scroll),
        JSON.stringify(parts.map((p) => [p.args, "exit " + p.exit, p.blocks.join("; ")])));
  // The page moves focus once it has reloaded the history.
  check(`focus moves to the report (${file})`, await waitFor(`document.activeElement.id === "report-h"`, 10000));
  // The page reloads the history after it says "Done".
  await waitFor(`document.querySelectorAll("#history tbody tr").length === ${n}`, 10000);
  const rows = await js(`document.querySelectorAll("#history tbody tr").length`);
  check(`history shows ${n} entr${n === 1 ? "y" : "ies"}`, rows === n, rows);
  const answersCell = await js(`document.querySelector("#history tbody tr td[data-label='SHA-256 of the answers file']").textContent`);
  check(`the newest history entry says whether an answers file was sent (${file})`,
        answersPath ? /^[0-9a-f]{64}$/.test(answersCell) : answersCell === "none sent", answersCell);
  for (const w of [320, 375, 1280]) {
    await viewport(w);
    await noHorizontalScroll(`report and history (${file}) at ${w}px`);
    await shot(`03-report-${n}-${w}`);
  }
}

// The answers file the page starts from a CBOM: refused as it is, evaluated once its blanks are filled.
await js(`document.getElementById("cbom-file").value = ""`);
await js(`document.getElementById("answers-start").click()`);
check("starting an answers file asks for the CBOM first",
      await js(`document.getElementById("answers-status").textContent`) === "Choose the CBOM first.");
await setFile("#cbom-file", join(scannerFixtures, "source-scan-1.6.cdx.json"));
await js(`URL.createObjectURL = ((make) => (blob) => { window.started = blob; return make.call(URL, blob); })(URL.createObjectURL)`);
await js(`document.getElementById("answers-start").click()`);
await waitFor(`window.started`);
const started = JSON.parse(await js(`window.started.text()`));
check("it has an interface for each protocol of the CBOM, its blanks empty, and says nothing was sent",
      started.interfaces.length > 0 && started.interfaces.every((i) => i.interfaceType === "") &&
      (await js(`document.getElementById("answers-status").textContent`)).includes("nothing was sent"), JSON.stringify(started.interfaces));
const evaluate = (answers) => js(`(async () => { const b = (t) => btoa(unescape(encodeURIComponent(t)));
  const cbom = await document.getElementById("cbom-file").files[0].text();
  const r = await api("POST", "/api/evaluate", { cbom: b(cbom), answers: b(${JSON.stringify(JSON.stringify(answers))}) });
  return { status: r.status, result: r.data.result, error: r.data.error }; })()`);
const asIs = await evaluate(started);
check("the tool refuses it with its blanks left", asIs.status === 422 && asIs.error.startsWith("INPUT:"), JSON.stringify(asIs));
started.producer.name = "Example Org";
started.lifecycleStage = "implemented";
started.coverage = "partial";
if (started.subject) started.subject.name = "Example";
for (const i of started.interfaces) Object.assign(i, { name: i.name || "listener", interfaceType: "service", endpointRoles: { client: "a", server: "b" } });
const filled = await evaluate(started);
check("the tools evaluate it with its blanks filled", filled.status === 200 && filled.result === "evaluated", JSON.stringify(filled));
n += 2;

// Markup in a CBOM, its answers and a file name is shown as text, never run.
const evil = '<img src=x onerror="window.ran=1"><script>window.ran=1</script>';
const evilCbom = JSON.parse(readFileSync(join(scannerFixtures, "source-scan-1.6.cdx.json"), "utf8"));
evilCbom.metadata.component = { type: "application", name: evil, version: evil };
for (const c of evilCbom.components) c.name = evil + c.name;
const evilAnswers = { producer: { name: evil, timestamp: "2026-12-25T00:00:00Z" }, lifecycleStage: "implemented", coverage: "partial",
  interfaces: [{ "bom-ref": evil, name: evil, interfaceType: "service", endpointRoles: { client: evil, server: evil } }] };
writeFileSync(join(shots, "markup.cdx.json"), JSON.stringify(evilCbom));
writeFileSync(join(shots, "markup.answers.json"), JSON.stringify(evilAnswers));
await setFile("#cbom-file", join(shots, "markup.cdx.json"));
await setFile("#answers-file", join(shots, "markup.answers.json"));
await js(`document.getElementById("report-steps").replaceChildren()`);
await js(`document.getElementById("run-form").requestSubmit()`);
await waitFor(`document.getElementById("report-steps").textContent.includes("onerror")`, 20000);
const markup = await js(`({ shown: document.getElementById("report-steps").textContent.includes("<img src=x onerror="),
  run: window.ran === undefined, nodes: document.querySelectorAll("#main img[src=x], #main script").length })`);
check("markup in a CBOM and its answers is shown as text and does not run", markup.shown && markup.run && markup.nodes === 0, JSON.stringify(markup));
await waitFor(`document.querySelectorAll("#history tbody tr").length === ${n + 1}`, 10000);
n += 1;

// An answers file the converter refuses: its message, as it printed it, and a
// history line.
await viewport(1280);
await setFile("#cbom-file", join(scannerFixtures, "source-scan-1.6.cdx.json"));
await setFile("#answers-file", join(scannerFixtures, "answers-network-scan.json"));
await js(`document.getElementById("run-form").requestSubmit()`);
const refusedShown = await waitFor(`document.getElementById("run-error").textContent.startsWith("scanner_to_profile.py refused the input (exit 2): INPUT: ")`, 120000);
await waitFor(`document.querySelectorAll("#history tbody tr").length === ${n + 1}`, 10000);
const refused = await js(`({ error: document.getElementById("run-error").textContent, report: document.getElementById("report").hidden, rows: document.querySelectorAll("#history tbody tr").length })`);
check("a refused answers file shows the converter's message, hides the report and adds a history line",
      refusedShown && refused.report && refused.rows === n + 1 && refused.error.includes("matches 0 elements"), JSON.stringify(refused));
n += 1;
for (const w of [320, 375, 1280]) {
  await viewport(w);
  await noHorizontalScroll(`a refused answers file at ${w}px`);
  await shot(`04-refused-${w}`);
}

// Keyboard on the application: walk through it and check every focus ring.
await viewport(1280);
await js(`document.getElementById("main").focus()`);
const trail = [];
for (let i = 0; i < 40; i++) {
  const f = await tab();
  if (f.tag === "BODY") break;  // past the last control
  trail.push(f);
}
check("keyboard focus is visible on every control of the application", trail.length > 5 && trail.every((f) => f.visible),
      trail.map((f) => f.tag + (f.id ? "#" + f.id : "") + (f.visible ? "" : "(NOT VISIBLE)")).join(" "));

// 4. Delete the history, with the confirm step.
await viewport(375);
await js(`document.getElementById("delete-history").scrollIntoView(); document.getElementById("delete-history").click()`);
const confirm = await js(`({ shown: !document.getElementById("delete-confirm").hidden, q: document.getElementById("delete-question").textContent, focus: document.activeElement.id })`);
check("delete asks first, with the count, and focuses Cancel", confirm.shown && confirm.q.includes(`all ${n} entries`) && confirm.focus === "delete-no", JSON.stringify(confirm));
await noHorizontalScroll("the confirm step at 375px");
await shot("05-confirm-375");
await js(`document.getElementById("delete-no").click()`);
check("Cancel keeps the history", await js(`document.getElementById("delete-confirm").hidden && document.querySelectorAll("#history tbody tr").length === ${n} && document.activeElement.id === "delete-history"`));
await js(`document.getElementById("delete-history").click()`);
await js(`document.getElementById("delete-yes").click()`);
check("Delete removes it", await waitFor(`document.getElementById("history-status").textContent === "Deleted ${n} entries." && document.getElementById("history").hidden`));
const serverSide = await js(`fetch("/api/history").then(r => r.json())`);
check("the server's history is empty", serverSide.entries && serverSide.entries.length === 0, JSON.stringify(serverSide));
await shot("06-deleted-375");

// An invite link: the invited person sets a password, is logged in, and the link is spent.
await js(`document.getElementById("logout").click()`);
await waitFor(`!document.getElementById("login").hidden`);
await js(`location.hash = ${JSON.stringify(inviteLink)}`);
await waitFor(`!document.getElementById("invite").hidden`);
for (const w of [320, 375, 1280]) { await viewport(w); await noHorizontalScroll(`the invite at ${w}px`); }
await shot("07-invite-1280");
const setPassword = (a, b) => js(`(() => { const f = document.getElementById("invite-form"); f.password.value = ${JSON.stringify(a)};
  f.again.value = ${JSON.stringify(b)}; f.requestSubmit(); })()`);
await setPassword("a password of a guest", "another");
check("an invite names the account and refuses two passwords that differ",
      await js(`document.getElementById("invite-name").textContent === "guest" && document.getElementById("invite-error").textContent === "The two passwords differ."`));
await setPassword("a password of a guest", "a password of a guest");
await waitFor(`!document.getElementById("app").hidden && document.getElementById("who").textContent === "guest"`);
check("with one password set, the guest is logged in and the link has left the address",
      await js(`document.getElementById("who").textContent === "guest" && location.hash === ""`));
const change = (current, next) => js(`(() => { const f = document.getElementById("password-form"); f.current.value = ${JSON.stringify(current)};
  f.password.value = f.again.value = ${JSON.stringify(next)}; f.requestSubmit(); })()`);
await change("not the password", "another long password");
check("a wrong current password changes nothing", await waitFor(`document.getElementById("password-error").textContent === "wrong name or password"`, 10000));
await change("a password of a guest", "another long password");
check("the current password changes it, and this session goes on",
      await waitFor(`document.getElementById("password-status").textContent.startsWith("Changed.")`, 10000) &&
      await js(`fetch("/api/status").then((r) => r.status)`) === 200);
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`the password form at ${w}px`); }
await shot("08-password-1280");
await js(`document.getElementById("logout").click()`);
await waitFor(`!document.getElementById("login").hidden`);
await js(`location.hash = ${JSON.stringify(inviteLink)}`);
await waitFor(`!document.getElementById("invite").hidden`);
await setPassword("a password of a guest", "a password of a guest");
check("the link does not work twice", await waitFor(`document.getElementById("invite-error").textContent.startsWith("this link has been used")`, 10000));

// 5. CSP: nothing so far, and the check itself works.
const before = await js(`window.__csp.slice()`);
const cspLogs = logs.filter((l) => /Content Security Policy|Refused to/i.test(l));
check("no CSP violation (event, ReportingObserver or console)", before.length === 0 && cspLogs.length === 0, JSON.stringify(before.concat(cspLogs)));
await js(`(() => { const s = document.createElement("style"); s.textContent = "body { color: red }"; document.head.append(s); })()`);
await sleep(500);
const after = await js(`window.__csp.slice()`);
check("control: an inline style added now is reported as a violation", after.length > 0, after.join(" | ").slice(0, 200));
const errors = logs.filter((l) => l.startsWith("error") || l.startsWith("exception") || l.startsWith("console.error"));
console.log("console/log entries:", JSON.stringify(logs));
check("no script errors", !logs.some((l) => l.startsWith("exception") || l.startsWith("console.error")), errors.join(" | "));

writeFileSync(join(shots, "results.json"), JSON.stringify({ results, logs }, null, 1));
ws.close();
await fetch(`http://127.0.0.1:${devPort}/json/close/${target.id}`);
const failed = results.filter((r) => !r.ok).length;
console.log(`${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
