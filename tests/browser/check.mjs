// Browser check of the cbom-profile-host page, over the Chrome DevTools
// protocol, with Node.js's own WebSocket and fetch (Node.js 22 or later):
//
//   node check.mjs <devtools-port> <base-url> <password-file> <fixtures-dir> <shots-dir> \
//     <scanner-fixtures-dir> <invite-link> <operator-page-link>
//
// It logs in as "tester", runs each fixture (and, with answers, two of
// scanner_to_profile.py's own: one it converts, one it refuses), deletes the
// history, and checks that keyboard focus is visible, that no Content Security
// Policy violation is reported, and, with layout.js, that no text leaves its
// box, covers another text or an arrow, or has too little contrast: every tab
// at 320 to 1920 px, in both themes, and with text at twice its size. Each of
// these checks also has a control: a page broken on purpose, which it must
// find. Screenshots and results.json go to <shots-dir>. tests/browser/run.sh
// starts everything.
import { createHmac } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const [devPort, base, passwordFile, fixtures, shots, scannerFixtures, inviteLink, adminLink] = process.argv.slice(2);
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
  await js(`new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))`);
}
const WIDTHS = [320, 375, 768, 1024, 1280, 1920];
const layoutJs = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "layout.js"), "utf8");
async function layout(label) {
  const r = await js(layoutJs);
  check("no text leaves its box, overlaps or is too faint: " + label, r.texts > 0 && r.found.length === 0,
        r.found.length ? r.found.slice(0, 6).join("; ") : `${r.texts} texts, ${r.arrows} arrows`);
}
async function view(name) {
  await js(`document.querySelector('#tabs a[href="#${name}"]').click()`);
  await waitFor(`!document.getElementById("view-${name}").hidden`, 5000);
}
async function theme(value) {
  await js(`(() => { const t = document.getElementById("theme"); t.value = "${value}"; t.dispatchEvent(new Event("change")); })()`);
}
async function noHorizontalScroll(label) {
  const shown = await js(`[...document.querySelectorAll("[hidden]")].filter((e) => e.getClientRects().length).map((e) => e.tagName + "#" + e.id)`);
  check("what is hidden is not shown: " + label, shown.length === 0, shown.join(" "));
  const r = await js(`(() => { const d = document.documentElement;
    return { sw: d.scrollWidth, cw: d.clientWidth, bw: document.body.scrollWidth,
             wide: [...document.querySelectorAll("body *")].filter(e => {
               const b = e.getBoundingClientRect();
               return b.width > 0 && b.right > d.clientWidth + 1 && !e.closest("pre") && e.checkVisibility();
             }).slice(0, 5).map(e => e.tagName + "#" + e.id + "." + e.className) }; })()`);
  check("no horizontal scroll: " + label, r.sw <= r.cw && r.bw <= r.cw && r.wide.length === 0,
        `scrollWidth ${r.sw}, clientWidth ${r.cw}${r.wide.length ? ", wide: " + r.wide.join(" ") : ""}`);
  await layout(label);
}
async function shot(name) {
  const m = await send("Page.getLayoutMetrics");
  const { width, height } = m.cssContentSize;
  const r = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true,
    clip: { x: 0, y: 0, width, height: Math.min(height, 12000), scale: 1 } });
  writeFileSync(join(shots, name + ".png"), Buffer.from(r.data, "base64"));
}
// A picture in the README: from a heading to the end of a part.
async function readmeShot(name, from, to) {
  const clip = await js(`(() => { const y = document.getElementById("${from}").getBoundingClientRect().top - 16;
    return { x: 0, y: y + scrollY, width: innerWidth, height: document.getElementById("${to}").getBoundingClientRect().bottom - y + 16, scale: 1 }; })()`);
  const r = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip });
  writeFileSync(join(shots, `readme-${name}.png`), Buffer.from(r.data, "base64"));
}
// A value as source text for js().
const lit = (value) => JSON.stringify(value).replace(/[<\u2028\u2029]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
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
             under: !e.closest("#tabs") && e !== document.body && document.getElementById("tabs") && !document.getElementById("tabs").hidden && b.top < document.getElementById("tabs").getBoundingClientRect().bottom && b.bottom > document.getElementById("tabs").getBoundingClientRect().top,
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

// The CSP reports of every page opened, kept before the next one replaces it.
const reports = [];
async function keepReports() { reports.push(...await js(`window.__csp ? window.__csp.splice(0) : []`)); }

async function load() {
  await keepReports();
  await send("Page.navigate", { url: base + "/" });
  await waitFor(`document.readyState === "complete" && (!document.getElementById("login").hidden || !document.getElementById("app").hidden)`);
}

// 1. The login page at three widths.
for (const w of [320, 375, 1280]) {
  await viewport(w);
  await load();
  check(`login page renders at ${w}px`, await js(`!document.getElementById("login").hidden && document.getElementById("app").hidden && !!document.querySelector("#login-form button")`));
  check(`the login page says how to get an account at ${w}px`, await js(`(() => { const t = document.getElementById("login").innerText.replace(/\\s+/g, " "); return t.includes("give your organization, your country and what you would use the service for") && t.includes("a personal link, which works once, to set your own password"); })()`));
  await noHorizontalScroll(`login at ${w}px`);
  await shot(`01-login-${w}`);
}

// Keyboard: the skip link, then the fields, each with a visible focus ring.
await viewport(1280);
await load();
// The page puts focus in the name field; Tab goes on from there, leaves the
// page (BODY) after the last control and comes back to the skip link.
const focusTrail = [];
for (let i = 0; i < 7; i++) focusTrail.push(await tab());
const onPage = focusTrail.filter((f) => f.tag !== "BODY");
check("keyboard focus is visible on the login page", onPage.every((f) => f.visible),
      onPage.map((f) => f.tag + "#" + f.id + "(" + f.outline + ", " + f.text.slice(0, 12) + ", inView " + f.inView + ")").join(", "));
const skip = focusTrail.find((f) => f.tag === "A" && f.text.startsWith("Skip"));
check("Tab reaches the skip link, shown in the viewport while focused", skip && skip.visible && skip.inView, JSON.stringify(skip));

// 2. Log in.
await js(`(() => { const f = document.getElementById("login-form");
  f.name.value = "tester"; f.password.value = ${lit(password)}; f.requestSubmit(); })()`);
check("login shows the application", await waitFor(`!document.getElementById("app").hidden`));
check("the tabs show, and Check is the one the page opens", await js(`!document.getElementById("tabs").hidden && !document.getElementById("view-check").hidden && document.querySelectorAll("#tabs a[aria-current]").length === 1 && document.querySelector("#tabs a[aria-current]").hash === "#check"`));
const isolation = await js(`document.getElementById("sandbox-line").textContent`);
check("the page says the isolation is on", isolation.startsWith("The isolation is on."), isolation);
const status = await js(`fetch("/api/status").then(r => r.json())`);
const answers = await js(`(() => { const a = document.querySelector("#answers-note a");
  return { disabled: document.getElementById("answers-file").disabled, note: document.getElementById("answers-note").textContent, link: a && a.href }; })()`);
const samples = await js(`[...document.querySelectorAll("#cbom-hint a")].map((a) => a.href)`);
check("the CBOM's note links to an example and its answers, which the pinned commit has",
      samples.length === 2 && samples.every((h) => h.startsWith(`https://github.com/pkic/cbom/blob/${status.toolCommit}/tests/fixtures/scanner/`) && existsSync(join(scannerFixtures, h.split("/").pop()))), samples.join(" "));
check("the answers input is enabled, and its note links to the format at the pinned commit",
      !answers.disabled && answers.note.includes(status.limits.answersBytes / 1024 + " KiB") &&
      answers.link === `https://github.com/pkic/cbom/blob/${status.toolCommit}/docs/methodology/scanner-to-profile.md`,
      JSON.stringify(answers));
// A new account gives its details and accepts the terms before its first check.
const fill = (values, terms) => js(`(() => { const f = document.getElementById("details-form"); const v = ${lit(values)};
  for (const k in v) f.elements[k].value = v[k]; f.terms.checked = ${terms}; f.requestSubmit(); })()`);
const notReady = `!document.getElementById("not-ready").hidden && document.getElementById("run-form").hidden`;
check("a new account sees why it cannot run a check yet, and no form to run one", await js(notReady + ` && document.getElementById("not-ready").textContent.includes("details are not complete")`),
      await js(`document.getElementById("not-ready").textContent`));
await viewport(320);
await noHorizontalScroll("a new account at 320px");
await js(`document.querySelector("#not-ready a").click()`);
check("its link opens the Account tab", await waitFor(`!document.getElementById("view-account").hidden`, 5000));
const countries = await js(`[...document.getElementById("details-country").options].map((o) => o.value + "=" + o.textContent)`);
check("the country list has the 249 codes with their names, and none is chosen for the user", countries.length === 250 && countries[0] === "=Choose one" && countries.includes("JP=Japan") &&
      countries.slice(1).every((c) => !/^(..)=\1$/.test(c)) && await js(`document.getElementById("details-country").value`) === "", countries.length);
const mine = { company: "Example", place: "Tokyo", country: "JP", purpose: "testing" };
await fill(mine, false);
await sleep(300);
check("the details are not sent without the terms accepted", (await js(`fetch("/api/account").then((r) => r.json())`)).account.company === "");
await fill(mine, true);
check("with them, the account can run a check", await waitFor(`document.getElementById("details-status").textContent === "Saved. You can run a check now." && !(${notReady})`, 10000));
const signed = (await js(`fetch("/api/account").then((r) => r.json())`)).account;
check("the consent is recorded with its version and time, and the page says so", signed.termsVersion && signed.consentedAt && signed.country === "JP" &&
      await js(`document.getElementById("terms-field").hidden && document.getElementById("terms-state").textContent.includes("accepted on")`), JSON.stringify([signed.termsVersion, signed.consentedAt]));
const tokenRow = `document.querySelector("#tokens-table tbody tr")`;
check("an API token the operator made is listed", await js(`!document.getElementById("tokens-table").hidden && ${tokenRow}.cells[0].textContent === "build-server"`));
await js(`${tokenRow}.querySelector("button").click()`);
check("Revoke removes it, on the page and on the server", await waitFor(`document.getElementById("tokens-table").hidden`, 5000) && (await js(`fetch("/api/tokens").then((r) => r.json())`)).tokens.length === 0);
await js(`(() => { document.getElementById("token-label").value = "my repository"; document.getElementById("token-form").requestSubmit(); })()`);
check("a token made on the page is shown once, and listed", await waitFor(`!document.getElementById("token-made").hidden && /^cph_[A-Za-z0-9_-]{43}$/.test(document.getElementById("token-value").value) && ${tokenRow}.cells[0].textContent === "my repository"`, 5000));
const made = await js(`(async () => { const t = document.getElementById("token-value").value; const h = { Authorization: "Bearer " + t, "Content-Type": "application/json" };
  return [(await fetch("/api/status", { headers: h })).status, (await fetch("/api/tokens", { method: "POST", headers: h, body: JSON.stringify({ label: "x" }) })).status,
          JSON.stringify(await (await fetch("/api/tokens")).json()).includes(t)]; })()`);
check("it reads the status, cannot make another, and the list does not hold it", JSON.stringify(made) === "[200,403,false]", JSON.stringify(made));
await js(`document.getElementById("ci-example").open = true`);
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`the Account tab with a new token and the CI example at ${w}px`); await shot(`02-token-${w}`); }
await viewport(1280);
await js(`${tokenRow}.querySelector("button").click()`);
await waitFor(`document.getElementById("tokens-table").hidden`, 5000);
await view("check");
check("history starts empty", await js(`document.getElementById("history-table").hidden && !document.getElementById("history-empty").hidden && document.getElementById("delete-history").disabled`));

// Every tab at every width in both themes; the tabs stay at the top of a page scrolled to its end.
for (const mode of ["light", "dark"]) {
  await theme(mode);
  for (const w of WIDTHS) {
    await viewport(w);
    for (const name of ["check", "history", "guide", "account"]) {
      await view(name);
      await noHorizontalScroll(`${name}, ${mode}, at ${w}px`);
      if (w === 320 || w === 1280) await shot(`02-${name}-${mode}-${w}`);
      if (name === "guide" && mode === "light" && w === 1280) await readmeShot("flow", "flow-h", "sandbox-line");
      if (name === "guide") {
        const pinned = await js(`(() => { scrollTo(0, 1e6); const t = document.getElementById("tabs").getBoundingClientRect();
          const on = document.elementFromPoint(t.left + 30, t.top + 20); const r = { y: scrollY, top: t.top, tab: !!on.closest("#tabs") }; scrollTo(0, 0); return r; })()`);
        check(`the tabs stay in view on a scrolled page, ${mode}, at ${w}px`, pinned.y > 100 && pinned.top === 0 && pinned.tab, JSON.stringify(pinned));
      }
    }
  }
}
// Text at twice its size (WCAG 2.2, 1.4.4).
await viewport(1280);
await js(`document.documentElement.style.fontSize = "200%"`);
for (const name of ["check", "guide"]) { await view(name); await noHorizontalScroll(`${name}, with text at 200%`); }
await js(`document.documentElement.style.fontSize = ""`);

// The theme: the choice holds after a reload, and "System" follows the system.
const colours = () => js(`getComputedStyle(document.body).backgroundColor`);
const dark = await colours();
await load();
check("a chosen theme holds after a reload", await colours() === dark && await js(`document.getElementById("theme").value`) === "dark");
await theme("system");
const system = {};
for (const value of ["light", "dark"]) {
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value }] });
  system[value] = await colours();
}
check("the System theme follows the system, and nothing is stored for it", system.dark === dark && system.light !== dark && await js(`localStorage.length`) === 0, JSON.stringify(system));
await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "light" }] });

// The diagram, and the controls: each kind of fault, made on purpose, is found.
await view("guide");
const drawn = await js(layoutJs);
check("the diagram draws its four arrows, each between two boxes", drawn.arrows === 4 && drawn.found.length === 0, JSON.stringify(drawn));
check("the page and its diagram name no program file", await js(`!/\\.py\\b|\\/usr\\/|Landlock|unshare/.test(document.getElementById("view-guide").textContent)`));
for (const [fault, how] of [["overflow", `const e = document.querySelector(".steps p"); e.style.whiteSpace = "nowrap"; return () => e.style.whiteSpace = ""`],
                            ["overlap", `const e = document.querySelector(".steps p"); e.style.marginTop = "-1.4rem"; return () => e.style.marginTop = ""`],
                            ["broken", `const e = document.querySelector(".steps h4"); e.style.width = "4ch"; e.style.overflowWrap = "anywhere"; return () => e.style.width = e.style.overflowWrap = ""`],
                            ["arrow: over a text", `const e = document.querySelector(".steps .arrow"); e.style.top = "1rem"; e.style.left = "2rem"; return () => { e.style.top = e.style.left = ""; }`],
                            ["arrow: over a box", `const e = document.querySelector(".path > li > .arrow"); e.style.scale = "4"; return () => e.style.scale = ""`],
                            ["contrast", `const e = document.querySelector(".steps p"); e.style.color = "#9aa"; return () => e.style.color = ""`],
                            ["sideways", `const e = document.querySelector("#view-guide h2"); e.style.width = "200vw"; return () => e.style.width = ""`]]) {
  await js(`window.undo = (() => { ${how}; })()`);
  const broken = await js(layoutJs);
  await js(`window.undo()`);
  check(`control: a page with this fault is found: ${fault}`, broken.found.some((f) => f.startsWith(fault)), broken.found.slice(0, 2).join("; "));
}
check("control: the page is sound again", (await js(layoutJs)).found.length === 0);

// The tabs by keyboard and by the browser's Back button.
await js(`document.querySelector('#tabs a[href="#history"]').focus()`);
await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
const byKey = await waitFor(`!document.getElementById("view-history").hidden && document.getElementById("view-guide").hidden`, 5000);
await js(`history.back()`);
check("Enter opens a tab, and Back returns to the one before", byKey && await waitFor(`!document.getElementById("view-guide").hidden`, 5000));
await view("check");

// 3. A run with each fixture, and one with answers. The first two declare no
// interface, so the page must say so and that nothing was assessed.
const notAssessed = "No interface is declared (not counted).";
const ANSWERS = "Add your answers", PROFILE = "Check against the profile", DATA = PROFILE + ", as data", POLICY = "Evaluate the algorithm policy";
const fixtureRuns = [[join(fixtures, "tls-lab-x25519.cdx-1.7.json"), null, notAssessed, [PROFILE, DATA, POLICY]],
                     [join(fixtures, "pki-lab-mldsa44.cdx-2.0.json"), null, notAssessed, [PROFILE, DATA, POLICY]],
                     [join(scannerFixtures, "source-scan-1.6.cdx.json"), join(scannerFixtures, "answers-complete.json"), "Done",
                      [ANSWERS, PROFILE, DATA, POLICY]]];
let n = 0;
for (const [path, answersPath, starts, tools] of fixtureRuns) {
  const file = path.split("/").pop() + (answersPath ? " with " + answersPath.split("/").pop() : "");
  n += 1;
  await viewport(1280);
  await setFile("#cbom-file", path);
  await setFile("#answers-file", answersPath);
  if (answersPath) await js(`document.getElementById("product-name").value = "my product"`);
  await js(`document.getElementById("run-form").requestSubmit()`);
  await js(`document.getElementById("product-name").value = ""`);
  const done = await waitFor(`document.getElementById("run-status").textContent.startsWith(${lit(starts)})`, 120000);
  const warned = await js(`!document.getElementById("report-warning").hidden`);
  check(`a run with ${file} shows the report`, done && warned === (starts === notAssessed), await js(`document.getElementById("run-status").textContent + " " + document.getElementById("run-error").textContent`));
  const steps = await js(`[...document.querySelectorAll("#report-steps .step summary")].map(h => h.textContent)`);
  check(`the report has one part per step, in plain words (${file})`, steps.length === tools.length && tools.every((t, i) => new RegExp("^" + (i + 1) + "\\. " + t + ": .+\\(exit \\d\\)$").test(steps[i])), steps.join(" | "));
  const parts = await js(`[...document.querySelectorAll("#report-steps .step")].map(a => ({ open: a.open,
      repeat: a.querySelector("p code").textContent, output: !!a.querySelector("pre"),
      scroll: [...a.querySelectorAll("pre")].every(p => ["auto", "auto auto"].includes(getComputedStyle(p).overflow) && p.tabIndex === 0) }))`);
  check(`each step keeps its output, folded, and says how to repeat it (${file})`,
        parts.every((p) => /^[a-z0-9_]+\.py /.test(p.repeat) && p.scroll && !p.open) && parts.at(-1).output, JSON.stringify(parts));
  // The two tables hold what the tools counted: as many rows as the failed rows, and as many as the policy's statuses.
  const tables = await js(`(async () => { const s = (await (await fetch("/api/history")).json()).entries.at(-1).steps;
    const sum = (key) => Object.values((s.find((x) => x[key]) || {})[key] || {}).reduce((a, b) => a + b, 0);
    const rows = [...document.querySelectorAll("#report-findings table")].map((t) => t.tBodies[0].rows.length);
    return { rows, want: [sum("failedRows"), sum("summary")].filter((n) => n), first: document.querySelector("#report-findings tbody tr").textContent }; })()`);
  check(`the tables have a row for each item not met and each algorithm (${file})`, JSON.stringify(tables.rows) === JSON.stringify(tables.want), JSON.stringify(tables));
  const glance = await js(`[...document.querySelectorAll("#report-table tbody tr")].map(r => [...r.cells].map(c => c.textContent).join(": "))`);
  check(`the table at the top has one line per step, with its counts (${file})`, glance.length === tools.length - 1 && glance.some((g) => g.startsWith(PROFILE + ": ") && /not met: MUST \d+, SHOULD \d+, MAY \d+$/.test(g)), glance.join(" | "));
  // The page moves focus once it has reloaded the history.
  check(`only an evaluated run has a record (${file})`, await js(`document.getElementById("record-print").hidden === ${starts === notAssessed} && (document.getElementById("record").childElementCount === 0) === ${starts === notAssessed}`));
  check(`focus moves to the report (${file})`, await waitFor(`document.activeElement.id === "report-h"`, 10000));
  // The page reloads the history after it says "Done".
  await waitFor(`document.querySelectorAll("#history-table tbody tr").length === ${n}`, 10000);
  const rows = await js(`document.querySelectorAll("#history-table tbody tr").length`);
  check(`history shows ${n} entr${n === 1 ? "y" : "ies"}`, rows === n, rows);
  const files = await js(`document.querySelector("#history-table tbody tr td[data-label='Files and rules']").textContent`);
  check(`the newest history entry says whether an answers file was sent (${file})`,
        answersPath ? /Answers [0-9a-f]{12}…[0-9a-f]{64}/.test(files) : files.includes("Answers: none sent"), files);
  for (const w of [320, 375, 1280]) {
    await viewport(w);
    await noHorizontalScroll(`report (${file}) at ${w}px`);
    await shot(`03-report-${n}-${w}`);
    if (n === 3 && w === 1280) await readmeShot("report", "report-h", "report-findings");
    await js(`document.querySelectorAll("#report-steps details").forEach((d) => { d.open = true; })`);
    await noHorizontalScroll(`report, opened (${file}) at ${w}px`);
    await js(`document.querySelectorAll("#report-steps details").forEach((d) => { d.open = false; })`);
    await view("history");
    await js(`document.querySelectorAll("#history-table details").forEach((d) => { d.open = true; })`);
    await noHorizontalScroll(`history, opened (${file}) at ${w}px`);
    if (n === 3) await shot(`03-history-${w}`);
    await view("check");
  }
}

// Without the page's script a form sends itself, and with GET it would put a password into the address.
check("every form posts", await js(`document.forms.length === 10 && [...document.forms].every((f) => f.method === "post")`));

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
// one bom-ref twice, one that names nothing, one that is no algorithm, and a suite list that is not a list
const suites = await js(`(() => { const alg = (r) => ({ type: "cryptographic-asset", name: r, "bom-ref": r, cryptoProperties: { assetType: "algorithm" } });
  const proto = (r, cipherSuites) => ({ type: "cryptographic-asset", name: r, "bom-ref": r, cryptoProperties: { assetType: "protocol", protocolProperties: { type: "tls", cipherSuites } } });
  const a = answersSkeleton({ components: [alg("kem"), alg("aes"), alg("unused"),
    proto("tls", [{ algorithms: ["kem", "aes"] }, { algorithms: ["aes", "gone", "tls"] }, null]), proto("odd", "x")] }, "now");
  return JSON.stringify([a.interfaces.map((i) => i.uses), a.$comment.split("only what it uses: ")[1]]); })()`);
check("it shows what the cipher suites offer and never fills it in as used",
      suites === JSON.stringify([[[], []], '{"interface-1":[{"bom-ref":"kem"},{"bom-ref":"aes"}]}']), suites);
// What a protocol supports by property, as the profile asks of protocols other than TLS: a name twice, and other properties.
const stated = await js(`(() => { const proto = (r, properties) => ({ type: "cryptographic-asset", name: r, "bom-ref": r, properties, cryptoProperties: { assetType: "protocol" } });
  const p = (name, value) => ({ name: "pkic:profile:" + name, value });
  const a = answersSkeleton({ components: [proto("opc", [p("keyExchangeSupported", "X25519"), p("authenticationSupported", "Ed25519"), p("keyExchange", "x"), { name: "other" }, null]),
    proto("odd", "x")] }, "now");
  return JSON.stringify([a.interfaces.map((i) => [i.uses, "properties" in i]), a.$comment.match(/not what it uses: (.*?)\\. If what it uses/)[1]]); })()`);
check("it shows what properties say a protocol supports and never fills it in as used",
      stated === JSON.stringify([[[[], false], [[], false]], '{"interface-1":["keyExchange: X25519","authentication: Ed25519"]}']), stated);
// A protocol that points to its algorithms: 1.6's array, 1.7's and 2.0's objects, a ref twice and one that is no algorithm.
const links = await js(`(() => { const alg = (r) => ({ type: "cryptographic-asset", name: r, "bom-ref": r, cryptoProperties: { assetType: "algorithm" } });
  const proto = (r, protocolProperties) => ({ type: "cryptographic-asset", name: r, "bom-ref": r, cryptoProperties: { assetType: "protocol", protocolProperties } });
  const note = (components) => answersSkeleton({ components }, "now").$comment.match(/the interface that names it: (.*?)\\. If a scan/);
  return JSON.stringify([(note([alg("kem"), alg("aes"), proto("old", { cryptoRefArray: ["kem", "old", "kem"] }), proto("plain", {}),
    proto("new", { relatedCryptographicAssets: [{ type: "algorithm", ref: "aes" }, null] })]) || [])[1], note([alg("kem"), proto("plain", {})])]); })()`);
check("it warns where the CBOM links algorithms to a protocol, which the profile reads as in use",
      links === JSON.stringify(['{"interface-1":[{"bom-ref":"kem"}],"interface-3":[{"bom-ref":"aes"}]}', null]), links);
const subjects = JSON.parse(await js(`JSON.stringify([
  { metadata: { component: { name: "a" } } }, { metadata: { component: { name: "a", purl: "pkg:generic/a@1", properties: [{ name: "pkic:profile:subjectType", value: "product" }] } } },
  { inventories: [{ subject: { name: "a", identifiers: [{}] }, components: [{ type: "cryptographic-asset", name: "TLS", cryptoProperties: { assetType: "protocol" } }] }] },
  {} ].map((c) => { const a = answersSkeleton(c, "now"); return [a.subject, a.interfaces[0].name]; }))`));
check("it asks for the subject's type and identifier where the CBOM has none, in 1.x and in 2.0",
      JSON.stringify(subjects) === '[[{"type":"","identifier":""},""],[null,""],[{"type":""},"TLS"],[{"componentType":"application","name":"","type":"","identifier":""},""]]',
      JSON.stringify(subjects));
const evaluate = (answers) => js(`(async () => { const b = (t) => btoa(unescape(encodeURIComponent(t)));
  const cbom = await document.getElementById("cbom-file").files[0].text();
  const r = await api("POST", "/api/evaluate", { cbom: b(cbom), answers: b(${lit(JSON.stringify(answers))}) });
  const out = (r.data.steps || []).map((s) => s.stdout).find((t) => t.includes("VERDICT")) || "";
  return { status: r.status, result: r.data.result, error: r.data.error, failed: (out.match(/\\[FAIL\\] interface-disclosure#P\\d+/g) || []) }; })()`);
const asIs = await evaluate(started);
check("the tool refuses it with its blanks left", asIs.status === 422 && asIs.error.startsWith("INPUT:"), JSON.stringify(asIs));
started.producer.name = "Example Org";
started.lifecycleStage = "implemented";
started.coverage = "partial";
Object.assign(started.subject, { type: "product", identifier: "pkg:generic/example@1" }, "name" in started.subject ? { name: "Example" } : {});
started.absent["management-interface"] = "configured-out-of-band";
for (const i of started.interfaces) Object.assign(i, { name: i.name || "listener", interfaceType: "service", endpointRoles: { client: "a", server: "b" } });
const filled = await evaluate(started);
check("the tools evaluate it with its blanks filled", filled.status === 200 && filled.result === "evaluated", JSON.stringify(filled));
const without = await evaluate({ ...started, subject: "name" in started.subject ? { componentType: "application", name: "Example" } : undefined, absent: undefined });
check("then no rule about the document as a whole (P1 to P6) is unmet; without those answers P2, P3 and P5 are",
      filled.failed.length === 0 && without.failed.map((f) => f.slice(-2)).join() === "P2,P3,P5", JSON.stringify([filled, without]));
n += 3;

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
const markup = await js(`({ shown: ["report-steps", "report-findings"].every((id) => document.getElementById(id).textContent.includes("<img src=x onerror=")),
  run: window.ran === undefined, nodes: document.querySelectorAll("#main img[src=x], #main script").length })`);
check("markup in a CBOM and its answers is shown as text and does not run", markup.shown && markup.run && markup.nodes === 0, JSON.stringify(markup));
await waitFor(`document.querySelectorAll("#history-table tbody tr").length === ${n + 1}`, 10000);
n += 1;

// An answers file the converter refuses: its message, as it printed it, and a
// history line.
await viewport(1280);
await setFile("#cbom-file", join(scannerFixtures, "source-scan-1.6.cdx.json"));
await setFile("#answers-file", join(scannerFixtures, "answers-network-scan.json"));
await js(`document.getElementById("run-form").requestSubmit()`);
const refusedShown = await waitFor(`document.getElementById("run-error").textContent.startsWith('The step "Add your answers" refused the input. INPUT: ')`, 120000);
await waitFor(`document.querySelectorAll("#history-table tbody tr").length === ${n + 1}`, 10000);
const refused = await js(`({ error: document.getElementById("run-error").textContent, report: document.getElementById("report").hidden, rows: document.querySelectorAll("#history-table tbody tr").length })`);
check("a refused answers file shows the converter's message, hides the report and adds a history line",
      refusedShown && refused.report && refused.rows === n + 1 && refused.error.includes("matches 0 elements"), JSON.stringify(refused));
n += 1;
for (const w of [320, 375, 1280]) {
  await viewport(w);
  await noHorizontalScroll(`a refused answers file at ${w}px`);
  await shot(`04-refused-${w}`);
}

// The user's own policy: the verdicts are by it, and one that names a file is refused before a tool runs.
await viewport(1280);
const ownPolicy = JSON.parse(readFileSync(join(scannerFixtures, "../../../docs/methodology/policies/policy-algorithm-transition.policy.json"), "utf8"));
Object.assign(ownPolicy, { policyId: "my.policy", version: "1", schedule: [
  { when: { quantumVulnerable: true }, disallowedAfter: "2020-12-31" }, { when: { quantumVulnerable: false }, status: "acceptable" }] });
writeFileSync(join(shots, "own.policy.json"), JSON.stringify(ownPolicy));
writeFileSync(join(shots, "file.policy.json"), JSON.stringify({ ...ownPolicy, classificationSource: { file: "/etc/hostname" } }));
await setFile("#cbom-file", join(scannerFixtures, "source-scan-1.6.cdx.json"));
await setFile("#answers-file", join(scannerFixtures, "answers-complete.json"));
await setFile("#policy-file", join(shots, "own.policy.json"));
await js(`document.getElementById("product-name").value = "my product"`);
await js(`document.getElementById("run-form").requestSubmit()`);
const byOwn = await waitFor(`document.getElementById("report-findings").textContent.includes("By your own policy, on ")`, 120000);
await waitFor(`document.querySelectorAll("#history-table tbody tr").length === ${n + 1}`, 10000);
const own = await js(`({ statuses: [...document.querySelectorAll("#report-findings table:last-of-type tbody tr")].map((r) => r.cells[3].textContent),
  head: document.getElementById("report").textContent.includes("SHA-256 of your policy"), files: document.querySelector("#history-table tbody tr td[data-label='Files and rules']").textContent })`);
check("a run with the user's own policy says so, judges by it and keeps its SHA-256",
      byOwn && own.head && own.statuses.includes("disallowed") && !own.statuses.includes("deprecated") && /Your policy [0-9a-f]{12}…[0-9a-f]{64}/.test(own.files), JSON.stringify(own));
n += 1;
const changed = await js(`({ about: document.getElementById("changes-about").textContent, shown: !document.getElementById("report-changes").hidden,
  rows: [...document.querySelectorAll("#changes-table tbody tr")].map((r) => [...r.cells].map((c) => c.textContent)) })`);
const summaries = await js(`(async () => { const e = (await (await fetch("/api/history")).json()).entries.filter((x) => x.productId && x.result === "evaluated").slice(-2);
  const s = e.map((x) => x.steps.find((y) => y.summary).summary);
  return [...new Set(s.flatMap(Object.keys))].filter((k) => (s[0][k] || 0) !== (s[1][k] || 0)).map((k) => [k, String(s[0][k] || 0), String(s[1][k] || 0)]); })()`);
check("the second check of a product says what changed: only the policy, and exactly the counts that differ",
      changed.shown && changed.about.includes("The CBOM is the same, the answers file the same, your policy different, and the rules and tools the same.") &&
      summaries.length > 0 && JSON.stringify(changed.rows.slice().sort()) === JSON.stringify(summaries.slice().sort()), JSON.stringify([changed, summaries]));
check("it says that it compares results and not the CBOMs", await js(`document.getElementById("changes-limit").checkVisibility()`));

// Two versions of a CBOM, compared in the browser: what is gone, what is new, and nothing sent.
const lab = (version, group) => ({ bomFormat: "CycloneDX", specVersion: "1.7", version: 1, components: [
  { type: "application", name: "server", components: [{ type: "cryptographic-asset", name: group, "bom-ref": "k",
    cryptoProperties: { assetType: "algorithm", algorithmProperties: { primitive: "kem" } } }] },
  { type: "cryptographic-asset", name: "RSA", cryptoProperties: { assetType: "algorithm", algorithmProperties: { parameterSetIdentifier: "2048" } } },
  { type: "cryptographic-asset", name: "leaf " + version, cryptoProperties: { assetType: "certificate" } },
  { type: "cryptographic-asset", name: "TLS", cryptoProperties: { assetType: "protocol", protocolProperties: { type: "tls", version,
    cipherSuites: [{ name: "TLS_AES_256_GCM_SHA384", tlsGroups: [group] }, null] } } }] });
const badName = "<img src=x onerror=window.marked=1>";
const newer = lab("1.2", badName);
newer.components.push(newer.components[1]);
const v20 = { specFormat: "CycloneDX", specVersion: "2.0", inventories: [{ components: lab("1.3", "X25519MLKEM768").components }] };
for (const [name, doc] of Object.entries({ "earlier.cdx": lab("1.3", "X25519MLKEM768"), "newer.cdx": newer, "v20.cdx": v20, "empty.cdx": { components: [] } })) {
  writeFileSync(join(shots, name + ".json"), JSON.stringify(doc));
}
writeFileSync(join(shots, "not-json.cdx.json"), "null");
// A service, nested in 1.x and a component in 2.0, and a protocol state their algorithms by property alone: a lost ML-KEM shows.
const byProperty = await js(`(() => { const p = (name, value) => ({ name: "pkic:profile:" + name, value });
  const cbom = (kex) => ({ services: [{ name: "a", services: [{ name: "b", properties: [p("keyExchange", kex), p("interfaceType", "service"), p("constructor", kex), null] }] }, null],
    components: [{ type: "cryptographic-asset", name: "opc", properties: [p("keyExchangeSupported", kex), p("keyExchangeSupported", "x25519")], cryptoProperties: { assetType: "protocol" } }] });
  const v2 = (kex) => ({ inventories: [{ components: [{ type: "application", components: [{ type: "service", properties: [p("authenticationSupported", kex)] }] }] }, null] });
  return JSON.stringify([cbom, v2].map((f) => namesChanged(cryptoNames(f("X25519MLKEM768")), cryptoNames(f("X448"))))); })()`);
check("a comparison reads what the profile's properties state for a service and a protocol", byProperty === JSON.stringify([
  [["Key exchange, supported", "X25519MLKEM768", 1, 0], ["Key exchange, in use", "X25519MLKEM768", 1, 0], ["Key exchange, supported", "X448", 0, 1], ["Key exchange, in use", "X448", 0, 1]],
  [["Authentication, supported", "X25519MLKEM768", 1, 0], ["Authentication, supported", "X448", 0, 1]]]), byProperty);
// The later 2.0 drafts name a protocol's options in its composition: a name, a suite with its algorithms, a protocol or a link.
const byComposition = await js(`(() => { const cbom = (aes, group, linked) => ({ inventories: [{ components: [
    { type: "cryptographic-asset", refId: "a1", name: linked, cryptoProperties: { assetType: "certificate" } },
    { type: "cryptographic-asset", refId: "t", name: "IKE", cryptoProperties: { assetType: "protocol", protocolProperties: { type: "ike", version: "2", composition: [
      { role: "encryption", algorithmSet: [{ name: "ENCR_AES_GCM_16", identifier: "20", algorithms: [aes, null] }] },
      { role: "key-exchange", algorithmSet: ["x25519", group, null] }, { role: "signature", algorithmSet: [{ ref: "a1" }] },
      { algorithmSet: [{ protocol: "esp", version: "3" }] }, null] } } }] }] });
  const names = cryptoNames(cbom("AES-256", "ML-KEM-768", "Ed25519"));
  return JSON.stringify([[...names.keys()].map((k) => JSON.parse(k)), namesChanged(names, cryptoNames(cbom("AES-128", "x448", "RSA")))]); })()`);
check("a comparison reads the options of a protocol's composition, with the algorithms of a suite", byComposition === JSON.stringify([
  [["Protocol", "ike 2"], ["Protocol option, encryption", "ENCR_AES_GCM_16 (AES-256)"], ["Protocol option, key-exchange", "x25519"],
    ["Protocol option, key-exchange", "ML-KEM-768"], ["Protocol option, signature", "Ed25519"], ["Protocol option", "esp 3"]],
  [["Protocol option, encryption", "ENCR_AES_GCM_16 (AES-256)", 1, 0], ["Protocol option, key-exchange", "ML-KEM-768", 1, 0], ["Protocol option, signature", "Ed25519", 1, 0],
    ["Protocol option, encryption", "ENCR_AES_GCM_16 (AES-128)", 0, 1], ["Protocol option, key-exchange", "x448", 0, 1], ["Protocol option, signature", "RSA", 0, 1]]]), byComposition);
const compareStatus = `document.getElementById("compare-status").textContent`;
const compared = (until) => waitFor(`${compareStatus}.includes(${JSON.stringify(until)})`, 10000);
await js(`document.getElementById("cbom-file").value = ""`);
await setFile("#earlier-file", join(shots, "earlier.cdx.json"));
check("a comparison asks for the new CBOM", await compared("Now choose the CBOM of the new version"));
await js(`performance.clearResourceTimings()`);
await setFile("#cbom-file", join(shots, "newer.cdx.json"));
await compared("No longer listed: 3. Newly listed: 3. Listed a different number of times: 1. The earlier file is not in your history.");
const rowsCompared = await js(`[...document.querySelectorAll("#compare-table tbody tr")].map((r) => [...r.cells].map((c) => c.textContent))`);
check("it lists what is gone, what is new and what is listed more often, without certificates, as text",
      JSON.stringify(rowsCompared) === JSON.stringify([["Algorithm", "X25519MLKEM768", "1", "not listed"], ["Protocol", "tls 1.3", "1", "not listed"],
        ["TLS group", "X25519MLKEM768", "1", "not listed"], ["Algorithm", badName, "not listed", "1"], ["Protocol", "tls 1.2", "not listed", "1"],
        ["TLS group", badName, "not listed", "1"], ["Algorithm", "RSA 2048", "1", "2"]]) && !await js(`window.marked`), JSON.stringify(rowsCompared));
check("it sends nothing", await js(`performance.getEntriesByType("resource").length`) === 0);
for (const w of [320, 1280]) {
  await viewport(w);
  await js(`document.getElementById("compare-h").scrollIntoView()`);
  await noHorizontalScroll(`a comparison at ${w}px`);
  await shot(`05-compare-${w}`);
}
await setFile("#cbom-file", join(shots, "v20.cdx.json"));
check("the same names in a 2.0 file are the same", await compared("Both files list the same names, the same number of times."));
await setFile("#earlier-file", join(scannerFixtures, "source-scan-1.6.cdx.json"));
check("it says when the earlier file was checked here", await compared("The earlier file was last checked here on 20"));
await setFile("#cbom-file", join(shots, "not-json.cdx.json"));
check("a file that is no CBOM is refused", await compared("is not a CycloneDX JSON document") && await js(`document.getElementById("compare-table").childElementCount`) === 0);
await setFile("#cbom-file", join(shots, "empty.cdx.json"));
await setFile("#earlier-file", join(shots, "empty.cdx.json"));
check("two files without a name to compare are not called the same", await compared("so there is nothing to compare"));
await js(`document.getElementById("to-compare").click()`);
check("the report leads to the comparison", await js(`document.activeElement.id`) === "compare-h");
await js(`document.getElementById("earlier-file").value = ""`);
await setFile("#cbom-file", join(scannerFixtures, "source-scan-1.6.cdx.json"));
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`a run with a policy at ${w}px`); await shot(`05-policy-${w}`); }
// The record for paper: this run and nothing else of the page.
const record = await js(`({ shown: !document.getElementById("record-print").hidden, text: document.getElementById("record").textContent,
  onScreen: document.getElementById("record").checkVisibility(), sha: document.querySelector("#report-head .mono").textContent })`);
check("a run can be printed as a record: the file, what it states, the check, and what it does not show",
      record.shown && !record.onScreen && ["CBOM record: my product", "source-scan-1.6.cdx.json", "CycloneDX 1.6, JSON", record.sha, "pkic.example.interface-disclosure",
        "MUST 0, SHOULD 5, MAY 7", "the producer's own policy", "It is not a certificate", "What this does not show"].every((t) => record.text.includes(t)), record.text.slice(0, 200));
await send("Emulation.setEmulatedMedia", { media: "print" });
const makers = await js(`JSON.stringify([{}, { metadata: { tools: [{ vendor: "v", name: "old", version: "1" }, null] } },
  { metadata: { tools: { components: [{ name: "scan", version: "2" }, { name: "bare" }], services: [{ name: "svc" }] } } }, { metadata: { tools: "x" } }].map(madeWith))`);
check("the record names the tools the CBOM names, in both forms CycloneDX has, and says when it names none",
      makers === '["none given","old 1","scan 2, bare, svc","none given"]' && record.text.includes("Made with, as it saysnone given"), makers);
check("on paper there is only the record", await js(`document.getElementById("record").checkVisibility() &&
  [...document.body.children].every((e) => e.id === "record" || !e.checkVisibility())`));
await send("Emulation.setEmulatedMedia", { media: "" });
const pdf = Buffer.from((await send("Page.printToPDF", { paperWidth: 8.27, paperHeight: 11.69 })).data, "base64").toString("latin1");
check("the record of the example takes one or two pages of A4", [1, 2].includes((pdf.match(/\/Type\s*\/Page[^s]/g) || []).length));
check("the history names the product", await js(`document.querySelector("#history-table tbody tr").textContent.includes("Product: my product")`));
await setFile("#policy-file", join(shots, "file.policy.json"));
await js(`document.getElementById("run-form").requestSubmit()`);
check("a policy that names a file of its own is refused, with the reason",
      await waitFor(`document.getElementById("run-error").textContent.includes("classificationSource must be the one")`, 20000),
      await js(`document.getElementById("run-error").textContent`));
await setFile("#policy-file", null);
// The same product once more, its answers without the library of one interface: the comparison names that rule.
const less = JSON.parse(readFileSync(join(scannerFixtures, "answers-complete.json"), "utf8"));
delete less.interfaces[0].properties.implementingLibrary;
writeFileSync(join(shots, "less.answers.json"), JSON.stringify(less));
await setFile("#answers-file", join(shots, "less.answers.json"));
await js(`document.getElementById("policy-file").value = ""`);
await js(`document.getElementById("run-form").requestSubmit()`);
await waitFor(`document.querySelectorAll("#history-table tbody tr").length === ${n + 1}`, 120000);
n += 1;
const ruleRows = await js(`[...document.querySelectorAll("#changes-table tbody tr")].map((r) => [...r.cells].map((c) => c.textContent).join(" | ")).filter((t) => t.includes("#"))`);
check("the comparison names the rule that is no longer met, and in how many places",
      ruleRows.length === 1 && /^MUST: implementingLibrary \(interface-disclosure#I9\) \| 0 \| 1$/.test(ruleRows[0]), JSON.stringify(ruleRows));
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`a comparison that names a rule at ${w}px`); await shot(`06-changes-${w}`); }
await js(`document.getElementById("product-name").value = ""`);
await view("account");
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`the Account tab with a product at ${w}px`); }
check("the Account tab lists the product once", await js(`[...document.querySelectorAll("#products-table tbody tr")].map((r) => r.cells[0].textContent).join()`) === "my product");
await js(`document.querySelector("#products-table button").click()`);
check("and deletes its name, also from the history", await waitFor(`document.getElementById("products-section").hidden && !document.getElementById("history-table").textContent.includes("my product")`, 5000));
await view("check");

// Keyboard on the application: walk through it and check every focus ring.
for (const name of ["check", "history", "guide", "account"]) {
  await viewport(name === "guide" ? 320 : 1280);
  await view(name);
  await js(`document.getElementById("main").focus()`);
  const trail = [];
  for (let i = 0; i < 40; i++) {
    const f = await tab();
    if (f.tag === "BODY") break;  // past the last control
    trail.push(f);
  }
  check(`keyboard focus is visible on every control, clear of the fixed tabs: ${name}`, trail.length > 1 && trail.every((f) => f.visible && !f.under),
        trail.map((f) => f.tag + (f.id ? "#" + f.id : "") + (f.visible ? "" : "(NOT VISIBLE)") + (f.under ? "(UNDER THE TABS)" : "")).join(" "));
}

// 4. One entry, then all of them, with the confirm step.
await viewport(375);
await view("history");
await js(`URL.createObjectURL = ((make) => (blob) => { window.saved = blob; return make.call(URL, blob); })(URL.createObjectURL)`);
await js(`document.getElementById("save-history").click()`);
await waitFor(`window.saved`, 5000);
const saved = JSON.parse(await js(`window.saved.text()`));
check("the history downloads as JSON, whole", saved.entries.length === n, saved.entries.length);
await js(`document.querySelector("#history-table tbody tr button").click()`);
await waitFor(`document.querySelectorAll("#history-table tbody tr").length === ${n - 1}`, 5000);
const left = (await js(`fetch("/api/history").then((r) => r.json())`)).entries.map((e) => e.requestId);
check("Delete on a line removes that entry, the newest, and no other", JSON.stringify(left) === JSON.stringify(saved.entries.slice(0, -1).map((e) => e.requestId)), left.length);
n -= 1;
// A shared check: its page is read without an account, compares a copy of the file, and is gone when sharing stops.
const example = join(scannerFixtures, "source-scan-1.6.cdx.json");
const shareButton = `[...document.querySelectorAll("#history-table tbody button")].find((b) => b.textContent === "Share")`;
const evaluated = (await js(`fetch("/api/history").then((r) => r.json())`)).entries.filter((e) => e.result === "evaluated").length;
check("each evaluated check, and no other, can be shared", evaluated > 0 && await js(`[...document.querySelectorAll("#history-table tbody button")].filter((b) => b.textContent === "Share").length`) === evaluated);
await js(shareButton + `.click()`);
const pageLink = `document.querySelector('#history-table a[href^="/#shared="]')`;
check("sharing puts the page's link in the entry", await waitFor(pageLink, 5000) && await js(`document.getElementById("history-status").textContent.startsWith("Shared.")`));
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`the history with a shared entry at ${w}px`); }
const sharedHref = await js(pageLink + `.getAttribute("href")`);
const sharedEntry = (await js(`fetch("/api/history").then((r) => r.json())`)).entries.find((e) => sharedHref.endsWith(e.share || "-"));
await keepReports();
const { cookies } = await send("Network.getCookies", { urls: [base] });
await send("Network.clearBrowserCookies");
await send("Page.navigate", { url: "about:blank" });
await send("Page.navigate", { url: base + sharedHref });
check("the page opens without an account", await waitFor(`!document.getElementById("shared-check").hidden`, 10000) &&
      await js(`document.getElementById("login").hidden && document.getElementById("app").hidden && document.getElementById("tabs").hidden && document.activeElement.id === "shared-h"`));
const sharedText = await js(`document.getElementById("shared").innerText`);
check("it shows the result, the hashes and the rules, and neither the account, the product nor the file",
      [sharedEntry.sha256, sharedEntry.answersSha256 || "", "conform", "MUST ", sharedEntry.toolCommit.slice(0, 12), "not a certificate"].every((t) => sharedText.includes(t)) &&
      !["tester", "Example", "my product", "source-scan"].some((t) => sharedText.includes(t)), sharedText);
const sharedStatus = `document.getElementById("shared-status").textContent`;
await js(`performance.clearResourceTimings()`);
await setFile("#shared-file", example);
check("a copy of the CBOM is recognized", await waitFor(sharedStatus + `.startsWith("Yes: ")`, 5000), await js(sharedStatus));
writeFileSync(join(shots, "changed.cdx.json"), readFileSync(example, "utf8") + "\n");
await setFile("#shared-file", join(shots, "changed.cdx.json"));
check("a changed copy is not, and nothing was sent", await waitFor(sharedStatus + `.startsWith("No: ")`, 5000) && await js(`performance.getEntriesByType("resource").length`) === 0, await js(sharedStatus));
for (const mode of ["light", "dark"]) {
  await theme(mode);
  for (const w of WIDTHS) { await viewport(w); await noHorizontalScroll(`a shared page, ${mode}, at ${w}px`); if (mode === "light" && (w === 320 || w === 1280)) await shot(`06-shared-${w}`); }
}
await theme("system");
await keepReports();
for (const c of cookies) await send("Network.setCookie", { name: c.name, value: c.value, url: base, httpOnly: c.httpOnly, sameSite: c.sameSite });
await load();
await viewport(375);
await view("history");
await js(`[...document.querySelectorAll("#history-table tbody button")].find((b) => b.textContent === "Stop sharing").click()`);
check("sharing stops", await waitFor(`document.getElementById("history-status").textContent.startsWith("No longer shared.") && !${pageLink}`, 5000));
await js(`location.hash = ${lit(sharedHref.slice(2))}`);
check("and the link then says that there is no such page", await waitFor(`document.getElementById("shared-error").textContent.startsWith("There is no such page.") && document.getElementById("shared-check").hidden`, 5000));
await noHorizontalScroll("a shared page that is gone at 375px");
await load();
await view("history");
// More entries than are drawn at first: the newest are the ones shown.
await js(`(async () => { const real = window.fetch; const many = Array.from({ length: 130 }, (_, i) => ({ ...${lit(saved.entries[0])}, requestId: "r" + String(i).padStart(24, "0") }));
  window.fetch = (u, o) => String(u).endsWith("/api/history/export") ? Promise.resolve(new Response(JSON.stringify({ entries: many }))) : real(u, o);
  await loadHistory(); window.fetch = real; window.many = many; })()`);
const drawnRows = await js(`({ rows: document.querySelectorAll("#history-table tbody tr").length, more: document.getElementById("older-history").textContent, shown: !document.getElementById("older-history").hidden })`);
check("of 130 entries the 100 newest are drawn, with a button for the rest", drawnRows.rows === 100 && drawnRows.shown && drawnRows.more === "Show all 130 entries", JSON.stringify(drawnRows));
await js(`loadHistory()`);
await waitFor(`document.querySelectorAll("#history-table tbody tr").length === ${n}`, 5000);
// The rules change: a CBOM last checked under the earlier ones is named once, until it is checked again.
const due = `({ shown: !document.getElementById("rules-changed").hidden, text: document.getElementById("rules-changed").textContent, marks: document.querySelectorAll("#history-table strong").length })`;
const same = await js(due);
await js(`(async () => { const real = window.fetch, one = ${lit(saved.entries[0])}, was = "0".repeat(40);
  const entries = [{ ...one, toolCommit: was }, { ...one, toolCommit: was }, { ...one, sha256: "b".repeat(64), toolCommit: was }, { ...one, sha256: "b".repeat(64) }];
  window.fetch = (u, o) => String(u).endsWith("/api/history/export") ? Promise.resolve(new Response(JSON.stringify({ entries }))) : real(u, o);
  await loadHistory(); window.fetch = real; })()`);
const moved = await js(due);
await noHorizontalScroll("the history after a change of rules at 375px");
await shot("06-rules-changed-375");
check("a CBOM last checked under earlier rules is counted once, and one checked again is not",
  !same.shown && same.marks === 0 && moved.shown && moved.marks === 3 && moved.text.startsWith("1 CBOM was last checked under earlier rules"), JSON.stringify([same, moved]));
await js(`loadHistory()`);
await waitFor(`document.getElementById("rules-changed").hidden && document.querySelectorAll("#history-table tbody tr").length === ${n}`, 5000);
await js(`document.getElementById("delete-history").scrollIntoView(); document.getElementById("delete-history").click()`);
const confirm = await js(`({ shown: !document.getElementById("delete-confirm").hidden, q: document.getElementById("delete-question").textContent, focus: document.activeElement.id })`);
check("delete asks first, with the count, and focuses Cancel", confirm.shown && confirm.q.includes(`all ${n} entries`) && confirm.focus === "delete-no", JSON.stringify(confirm));
await noHorizontalScroll("the confirm step at 375px");
await shot("05-confirm-375");
await js(`document.getElementById("delete-no").click()`);
check("Cancel keeps the history", await js(`document.getElementById("delete-confirm").hidden && document.querySelectorAll("#history-table tbody tr").length === ${n} && document.activeElement.id === "delete-history"`));
await js(`document.getElementById("delete-history").click()`);
await js(`document.getElementById("delete-yes").click()`);
check("Delete removes it", await waitFor(`document.getElementById("history-status").textContent === "Deleted ${n} entries." && document.getElementById("history-table").hidden`));
const serverSide = await js(`fetch("/api/history").then(r => r.json())`);
check("the server's history is empty", serverSide.entries && serverSide.entries.length === 0, JSON.stringify(serverSide));
await shot("06-deleted-375");

// Logging out brings a fresh page, with nothing of the account left in it.
await js(`window.before = true, document.getElementById("logout").click()`);
check("logging out leaves nothing of the account in the page", await waitFor(`!window.before && !document.getElementById("login").hidden`, 10000) &&
      await js(`document.getElementById("details-company").value === "" && document.getElementById("who").textContent === "" && ["history-table", "tokens-table", "products-table"].every((t) => document.getElementById(t).tBodies[0].rows.length === 0)`));

// An invite link: the invited person sets a password, is logged in, and the link is spent.
await js(`location.hash = ${lit(inviteLink)}`);
await waitFor(`!document.getElementById("invite").hidden`);
for (const w of [320, 375, 1280]) { await viewport(w); await noHorizontalScroll(`the invite at ${w}px`); }
await shot("07-invite-1280");
const setPassword = (a, b) => js(`(() => { const f = document.getElementById("invite-form"); f.password.value = ${lit(a)};
  f.again.value = ${lit(b)}; f.requestSubmit(); })()`);
await setPassword("a password of a guest", "another");
check("an invite names the account and refuses two passwords that differ",
      await js(`document.getElementById("invite-name").textContent === "guest" && document.getElementById("invite-error").textContent === "The two passwords differ."`));
await setPassword("a password of a guest", "a password of a guest");
await waitFor(`!document.getElementById("app").hidden && document.getElementById("who").textContent === "guest"`);
check("with one password set, the guest is logged in and the link has left the address",
      await js(`document.getElementById("who").textContent === "guest" && location.hash === ""`));
// An organization outside Japan waits for the operator's check.
await view("account");
await fill({ ...mine, country: "DE" }, true);
await js(`document.getElementById("details-form").terms.checked = false`);  // as an account that loads late does
check("an account outside Japan is told that the operator checks it first", await waitFor(`document.getElementById("details-status").textContent.includes("Foreign User List")`, 10000) && await js(notReady),
      await js(`document.getElementById("details-status").textContent`));
await noHorizontalScroll("an account that waits, at 1280px");
await fill(mine, false);
await waitFor(`document.getElementById("details-status").textContent === "Saved. You can run a check now."`, 10000);
await js(`(() => { document.getElementById("keep-days").value = "30"; document.getElementById("keep-form").requestSubmit(); })()`);
check("the history's days can be shortened, and only shortened", await waitFor(`document.getElementById("keep-status").textContent === "Entries are now kept for 30 days."`, 10000) &&
      await waitFor(`[...document.getElementById("keep-days").options].map((o) => o.value).join() === "30,7,1"`, 5000));
const change = (current, next) => js(`(() => { const f = document.getElementById("password-form"); f.current.value = ${lit(current)};
  f.password.value = f.again.value = ${lit(next)}; f.requestSubmit(); })()`);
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
await js(`location.hash = ${lit(inviteLink)}`);
await waitFor(`!document.getElementById("invite").hidden`);
await setPassword("a password of a guest", "a password of a guest");
check("the link does not work twice", await waitFor(`document.getElementById("invite-error").textContent.startsWith("this link has been used")`, 10000));

// Closing the account: it asks first, and the login is gone.
await js(`(() => { history.replaceState(null, "", "/"); document.getElementById("login").hidden = false; })()`);
await load();
await js(`(() => { const f = document.getElementById("login-form"); f.name.value = "guest"; f.password.value = "another long password"; f.requestSubmit(); })()`);
await waitFor(`!document.getElementById("app").hidden`);
await view("account");
// Two-step login, with an authenticator app of our own (RFC 6238).
const appCode = (key, off = 0) => {
  const bits = [...key.replaceAll(" ", "")].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + off));
  const h = createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(step).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1000000).padStart(6, "0");
};
const secondStep = (form, fields) => js(`(() => { const f = document.getElementById("${form}"); Object.entries(${lit(fields)}).forEach(([k, v]) => { f.elements[k].value = v; }); f.requestSubmit(); })()`);
await secondStep("two-step-start", { current: "another long password" });
check("turning two-step login on shows a key for the app", await waitFor(`!document.getElementById("two-step-confirm").hidden && document.getElementById("two-step-key").value.length === 39 && document.getElementById("two-step-uri").protocol === "otpauth:"`, 10000));
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`turning two-step login on at ${w}px`); if (w === 1280) await shot("06-two-step"); }
const appKey = await js(`document.getElementById("two-step-key").value`);
await secondStep("two-step-confirm", { code: appCode(appKey, -1) });
check("a code of the app turns it on, and the key leaves the page", await waitFor(`!document.getElementById("two-step-stop").hidden && document.getElementById("two-step-key").value === ""`, 10000));
await js(`document.getElementById("logout").click()`);
await waitFor(`!document.getElementById("login").hidden`, 5000);
await secondStep("login-form", { name: "guest", password: "another long password" });
check("the login then asks for a code", await waitFor(`!document.getElementById("login-code-field").hidden && document.activeElement.id === "login-code"`, 10000));
await noHorizontalScroll("the login with a code");
await secondStep("login-form", { code: appCode(appKey) });
check("and takes it", await waitFor(`!document.getElementById("app").hidden && document.getElementById("login-password").value === ""`, 10000));
await view("account");
check("with two-step login a new password asks for the code too", await waitFor(`!document.getElementById("password-code-field").hidden && document.getElementById("password-code").required`, 10000));
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`the password form with a code at ${w}px`); }
await secondStep("password-form", { current: "another long password", password: "another long password", again: "another long password", code: "000000" });
check("a wrong code changes nothing", await waitFor(`document.getElementById("password-error").textContent.startsWith("wrong code")`, 10000));
await secondStep("password-form", { code: appCode(appKey, 1) });
check("and the right one changes it", await waitFor(`document.getElementById("password-status").textContent.startsWith("Changed.")`, 10000));
await js(`document.getElementById("close-account").click()`);
check("closing asks first and focuses Cancel", await js(`!document.getElementById("close-confirm").hidden && document.activeElement.id === "close-no"`));
await js(`document.getElementById("close-yes").click()`);
check("the account is closed and logged out", await waitFor(`!document.getElementById("login").hidden && document.getElementById("login-error").textContent === "Your account is closed."`, 10000));
await js(`(() => { const f = document.getElementById("login-form"); f.name.value = "guest"; f.password.value = "another long password"; f.requestSubmit(); })()`);
check("its password no longer works", await waitFor(`document.getElementById("login-error").textContent === "wrong name or password"`, 10000));

// The legal pages, in both themes; they follow the choice made on the page.
for (const [path, mode] of [["/legal", "dark"], ["/order", "light"], ["/legal", "light"]]) {
  await js(`localStorage.setItem("theme", "${mode}")`);
  await keepReports();
  await send("Page.navigate", { url: base + path });
  await waitFor(`location.pathname === "${path}" && document.readyState === "complete"`);
  check(`${path} follows the chosen theme: ${mode}`, await js(`document.documentElement.dataset.theme`) === mode);
  for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`${path}, ${mode}, at ${w}px`); }
}

// The contact form: with no script of its own, by keyboard, with errors, and with a text that tries to be markup.
const go = async (path) => {
  await keepReports();
  await send("Page.navigate", { url: base + path });
  await waitFor(`location.pathname === "${path}" && document.readyState === "complete"`);
};
const typed = { topic: "other", email: "reader@example.com", name: `<img src=x onerror="window.ran = 1">`, organization: "w".repeat(200),
  message: `</textarea><script>window.ran = 1</script> \u202egnp.exe\n` + "w".repeat(600) };
const fillContact = (values) => js(`Object.entries(${lit(values)}).forEach(([k, v]) => { document.getElementById("contact-" + k).value = v; })`);
const submitContact = async (path) => {
  await keepReports();
  await js(`window.before = true, document.querySelector("form button").click()`);
  return waitFor(`!window.before && location.pathname === "${path}" && document.readyState === "complete"`, 10000);
};
await js(`localStorage.clear()`);
await send("Network.clearBrowserCookies");
await go("/contact");
await viewport(1280);
const order = [];
for (let i = 0; i < 9; i++) order.push(await tab());
check("Tab goes through the contact form in order, with a visible focus, and never to the hidden field",
      order.slice(0, 8).map((f) => f.id || f.tag).join() === "contact-topic,contact-email,contact-name,contact-organization,contact-country,contact-message,A,BUTTON" &&
      order.slice(0, 8).every((f) => f.visible && f.inView), order.map((f) => f.id || f.tag).join());
check("the hidden field is neither drawn nor in the accessibility tree", await js(`document.getElementById("contact-website").getClientRects().length === 0`) &&
      !JSON.stringify(await send("Accessibility.getFullAXTree")).includes("Leave this field empty"));
await js(`localStorage.setItem("theme", "light")`);
await fillContact({ ...typed, topic: "account", email: "reader at example" });
check("a form with errors comes back, with the focus on what is wrong", await submitContact("/contact") &&
      await js(`document.activeElement.id === "problem" && document.title.startsWith("Error: ") && document.querySelectorAll("#problem a").length === 2`));
await js(`document.querySelector('#problem a[href="#contact-country"]').click()`);
check("and a link there leads to its field", await js(`document.activeElement.id`) === "contact-country");
check("what was typed is still there, as text", await js(`!window.ran && document.getElementById("contact-name").value === ${lit(typed.name)} && document.getElementById("contact-message").value === ${lit(typed.message)}`));
for (const errors of [true, false]) {
  if (!errors) await go("/contact");
  for (const mode of ["light", "dark"]) {
    await js(`document.documentElement.dataset.theme = "${mode}"`);
    for (const w of WIDTHS) {
      await viewport(w);
      await noHorizontalScroll(`the contact form${errors ? " with errors" : ""}, ${mode}, at ${w}px`);
      if (w === 320 || w === 1280) await shot(`09-contact${errors ? "-errors" : ""}-${mode}-${w}`);
    }
  }
}
await js(`document.documentElement.style.fontSize = "200%"`);
await noHorizontalScroll("the contact form with text at twice its size, at 1920px");
await go("/contact");
await fillContact(typed);
check("a form sent at once comes back with its text", await submitContact("/contact") &&
      await js(`document.getElementById("problem").textContent.includes("press Send once more") && document.getElementById("contact-message").value === ${lit(typed.message)}`));
check("the second press sends it, and the receipt number is shown", await submitContact("/contact/sent") && await js(`/^[a-z2-9]{4}-[a-z2-9]{4}$/.test(document.querySelector("strong").textContent)`));
const receipt = await js(`document.querySelector("strong").textContent`);
for (const w of [320, 1280]) { await viewport(w); await noHorizontalScroll(`the page after sending at ${w}px`); }
const stored = (await send("Network.getCookies", { urls: [base] })).cookies.length;
check("and no cookie was set", stored === 0, stored);

// The operator's page: an account from the form to its first log-in, and every action on it.
await js(`fetch("/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "tester", password: ${lit(password)} }) }).then((r) => r.status)`);
await js(`localStorage.clear()`);
await keepReports();
await send("Page.navigate", { url: adminLink });
check("the operator's page opens with its link, and drops the key from the address", await waitFor(`location.port === "${new URL(adminLink).port}" && !document.getElementById("app").hidden && !location.hash`, 10000));
const enter = (id, value) => js(`(() => { const e = document.getElementById("${id}"); e.value = ${lit(value)}; e.dispatchEvent(new Event("change", { bubbles: true })); })()`);
const sendForm = (id) => js(`document.getElementById("${id}").requestSubmit()`);
const operatorError = `document.getElementById("error").textContent`;
await enter("new-company", "Example EOOD"); await enter("new-location", "Sofia"); await enter("new-purpose", "Checking the CBOMs of our own product before each release");
await enter("new-country", "BG");
check("a country outside Japan asks for the check of the list", await js(`!!document.getElementById("new-check-result") && !document.getElementById("again-check-result")`));
await sendForm("new-form");
check("without the check no account is made", await waitFor(`${operatorError}.includes("Foreign User List")`, 5000));
await enter("new-check-list", "2025-09-29"); await enter("new-check-checker", "Operator"); await enter("new-check-result", "clear allow");
for (const mode of ["light", "dark"]) {
  await theme(mode);
  for (const w of WIDTHS) { await viewport(w); await noHorizontalScroll(`the operator's page, ${mode}, a new account, at ${w}px`); }
}
const madeName = await js(`document.getElementById("new-name").value`);
await sendForm("new-form");
check("the account is made, and its link is shown once with the text to send", await waitFor(`document.getElementById("made-text").value.includes("/#invite=${madeName}.")`, 10000), madeName);
check("the operator's page says who is logged in", await js(`/^Logged in now: tester \\(last used .+ ago\\)\\. An update/.test(document.getElementById("now").textContent) && document.querySelector("#list tbody").textContent.includes("Not logged in")`), await js(`document.getElementById("now").textContent`));
check("the list and the account show it", await js(`document.querySelector("#list tbody").textContent.includes("${madeName}") && document.getElementById("one-h").textContent === "Account ${madeName}" && document.getElementById("one-facts").textContent.includes("clear, allow")`));
for (const mode of ["light", "dark"]) {
  await theme(mode);
  for (const w of WIDTHS) {
    await viewport(w); await noHorizontalScroll(`the operator's page, ${mode}, an open account, at ${w}px`);
    if (mode === "light" && (w === 320 || w === 1280)) await shot(`90-operator-${w}`);
  }
}
check("the new message is named at the top and listed", await js(`document.getElementById("messages-new").textContent === "1 new message" && document.querySelector("#messages tbody").innerText.includes("Something else")`));
await js(`document.querySelector("#messages button").click()`);
check("it opens with its text as text, and the hidden character as its number", await waitFor(`!document.getElementById("message").hidden && document.activeElement.id === "message-h"`, 5000) &&
      await js(`!window.ran && document.getElementById("message-h").textContent === "Message ${receipt}" && document.getElementById("message-text").textContent === ${lit(typed.message.replace("\u202e", "[U+202E]"))} && document.getElementById("message-facts").textContent.includes(${lit(typed.name)})`));
for (const mode of ["light", "dark"]) {
  await theme(mode);
  for (const w of WIDTHS) { await viewport(w); await noHorizontalScroll(`the operator's page, ${mode}, an open message, at ${w}px`); if (mode === "light" && (w === 320 || w === 1280)) await shot(`91-message-${w}`); }
}
await js(`document.getElementById("message-read").click()`);
check("it can be marked as read", await waitFor(`document.getElementById("messages-new").hidden && document.querySelector("#messages tbody").innerText.includes("Read") && document.getElementById("message-read").hidden`, 5000));
await js(`document.getElementById("message-delete").click()`);
check("deleting asks first and focuses Cancel", await js(`!document.getElementById("message-confirm").hidden && document.activeElement.id === "message-no"`));
await js(`document.getElementById("message-yes").click()`);
check("and then it is gone", await waitFor(`document.getElementById("messages").hidden && !document.getElementById("messages-none").hidden && document.getElementById("message").hidden`, 5000));
const madeLink = (await js(`document.getElementById("made-text").value`)).match(/#invite=\S+/)[0];
check("the open account's check starts empty, with the list's version and the checker of the last one", await js(`document.getElementById("again-check-result").value === "" && document.getElementById("again-check-list").value === "2025-09-29" && document.getElementById("again-check-checker").value === "Operator" && document.getElementById("new-check").hidden`));
await enter("new-country", "FR"); await enter("new-check-result", "listed deny"); await sendForm("again-form");
check("a check typed for a new account is not recorded for the open one", await waitFor(`${operatorError}.includes("needs a check")`, 5000) && await js(`document.getElementById("one-facts").textContent.includes("clear, allow")`));
await enter("new-country", "");
await js(`document.getElementById("made-done").click()`);
check("hiding it removes the link from the page", await js(`document.getElementById("made").hidden && !document.documentElement.outerHTML.includes("#invite=") && document.getElementById("made-text").value === ""`));
await enter("token-label", "ci"); await sendForm("token-form");
check("a token is shown once", await waitFor(`document.getElementById("made-text").value.startsWith("cph_") && !document.getElementById("tokens").hidden`, 5000));
await js(`document.getElementById("made-done").click(); document.querySelector("#tokens button").click()`);
check("and revoked", await waitFor(`document.getElementById("tokens").hidden`, 5000));
await enter("link-days", "1"); await sendForm("link-form");
check("a new link replaces the first", await waitFor(`document.getElementById("made-text").value.includes("/#invite=${madeName}.") && !document.getElementById("made-text").value.includes(${lit(madeLink)})`, 5000));
await enter("close-name", "another"); await sendForm("close-form");
check("closing needs the account's name", await waitFor(`${operatorError}.includes("does not match")`, 5000));
await enter("close-name", madeName); await sendForm("close-form");
check("and then the account is gone", await waitFor(`!document.querySelector("#list tbody").textContent.includes("${madeName}") && document.getElementById("one").hidden`, 5000));
await send("Page.reload"); await sleep(300);
check("a reload keeps the page open", await waitFor(`document.readyState === "complete" && !document.getElementById("app").hidden`, 5000));
await js(`document.getElementById("end").click()`);
check("the button ends it", await waitFor(`document.getElementById("app").hidden && document.getElementById("note").textContent.startsWith("This page has ended")`, 5000));
await sleep(1500);
check("and the server's process with it", await fetch(new URL(adminLink).origin).then(() => false, () => true));

// 5. CSP: nothing so far, and the check itself works.
await keepReports();
const before = reports;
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
