"use strict";

// Every value from the server is put on the page with textContent, never as HTML.

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function byId(id) { return document.getElementById(id); }

// ISO 3166-1 alpha-2; the browser gives the names.
const COUNTRIES = ("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW " +
  "BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO " +
  "FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO " +
  "JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS " +
  "MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU " +
  "RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA " +
  "UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW").split(" ");

// The result types of a run.
const RESULT_TEXT = {
  evaluated: "Evaluated",
  input_rejected: "The input was refused (not counted)",
  tool_error: "A tool failed (not counted)",
  limit: "A limit stopped a tool (not counted)",
  infra_failure: "The service could not run or keep it (not counted)",
};

// Each tool in plain words, and what its documented exit statuses mean.
const VERDICT = { 0: "conforms", 1: "does not conform", 3: "profile error", 4: "refused, not assessed" };
const STEPS = {
  // only in older history entries: a 1.x CBOM is now read as it is
  "cdx17_to_20.py": { name: "Convert to CycloneDX 2.0", ended: { 0: "converted", 1: "refused: the CBOM names no subject" } },
  "scanner_to_profile.py": { name: "Add your answers", ended: { 0: "added; the result conforms", 1: "added; the result does not conform",
    2: "refused the input", 3: VERDICT[3], 4: VERDICT[4] } },
  "validate_cbom.py": { name: "Check against the profile", ended: VERDICT },
  "evaluate_policy.py": { name: "Evaluate the algorithm policy", ended: { 0: "evaluated" } },
};

function stepName(s) {
  return (STEPS[s.tool] || { name: s.tool }).name + ((s.args || []).includes("--json") ? ", as data" : "");
}

function endedText(s) {
  if (s.timedOut) return "stopped after the step timeout";
  if (s.exit === undefined || s.exit === null) return "no exit status";
  const meaning = STEPS[s.tool] && STEPS[s.tool].ended[s.exit];
  return (meaning ? meaning + " " : "") + "(exit " + s.exit + ")";
}

function size(bytes) {
  return bytes >= 1048576 ? bytes / 1048576 + " MiB" : bytes / 1024 + " KiB";
}

function rulesLink(commit) {
  if (!/^[0-9a-f]{40}$/.test(commit)) return String(commit);
  const a = el("a", "pkic/cbom at " + commit.slice(0, 12));
  a.href = "https://github.com/pkic/cbom/tree/" + commit;
  return a;
}

function cells(labels, values) {
  const tr = el("tr");
  values.forEach((v, i) => {
    const td = el("td");
    if (v instanceof Node) td.append(v); else td.textContent = String(v);
    td.dataset.label = labels[i];
    tr.append(td);
  });
  return tr;
}

function list(items) {
  const ul = el("ul");
  for (const item of items) ul.append(el("li", item));
  return ul;
}

function kv(dl, key, value) {
  const dd = el("dd");
  if (value instanceof Node) dd.append(value); else dd.textContent = String(value);
  dl.append(el("dt", key), dd);
}

const array = (x) => Array.isArray(x) ? x : [];

// These items and all nested in them under the same key: "components" or "services".
const nested = (items, key) => array(items).filter((c) => c && typeof c === "object").flatMap((c) => [c, ...nested(c[key], key)]);

// The cryptographic assets among these components, wherever they are nested.
const cryptoAssets = (items) => nested(items, "components").filter((c) => c.type === "cryptographic-asset");

// The properties that say what an interface uses and supports. For a service, and for a protocol other than TLS, the
// profile has no other place for what it supports, and a service's own algorithms stand nowhere else.
const PROFILE = "pkic:profile:";
const SAID = new Map(Object.entries({ protocol: "Protocol", protocolVersion: "Protocol version, in use",
  protocolVersionsSupported: "Protocol version, supported", keyExchange: "Key exchange, in use",
  keyExchangeSupported: "Key exchange, supported", encryption: "Encryption, in use",
  authentication: "Authentication, in use", authenticationSupported: "Authentication, supported" })
  .map(([k, what]) => [PROFILE + k, what]));

// How many entries of a CBOM have each name that says what the cryptography is. Certificates and keys are left out:
// their names change from build to build.
function cryptoNames(cbom) {
  const names = new Map();
  const add = (what, name) => {
    if (!["string", "number"].includes(typeof name) || name === "") return;
    const key = JSON.stringify([what, String(name)]);
    names.set(key, (names.get(key) || 0) + 1);
  };
  // A service is an entry of "services" in 1.x and a component of that type in 2.0.
  for (const i of [cbom, ...array(cbom.inventories)].filter(Boolean)) {
    for (const item of [...nested(i.components, "components"), ...nested(i.services, "services")]) {
      for (const p of array(item.properties)) if (SAID.has((p || {}).name)) add(SAID.get(p.name), p.value);
    }
  }
  const places = array(cbom.inventories).length ? cbom.inventories : [cbom];
  const assets = cryptoAssets(places.flatMap((i) => array((i || {}).components)));
  const nameOf = new Map(assets.map((c) => [c.refId || c["bom-ref"], c.name]));
  // An option of a 2.0 protocol's composition: a name, or an object that names an algorithm, a suite or a protocol.
  const option = (o) => {
    if (!o || typeof o !== "object") return o;
    const made = array(o.algorithms).map(option).filter(Boolean).join(" + ");
    return [o.name || o.identifier || o.protocol || nameOf.get(o.ref) || o.ref, o.version, made && "(" + made + ")"].filter(Boolean).join(" ");
  };
  for (const c of assets) {
    const crypto = c.cryptoProperties || {};
    if (crypto.assetType === "algorithm") {
      const a = crypto.algorithmProperties || {};
      const name = String(c.name || "");
      add("Algorithm", [name, a.parameterSetIdentifier, a.ellipticCurve || a.curve]
        .filter((x, i) => i === 0 || (x && !name.includes(x))).join(" "));
    } else if (crypto.assetType === "protocol") {
      const p = crypto.protocolProperties || {};
      add("Protocol", [p.type || c.name, p.version].filter(Boolean).join(" "));
      for (const s of array(p.cipherSuites)) {
        add("Cipher suite", (s || {}).name);
        for (const g of array((s || {}).tlsGroups)) add("TLS group", g);
        for (const g of array((s || {}).tlsSignatureSchemes)) add("TLS signature scheme", g);
      }
      for (const slot of array(p.composition)) {
        for (const o of array((slot || {}).algorithmSet)) add(["Protocol option", slot.role].filter(Boolean).join(", "), option(o));
      }
      for (const [type, transforms] of Object.entries(p.ikev2TransformTypes || {})) {
        for (const t of array(transforms)) add("IKEv2 " + type, (t || {}).name || (t || {}).group);
      }
    }
  }
  return names;
}

// [what, name, entries before, entries now] where the two numbers differ: what is gone, what is new, then the rest.
function namesChanged(before, now) {
  return [...new Set([...before.keys(), ...now.keys()])].map((k) => [...JSON.parse(k), before.get(k) || 0, now.get(k) || 0])
    .filter(([, , b, n]) => b !== n)
    .sort((x, y) => (x[3] && 1) - (y[3] && 1) || (x[2] && 1) - (y[2] && 1));
}

// The start of an answers file for a CBOM: an interface for each protocol it lists, or one to name when it lists none.
// What only the producer knows is left "", which scanner_to_profile.py refuses, so a blank is never read as an answer.
function answersSkeleton(cbom, now) {
  const inventory = (cbom.inventories || [])[0];        // where CycloneDX 2.0 keeps the subject and the components
  const crypto = cryptoAssets((inventory || cbom).components);
  const kind = (c) => (c.cryptoProperties || {}).assetType;
  const named = (c) => c["bom-ref"] ? { "bom-ref": c["bom-ref"] } : c.name;
  const blank = { interfaceType: "", endpointRoles: { client: "", server: "" }, uses: [] };
  const algorithms = new Set(crypto.filter((c) => kind(c) === "algorithm").map((c) => c["bom-ref"]));
  // The algorithms the protocol's own cipher suites name. The profile reads them as what the interface can offer, not as
  // what it uses, so they are shown to the producer and never filled in.
  const offered = (c) => [...new Set(array((c.cryptoProperties.protocolProperties || {}).cipherSuites)
    .flatMap((s) => array((s || {}).algorithms)))].filter((r) => r && algorithms.has(r)).map((r) => ({ "bom-ref": r }));
  // The same, for a protocol that says it by property. These are names, which need not be entries of the CBOM.
  const supported = (c) => array(c.properties).filter((p) => /^pkic:profile:(keyExchange|authentication)Supported$/.test((p || {}).name))
    .map((p) => p.name.slice(PROFILE.length, -"Supported".length) + ": " + p.value);
  // The algorithms the protocol itself points to. The profile reads these as in use by the interface that names it.
  const linked = (c) => {
    const p = c.cryptoProperties.protocolProperties || {};
    return [...new Set([...array(p.cryptoRefArray), ...array(p.relatedCryptographicAssets).map((r) => (r || {}).ref)])]
      .filter((r) => algorithms.has(r)).map((r) => ({ "bom-ref": r }));
  };
  const protocols = crypto.filter((c) => kind(c) === "protocol");
  const each = (read) => Object.fromEntries(protocols.map((c, i) => ["interface-" + (i + 1), read(c)]).filter(([, o]) => o.length));
  const offers = each(offered), links = each(linked), stated = each(supported);
  const answers = {
    $comment: "Fill in every \"\" and delete what does not apply. interfaceType: management, service, interconnect, " +
      "peer or storage. lifecycleStage: what the CBOM was read from: implemented (source code or a build), configured " +
      "(the configuration exported from a deployment) or observed (the running system). coverage: all, all-external or " +
      "partial. subject.type: product, deployment, service or system. subject.identifier: a package URL (pkg:...) for a " +
      "product, a tag URI (tag:...) for the others. absent: only if no interface is for management; the value says why: " +
      "no-configuration-surface, configured-out-of-band, not-applicable-to-subject or not-reached. If whoever deploys the " +
      "product chooses an interface's algorithms, leave its uses empty and add properties " +
      JSON.stringify({ keyExchange: "deployment-defined", encryption: "deployment-defined", authentication: "deployment-defined" }) +
      " and references " + JSON.stringify([{ context: "configuration-guidance", type: "documentation", url: "", accessProtocol: "web-page" }]) +
      ". What nobody gives is recorded as unknown. " +
      (Object.keys(links).length ? "The CBOM links these algorithms to a protocol, and the profile reads them as used by " +
        "the interface that names it: " + JSON.stringify(links) + ". If a scan shows only that it can use them, delete that " +
        "interface's scannerElement. " : "") + "uses: which of these " +
      "algorithms the interface uses: " + JSON.stringify(crypto.filter((c) => kind(c) === "algorithm").map(named)) +
      (Object.keys(offers).length ? ". The cipher suites in the CBOM say only what an interface can offer, so copy to " +
        "uses only what it uses: " + JSON.stringify(offers) : "") +
      (Object.keys(stated).length ? ". Properties in the CBOM say what an interface supports, not what it uses: " + JSON.stringify(stated) +
        ". If what it uses is no entry of the CBOM, name it in the interface's properties: keyExchange, encryption, authentication" : ""),
    producer: { name: "", timestamp: now },
    lifecycleStage: "",
    coverage: "",
    absent: { "management-interface": "" },
    interfaces: protocols.length
      ? protocols.map((c, i) => ({ "bom-ref": "interface-" + (i + 1), name: c.name, scannerElement: named(c), ...blank }))
      : [{ "bom-ref": "interface-1", name: "", ...blank }],
  };
  // The profile reads the subject's type and identifier from fields of its own and the purl, not from "type" and "name".
  const about = (inventory ? inventory.subject : (cbom.metadata || {}).component) || {};
  const says = (name) => array(about.properties).some((p) => (p || {}).name === "pkic:profile:" + name);
  const subject = about.name ? {} : { componentType: "application", name: "" };
  if (!says("subjectType")) subject.type = "";
  if (!about.purl && !array(about.identifiers).length && !says("subjectIdentifier")) subject.identifier = "";
  if (Object.keys(subject).length) answers.subject = subject;
  return answers;
}

async function api(method, path, body) {
  const opts = { method, credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  let data = null;
  try { data = await resp.json(); } catch (_e) { data = null; }
  return { status: resp.status, data };
}

// The login page comes back as a fresh page, so nothing of the account stays in this one, also when the server is out of reach.
const leave = (why = "") => location.replace("/" + why);

function show(id) {
  byId("login").hidden = id !== "login";
  byId("invite").hidden = id !== "invite";
  byId("shared").hidden = id !== "shared";
  byId("app").hidden = byId("tabs").hidden = byId("logout").hidden = id !== "app";
  if (id !== "app") { byId("token-value").value = ""; byId("token-made").hidden = true; }
}

const VIEWS = ["check", "history", "guide", "account"];

// The tab the address names; no element has these ids, so the browser itself does not scroll.
function showView() {
  const view = VIEWS.find((v) => location.hash === "#" + v) || "check";
  for (const v of VIEWS) byId("view-" + v).hidden = v !== view;
  for (const a of document.querySelectorAll("#tabs a")) {
    if (a.hash === "#" + view) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  window.scrollTo(0, 0);
}

function readBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onerror = () => reject(r.error);
    r.onload = () => {
      const bytes = new Uint8Array(r.result);
      let bin = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      }
      resolve(btoa(bin));
    };
    r.readAsArrayBuffer(file);
  });
}

async function sha256Of(file) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", await file.arrayBuffer())),
    (b) => b.toString(16).padStart(2, "0")).join("");
}

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = el("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ------------------------------------------------------------------ status

function renderSandbox(sb) {
  const line = byId("sandbox-line");
  line.className = "status-line" + (sb.mode === "confined" ? "" : " warn");
  line.textContent = sb.mode === "confined"
    ? "The isolation is on. It was tested when the service started: a step has no network, can open only the tools, " +
      "what they need to run and its own run's folder, and can write only to that folder."
    : sb.mode === "none"
      ? "The isolation is off. This setting is for local development only."
      : "The isolation is not available, so checks are refused for now.";
}

let rulesNow = null;  // the pkic/cbom commit the service runs

function renderStatus(s) {
  rulesNow = s.toolCommit;
  const dl = byId("status");
  dl.replaceChildren();
  kv(dl, "Rules and tools", rulesLink(s.toolCommit));
  kv(dl, "Largest CBOM", size(s.limits.cbomBytes));
  kv(dl, "Largest answers file", size(s.limits.answersBytes));
  kv(dl, "Time for each step", s.limits.stepTimeoutSeconds + " seconds");
  kv(dl, "Checks at the same time", s.limits.runsPerAccount + " per account");
  renderSandbox(s.sandbox);

  // The answers file's format is pkic/cbom's, described at the pinned commit.
  const ref = /^[0-9a-f]{40}$/.test(s.toolCommit) ? s.toolCommit : "main";
  const doc = el("a", "The format");
  doc.href = "https://github.com/pkic/cbom/blob/" + ref + "/docs/methodology/scanner-to-profile.md";
  byId("answers-note").replaceChildren("What only the producer knows about the CBOM's subject and interfaces, as JSON, " +
    "at most " + size(s.limits.answersBytes) + ". ", doc);
  const example = el("a", "Start from the working group's example");
  example.href = "https://github.com/pkic/cbom/blob/" + ref + "/docs/methodology/policies/policy-algorithm-transition.policy.json";
  byId("policy-note").replaceChildren("To judge the algorithms by your own dates or list instead of the example policy. " +
    "As JSON, at most " + size(s.limits.answersBytes) + ". ", example, ".");
  // For a first try without a CBOM of one's own: a scanner's CBOM and its answers, from the working group's tests.
  const sample = (text, file) => {
    const a = el("a", text);
    a.href = "https://github.com/pkic/cbom/blob/" + ref + "/tests/fixtures/scanner/" + file;
    return a;
  };
  byId("cbom-hint").replaceChildren("CycloneDX 1.6, 1.7 or 2.0, as JSON, at most " + size(s.limits.cbomBytes) +
    ". None at hand? Try the working group's ", sample("example CBOM", "source-scan-1.6.cdx.json"), " with ",
    sample("its answers file", "answers-complete.json"), ".");
  if (s.billing && s.billing.enabled) {
    const b = s.billing;
    kv(dl, "Evaluations left", b.available + " (" + b.allowanceLeft + " of this month's " +
      b.monthlyAllowance + ", " + b.creditsLeft + " in credits)");
  }
  byId("run-button").disabled = s.sandbox.mode === "unavailable";
  byId("who").textContent = s.name;
  byId("retention").textContent = "Entries older than " + s.retentionDays + " days are removed. The files themselves are " +
    "never kept: compare the SHA-256 with your own copy to tell which file an entry is about.";
}

// ------------------------------------------------------------------ report

function outputBlock(article, title, text, label) {
  article.append(el("h4", title));
  if (!text) { article.append(el("p", "None.", "none")); return; }
  const pre = el("pre", text);
  pre.tabIndex = 0;  // so that it can be scrolled from the keyboard
  pre.setAttribute("aria-label", label);
  article.append(pre);
}

const MAX_ROWS = 200;

function table(caption, labels, rows) {
  const t = el("table");
  t.append(el("caption", caption + (rows.length > MAX_ROWS ? " The first " + MAX_ROWS + " of " + rows.length +
    "; the rest is in what the tools printed." : "")));
  const head = el("tr");
  for (const label of labels) { const th = el("th", label); th.scope = "col"; head.append(th); }
  t.createTHead().append(head);
  t.createTBody().append(...rows.slice(0, MAX_ROWS).map((row) => cells(labels, row)));
  return t;
}

// What a tool printed as JSON, or null.
function parsed(steps, tool) {
  try { return JSON.parse(steps.find((s) => s.tool === tool && (s.stdout || "").trimStart().startsWith("{")).stdout); }
  catch (_e) { return null; }
}

// The tools' own JSON as tables: the profile's rows that are not met, by level, and the policy's status for each algorithm.
function findings(steps, ownPolicy) {
  const out = [];
  const report = (parsed(steps, "validate_cbom.py") || {}).report;
  if (report) {
    const rows = [...report.product, ...report.references].map((r) => ["the whole CBOM", r])
      .concat(report.interfaces.flatMap((i) => i.rows.map((r) => [i.interfaceId, r]))).filter(([, r]) => r.ok === false);
    out.push(el("h3", "Items the profile asks for that are not met"));
    out.push(rows.length ? table("Only a MUST decides whether it conforms.", ["Level", "Where", "Item", "What the tool says", "Rule"],
      ["MUST", "SHOULD", "MAY"].flatMap((level) => rows.filter(([, r]) => r.level === level))
        .map(([where, r]) => [r.level, where, r.description || r.attribute, r.detail, r.id])) : el("p", "None: every item is met."));
  }
  const policy = parsed(steps, "evaluate_policy.py");
  if (policy && policy.findings.length) {
    out.push(el("h3", "The status of each algorithm"));
    out.push(table("By " + (ownPolicy ? "your own" : "the example") + " policy, on " + policy.evaluationDate + ".", ["Interface", "Used for", "Algorithm", "Status", "Next change"],
      policy.findings.map((f) => [f.interface, f.attribute, f.value, f.status,
        f.nextTransition ? f.nextTransition.status + " after " + f.nextTransition.after : "none given"])));
  }
  return out;
}

// The validator's rules by id, in its own words: "MUST: keyExchange (interface-disclosure#I3)".
function ruleNames(steps) {
  const report = (parsed(steps, "validate_cbom.py") || {}).report;
  const rows = report ? [...report.product, ...report.references, ...report.interfaces.flatMap((i) => i.rows)] : [];
  return new Map(rows.map((r) => [r.id, r.level + ": " + (r.description || r.attribute) + " (" + r.id + ")"]));
}

// What differs between two history entries of a product: how each step ended, and each count.
function changedRows(before, now, rules) {
  const rows = [];
  for (const s of now.steps) {
    const b = before.steps.find((x) => x.tool === s.tool);
    if (!b) { rows.push([stepName(s), "not run", endedText(s)]); continue; }
    if (endedText(b) !== endedText(s)) rows.push([stepName(s), endedText(b), endedText(s)]);
    for (const [field, label] of [["failedRows", (k) => k + " not met"], ["failedRules", (k) => rules.get(k) || k], ["summary", (k) => k]]) {
      if (field === "failedRules" && !b[field]) continue;  // an entry from before the rules were counted
      const x = b[field] || {}, y = s[field] || {};
      for (const k of new Set([...Object.keys(x), ...Object.keys(y)])) {
        if ((x[k] || 0) !== (y[k] || 0)) rows.push([label(k), x[k] || 0, y[k] || 0]);
      }
    }
  }
  return rows;
}

function renderChanges(r) {
  const p = r.previous;
  byId("report-changes").hidden = !p;
  if (!p) return;
  const rows = changedRows(p, r.history, ruleNames(r.steps));
  const same = (a, b) => a === b ? "the same" : "different";
  byId("changes-about").replaceChildren("Last check on " + p.date + ". The CBOM is " + same(p.sha256, r.sha256) +
    ", the answers file " + same(p.answersSha256, r.answersSha256) + ", your policy " + same(p.policySha256, r.policySha256) +
    ", and the rules and tools " + same(p.toolCommit, r.toolCommit) + ". " +
    (rows.length ? "What differs in the result (for a rule, the number of places where it is not met):" : "The result has the same counts."));
  byId("changes-table").hidden = rows.length === 0;
  byId("changes-table").tBodies[0].replaceChildren(...rows.map((row) => cells(["What", "Last time", "Now"], row)));
}

// The two files never leave the browser; only the history's own list is asked whether the earlier one was checked here.
async function compareFiles() {
  const status = byId("compare-status");
  const place = byId("compare-table");
  const files = ["earlier-file", "cbom-file"].map((id) => byId(id).files[0]);
  place.replaceChildren();
  status.textContent = !files[0] ? "" : files[1] ? "Comparing…" : "Now choose the CBOM of the new version, at the top of this page.";
  if (!files[0] || !files[1]) return;
  let before, now, sha256;
  try {
    [before, now] = (await Promise.all(files.map((f) => f.text()))).map((t) => cryptoNames(JSON.parse(t)));
    sha256 = await sha256Of(files[0]);
  } catch (_e) { status.textContent = "One of the two files is not a CycloneDX JSON document."; return; }
  if (files[0] !== byId("earlier-file").files[0] || files[1] !== byId("cbom-file").files[0]) return;  // chosen again meanwhile
  const rows = namesChanged(before, now);
  const gone = rows.filter((r) => !r[3]).length, added = rows.filter((r) => !r[2]).length;
  const checked = lastChecked.get(sha256);
  status.textContent = (!before.size && !now.size ? "Neither file lists an algorithm or a protocol, so there is nothing to compare."
    : rows.length ? "No longer listed: " + gone + ". Newly listed: " + added + ". Listed a different number of times: " +
      (rows.length - gone - added) + "." : "Both files list the same names, the same number of times.") +
    (checked ? " The earlier file was last checked here on " + checked + "." : " The earlier file is not in your history.");
  if (rows.length) {
    place.append(table("Names that differ, with the number of entries.", ["What", "Name", "Earlier version", "New version"],
      rows.map(([what, name, b, n]) => [what, name, b || "not listed", n || "not listed"])));
  }
}

// Of a run or its history entry. An input that is refused never reaches the profile check.
function resultText(r) {
  if (r.result === "input_rejected" && (r.steps || []).some((s) => s.tool === "validate_cbom.py")) {
    return "No interface is declared (not counted)";
  }
  return RESULT_TEXT[r.result] || r.result || "";
}

// The id of the product with this name, made when there is none; null without a name.
async function productId(name) {
  if (!name) return null;
  const known = products.find((p) => p.name === name);
  if (known) return known.id;
  const r = await api("POST", "/api/products", { name });
  if (r.status !== 200) throw new Error(r.data.error || "The product could not be made.");
  products.push(r.data.product);
  return r.data.product.id;
}

// What a CBOM names as the tools that made it: a list up to CycloneDX 1.4, components and services since.
function madeWith(cbom) {
  const tools = (cbom.metadata || {}).tools;
  const names = (Array.isArray(tools) ? tools : [...array((tools || {}).components), ...array((tools || {}).services)])
    .map((t) => [(t || {}).name, (t || {}).version].filter(Boolean).join(" ")).filter(Boolean);
  return names.join(", ") || "none given";
}

// The last run as a record, for the browser to print or save as a PDF: the file's own data and the tools' own words.
// It is made here and never sent.
function renderRecord(r, file, text) {
  const verdict = parsed(r.steps, "validate_cbom.py");
  if (r.result !== "evaluated" || !verdict || !verdict.report) return;
  const report = verdict.report, doc = JSON.parse(text);
  const rows = [...report.product, ...report.references, ...report.interfaces.flatMap((i) => i.rows)];
  const unmet = (level) => rows.filter((x) => x.ok === false && x.level === level);
  const policy = parsed(r.steps, "evaluate_policy.py");
  const facts = el("dl", null, "kv"), check = el("dl", null, "kv");
  kv(facts, "File", file.name);
  kv(facts, "Format", [doc.bomFormat || doc.specFormat, doc.specVersion].join(" ") + ", JSON");
  kv(facts, "Date in the CBOM", (doc.metadata || {}).timestamp || "none given");
  kv(facts, "Made with, as it says", madeWith(doc));
  kv(facts, "Serial number, version", [doc.serialNumber || "none given", doc.version].filter(Boolean).join(", "));
  kv(facts, "SHA-256", el("span", r.sha256, "mono"));
  if (r.answersSha256) kv(facts, "SHA-256 of the answers file", el("span", r.answersSha256, "mono"));
  if (r.policySha256) kv(facts, "SHA-256 of the producer's policy", el("span", r.policySha256, "mono"));
  kv(check, "Date (UTC)", r.date);
  kv(check, "Profile", verdict.profile + ", an example profile of the PKI Consortium's CBOM working group");
  kv(check, "Rules and tools", "github.com/pkic/cbom at " + r.toolCommit);
  kv(check, "Result", verdict.conforms ? "conforms" : "does not conform");
  kv(check, "Not met", ["MUST", "SHOULD", "MAY"].map((l) => l + " " + unmet(l).length).join(", "));
  for (const x of unmet("MUST")) kv(check, x.id.split("#").pop(), (x.description || x.attribute) + ": " + x.detail);
  const says = el("dl", null, "kv");
  for (const x of report.product) kv(says, x.description, x.detail);
  const parts = [el("h1", "CBOM record: " + (products.find((p) => p.id === (r.history || {}).productId) || { name: file.name }).name),
    el("p", "Prepared by " + (account.company || "the producer") + " from its own CBOM, with CBOM Profile Check. It is not a certificate, " +
      "and not issued or endorsed by the PKI Consortium."),
    el("h2", "The CBOM"), facts, el("h2", "What it states, as the tool reads it"), says, el("h2", "The check"), check];
  if (policy && policy.findings.length) {
    const own = r.policySha256 ? "the producer's own policy" : "the working group's example policy";
    parts.push(el("h2", "The algorithms its interfaces declare"),
      table("Status by " + own + ", on " + policy.evaluationDate + ".", ["Interface", "Used for", "Algorithm", "Status", "Next change"],
        policy.findings.map((f) => [f.interface, f.attribute, f.value, f.status,
          f.nextTransition ? f.nextTransition.status + " after " + f.nextTransition.after : "none given"])));
  }
  parts.push(el("h2", "What this does not show"), el("p", "Whether the CBOM is complete or true, or whether the software does what it states. " +
    "Interfaces and algorithms that the CBOM does not declare were not assessed. To repeat the check, run the tools named above on the same file."));
  byId("record").replaceChildren(...parts);
  byId("record-print").hidden = false;
}

function renderSteps(r) {
  byId("record-print").hidden = true;  // until this run has a record of its own
  byId("record").replaceChildren();
  const head = byId("report-head");
  head.replaceChildren();
  const warn = byId("report-warning");
  warn.hidden = !r.unassessable;
  warn.textContent = r.unassessable
    ? "The CBOM declares no interface, which the profile requires (a MUST). So nothing about an interface was assessed. " +
      "An answers file can name the interfaces: start one from the CBOM."
    : "";
  kv(head, "Result", resultText(r));
  kv(head, "Date (UTC)", r.date);
  kv(head, "SHA-256 of the CBOM", el("span", r.sha256, "mono"));
  if (r.answersSha256) kv(head, "SHA-256 of the answers file", el("span", r.answersSha256, "mono"));
  if (r.policySha256) kv(head, "SHA-256 of your policy", el("span", r.policySha256, "mono"));
  kv(head, "Rules and tools", rulesLink(r.toolCommit));
  if (r.requestId) kv(head, "Request id", el("span", r.requestId, "mono"));

  // The history's line has one entry a step, without the second print of the profile check, and the counts.
  byId("report-table").tBodies[0].replaceChildren(...((r.history || {}).steps || []).map((s) =>
    cells(["Step", "Ended with", "Counted"], [stepName(s), endedText(s), countsText(s) || "nothing to count"])));

  renderChanges(r);
  byId("report-findings").replaceChildren(...findings(r.steps, !!r.policySha256));

  const last = r.steps.length - 1;
  byId("report-steps").replaceChildren(...r.steps.map((s, i) => {
    const box = el("details", null, "step");
    box.open = i === last && !(s.tool === "evaluate_policy.py" && s.exit === 0);  // the step that stopped the run
    box.append(el("summary", (i + 1) + ". " + stepName(s) + ": " + endedText(s)));
    const a = el("div");
    box.append(a);
    if (s.outputWithheld) {
      a.append(el("p", "Its output is not returned: this run is not counted as an evaluation.", "none"));
      return box;
    }
    if (s.truncated) a.append(el("p", "The output was cut at the size limit.", "error"));
    outputBlock(a, "Output", s.stdout, "Output of step " + (i + 1));
    if (s.stderr) outputBlock(a, "Messages", s.stderr, "Messages of step " + (i + 1));
    const actions = el("div", null, "actions");
    const offer = (label, name, text) => {
      const b = el("button", label, "secondary");
      b.type = "button";
      b.addEventListener("click", () => download(name, text));
      actions.append(b);
    };
    if (s.stdout) {
      offer("Download the output", s.tool.replace(".py", "") + "-output." +
        (s.stdout.trimStart().startsWith("{") ? "json" : "txt"), s.stdout);
    }
    if (s.outputFile) offer("Download " + s.outputFile.name, s.outputFile.name, s.outputFile.text);
    if (actions.childElementCount) a.append(actions);
    const again = el("p", "To repeat it, run pkic/cbom's own tool: ", "hint");
    again.append(el("code", s.tool + " " + s.args.join(" ")));
    a.append(again);
    return box;
  }));
  byId("report").hidden = false;
}

// ----------------------------------------------------------------- history

function countsText(step) {
  const pairs = (o) => Object.entries(o).map(([k, v]) => k + " " + v).join(", ");
  if (step.failedRows) return "not met: " + pairs(step.failedRows);
  if (step.summary) return pairs(step.summary) || "nothing: no interface names an algorithm that it uses";
  return "";
}

// A SHA-256, short until it is opened.
function digest(label, value) {
  if (!value) return el("div", label + ": none sent");
  const d = el("details");
  d.append(el("summary", label + " " + value.slice(0, 12) + "…"), el("span", value, "mono"));
  return d;
}

let historyCount = 0;
let lastChecked = new Map();  // the SHA-256 of each CBOM in the history, and the date of its last check
const earlier = (e) => rulesNow !== null && e.toolCommit !== rulesNow;
const NEWEST = 100;  // lines drawn before "Show all entries"

function button(label, cls, action) {
  const b = el("button", label, cls);
  b.type = "button";
  b.addEventListener("click", action);
  return b;
}

function shareControls(e, all) {
  const about = " the check of " + e.date + ", CBOM " + e.sha256.slice(0, 12);
  const b = button(e.share ? "Stop sharing" : "Share", "secondary", async () => {
    const r = await api(e.share ? "DELETE" : "POST", "/api/history/" + e.requestId + "/share");
    byId("history-status").textContent = r.status !== 200 ? (r.data && r.data.error) || "HTTP " + r.status
      : r.data.share ? "Shared. Its page is the link in the entry; anyone you give it to can read it."
      : "No longer shared. The link shows nothing now.";
    await loadHistory(all);
    byId("history-h").focus();
  });
  b.setAttribute("aria-label", b.textContent + about);
  if (!e.share) return [b];
  const a = el("a", "Shared page");
  a.href = "/#shared=" + e.share;
  a.target = "_blank";
  a.setAttribute("aria-label", "Shared page of" + about + ", in a new tab");
  return [a, el("br"), b];
}

async function loadHistory(all) {
  const r = await api("GET", "/api/history/export");
  if (r.status === 401) { leave(); return; }
  const body = byId("history-table").tBodies[0];
  body.replaceChildren();
  const entries = r.status === 200 ? r.data.entries.slice().reverse() : [];
  historyCount = entries.length;
  for (const e of all ? entries : entries.slice(0, NEWEST)) {
    const files = el("div");
    files.append(digest("CBOM", e.sha256), digest("Answers", e.answersSha256), digest("Rules", e.toolCommit));
    if (e.policySha256) files.append(digest("Your policy", e.policySha256));
    const product = products.find((p) => p.id === e.productId);
    if (product) files.prepend(el("div", "Product: " + product.name));
    if (earlier(e)) files.append(el("strong", "Earlier rules"));
    const tr = cells(["Date (UTC)", "Result", "Files and rules", "Steps"], [e.date, resultText(e),
      files, list(e.steps.map((s) => stepName(s) + ": " + endedText(s) + (countsText(s) ? "; " + countsText(s) : "")))]);
    tr.cells[0].className = "date";
    if (e.requestId) {
      const b = button("Delete", "secondary", async () => {
        const gone = await api("DELETE", "/api/history/" + e.requestId);
        byId("history-status").textContent = gone.status === 200 ? "Deleted 1 entry."
          : (gone.data && gone.data.error) || ("HTTP " + gone.status);
        await loadHistory(all);
        byId("history-h").focus();
      });
      b.setAttribute("aria-label", "Delete the entry of " + e.date + ", CBOM " + e.sha256.slice(0, 12));
      tr.cells[0].append(el("br"), b);
      if (e.result === "evaluated") tr.cells[1].append(el("br"), ...shareControls(e, all));
    }
    body.append(tr);
  }
  // A CBOM checked again under the current rules no longer counts.
  const last = new Map(entries.slice().reverse().map((e) => [e.sha256, e]));
  lastChecked = new Map([...last].map(([sha256, e]) => [sha256, e.date]));
  const due = [...last.values()].filter(earlier).length;
  byId("rules-changed").hidden = due === 0;
  byId("rules-changed").textContent = (due === 1 ? "1 CBOM was" : due + " CBOMs were") + " last checked under earlier " +
    "rules and tools than the ones in use now. We keep no files, so upload a CBOM again to check it under the current ones.";
  byId("history-table").hidden = entries.length === 0;
  byId("history-empty").hidden = entries.length !== 0;
  byId("delete-history").disabled = byId("save-history").disabled = entries.length === 0;
  byId("older-history").hidden = all || entries.length <= NEWEST;
  byId("older-history").textContent = "Show all " + entries.length + " entries";
}

function closeConfirm() {
  byId("delete-confirm").hidden = true;
}

// ------------------------------------------------------------------- start

// The account as the server has it: what it still needs before a check, its details, its history's days and its tokens.
let account = {};

let products = [];

async function loadProducts() {
  const r = await api("GET", "/api/products");
  products = r.status === 200 ? r.data.products : [];
  byId("products").replaceChildren(...products.map((p) => { const o = el("option"); o.value = p.name; return o; }));
  byId("products-section").hidden = products.length === 0;
  byId("products-table").tBodies[0].replaceChildren(...products.map((p) => cells(["Name", "Made", "Action"], [p.name,
    p.created.slice(0, 10), button("Delete", "secondary", async () => {
      await api("DELETE", "/api/products/" + p.id);
      await loadProducts();
      await loadHistory();
    })])));
}

async function loadAccount() {
  const [r, t] = [await api("GET", "/api/account"), await api("GET", "/api/tokens")];
  if (r.status !== 200) return;
  account = { ...r.data.account, current: r.data.termsVersion };
  const f = byId("details-form");
  for (const [field, key] of [["company", "company"], ["place", "location"], ["country", "country"], ["purpose", "purpose"]]) {
    f.elements[field].value = account[key] || "";
  }
  const accepted = account.consentedAt && account.termsVersion === account.current;
  byId("terms-field").hidden = accepted;
  f.terms.required = !accepted;
  f.terms.checked = false;
  byId("terms-state").hidden = !accepted;
  byId("terms-state").textContent = accepted ? "Terms version " + account.termsVersion + " accepted on " +
    account.consentedAt.slice(0, 10) + "." : "";

  const twoStep = r.data.twoStep;
  byId("two-step-state").textContent = twoStep ? "On: a login needs a code from your authenticator app." : "Off.";
  byId("two-step-start").hidden = twoStep;
  byId("password-code-field").hidden = !twoStep;
  byId("password-code").required = twoStep;
  byId("two-step-confirm").hidden = true;
  byId("two-step-stop").hidden = !twoStep;

  const kept = account.retentionDays;
  byId("keep-days").replaceChildren(...[kept, 180, 90, 30, 7, 1].filter((d, i) => i === 0 || d < kept).map((d) => {
    const o = el("option", d + (d === kept ? " (now)" : ""));
    o.value = d;
    return o;
  }));

  const tokens = t.status === 200 ? t.data.tokens : [];
  byId("tokens-table").hidden = tokens.length === 0;
  byId("tokens-table").tBodies[0].replaceChildren(...tokens.map((k) => cells(["Label", "Made", "Action"], [k.label, k.created.slice(0, 10),
    button("Revoke", "secondary", async () => { await api("DELETE", "/api/tokens/" + k.id); await loadAccount(); })])));
}

function renderReady(a) {
  const box = byId("not-ready");
  box.hidden = a.usable;
  byId("run-form").hidden = !a.usable;
  if (a.usable) return;
  const link = el("a", "Open the Account tab");
  link.href = "#account";
  box.replaceChildren("You cannot run a check yet: " + a.reason + ". ", link);
}

async function makeToken(ev) {
  ev.preventDefault();
  const f = ev.target;
  byId("token-error").textContent = "";
  byId("token-made").hidden = true;
  const r = await api("POST", "/api/tokens", { label: f.label.value.trim() });
  if (r.status !== 200) { byId("token-error").textContent = r.data.error || "The token could not be made."; return; }
  f.reset();
  await loadAccount();
  byId("token-value").value = r.data.token;
  byId("token-made").hidden = false;
  byId("token-value").select();
}

// The invite of a link /#invite=<name>.<token>. What follows "#" is never sent to the server by the browser.
function inviteFromAddress() {
  const m = /^#invite=([a-z0-9][a-z0-9._-]{0,31})\.([A-Za-z0-9_-]{43})$/.exec(location.hash);
  return m && { name: m[1], token: m[2] };
}

// The public page of a check its account shared, /#shared=<id>: read without an account.
function sharedFromAddress() {
  const m = /^#shared=([A-Za-z0-9_-]{22})$/.exec(location.hash);
  return m && m[1];
}

async function showShared(id) {
  show("shared");
  const r = await api("GET", "/api/shared/" + id), c = r.data || {}, facts = byId("shared-facts");
  facts.replaceChildren();
  byId("shared-check").hidden = r.status !== 200;
  byId("shared-error").textContent = r.status === 200 ? "" : c.error || "HTTP " + r.status;
  byId("shared-file").value = byId("shared-status").textContent = "";
  byId("shared-h").focus();
  if (r.status !== 200) return;
  kv(facts, "Result", c.conforms ? "The CBOM conforms to the profile" : "The CBOM does not conform to the profile");
  kv(facts, "Rules not met", ["MUST", "SHOULD", "MAY"].map((l) => l + " " + c.notMet[l]).join(", "));
  kv(facts, "Date (UTC)", c.date);
  kv(facts, "SHA-256 of the CBOM", el("span", c.sha256, "mono"));
  if (c.answersSha256) kv(facts, "SHA-256 of the answers file", el("span", c.answersSha256, "mono"));
  kv(facts, "Profile", "Interface Disclosure Baseline, an example profile of the PKI Consortium's CBOM working group");
  kv(facts, "Rules and tools", rulesLink(c.toolCommit));
  byId("shared-file").onchange = async (ev) => {
    const file = ev.target.files[0];
    if (!file) { byId("shared-status").textContent = ""; return; }
    const hex = await sha256Of(file);
    byId("shared-status").textContent = hex === c.sha256 ? "Yes: " + file.name + " is the CBOM of this check."
      : hex === c.answersSha256 ? "This is the answers file of this check, not its CBOM."
      : "No: " + file.name + " is another file, or it was changed.";
  };
}

async function start() {
  const invite = inviteFromAddress();
  if (invite) {
    byId("invite-name").textContent = invite.name;
    byId("invite-form").username.value = invite.name;
    show("invite");
    byId("invite-password").focus();
    return;
  }
  if (sharedFromAddress()) { await showShared(sharedFromAddress()); return; }
  const r = await api("GET", "/api/status");
  if (r.status !== 200) {
    show("login");
    if (location.search === "?closed") {
      history.replaceState(null, "", "/");
      byId("login-error").textContent = "Your account is closed.";
    }
    byId("login-name").focus();
    return;
  }
  renderStatus(r.data);
  renderReady(r.data.account);
  show("app");
  showView();
  await loadProducts();
  await Promise.all([loadHistory(), loadAccount()]);
}

document.addEventListener("DOMContentLoaded", () => {
  byId("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const r = await api("POST", "/auth/login", { name: f.name.value, password: f.password.value,
      ...(f.code.value && { code: f.code.value }) });
    const msg = byId("login-error"), needsCode = !!(r.data && r.data.needsCode);
    // The password stays in its field only while the code is asked for.
    byId("login-code-field").hidden = !needsCode;
    f.code.required = needsCode;
    f.code.value = "";
    if (needsCode) { msg.textContent = r.data.error; f.code.focus(); return; }
    f.password.value = "";
    if (r.status === 200) { msg.textContent = ""; await start(); byId("main").focus(); }
    else { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); }
  });

  for (const [step, path] of [["start", "start"], ["confirm", "confirm"], ["stop", "stop"]]) {
    byId("two-step-" + step).addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const f = ev.target, body = {};
      for (const field of ["current", "code"]) if (f.elements[field]) body[field] = f.elements[field].value;
      f.reset();
      const r = await api("POST", "/api/account/two-step/" + path, body);
      byId("two-step-error").textContent = r.status === 200 ? "" : (r.data && r.data.error) || ("HTTP " + r.status);
      if (step === "start" && r.status === 200) {
        byId("two-step-start").hidden = true;
        byId("two-step-confirm").hidden = false;
        byId("two-step-key").value = r.data.secret.match(/.{4}/g).join(" ");
        byId("two-step-uri").href = r.data.uri;
        byId("two-step-code").focus();
        return;
      }
      if (step !== "start") byId("two-step-key").value = "";
      await loadAccount();
    });
  }

  byId("invite-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const msg = byId("invite-error");
    if (f.password.value !== f.again.value) { msg.textContent = "The two passwords differ."; return; }
    const r = await api("POST", "/auth/invite", { ...inviteFromAddress(), password: f.password.value });
    if (r.status !== 200) { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); return; }
    f.reset();
    msg.textContent = "";
    history.replaceState(null, "", "/");
    await start();
    byId("main").focus();
  });

  const names = new Intl.DisplayNames(["en"], { type: "region" });
  byId("details-country").append(...[["", "Choose one"], ...COUNTRIES.map((c) => [c, names.of(c)])
    .sort((a, b) => a[1].localeCompare(b[1], "en"))].map(([value, label]) => {
    const o = el("option", label);
    o.value = value;
    return o;
  }));

  byId("details-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target.elements;
    const msg = byId("details-error");
    const agreed = f.terms.checked;  // read before the first request: loadAccount() clears the box when it ends
    byId("details-status").textContent = msg.textContent = "";
    let r = await api("PATCH", "/api/account", { company: f.company.value, location: f.place.value,
      country: f.country.value, purpose: f.purpose.value });
    if (r.status === 200 && agreed) r = await api("POST", "/api/account/consent", { version: account.current });
    if (r.status !== 200) { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); return; }
    const s = await api("GET", "/api/status");
    await loadAccount();
    if (s.status !== 200) return;
    renderReady(s.data.account);
    byId("details-status").textContent = s.data.account.usable ? "Saved. You can run a check now."
      : "Saved. You cannot run a check yet: " + s.data.account.reason + ".";
  });

  byId("token-form").addEventListener("submit", makeToken);
  byId("keep-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const days = Number(byId("keep-days").value);
    const r = await api("PATCH", "/api/account", { retentionDays: days });
    byId("keep-status").textContent = r.status === 200 ? "Entries are now kept for " + days + " days."
      : (r.data && r.data.error) || ("HTTP " + r.status);
    if (r.status === 200) await start();
  });

  byId("close-account").addEventListener("click", () => {
    byId("close-confirm").hidden = false;
    byId("close-no").focus();
  });
  byId("close-no").addEventListener("click", () => {
    byId("close-confirm").hidden = true;
    byId("close-account").focus();
  });
  byId("close-yes").addEventListener("click", async () => {
    const r = await api("DELETE", "/api/account");
    byId("close-confirm").hidden = true;
    if (r.status === 200) leave("?closed");
  });

  byId("older-history").addEventListener("click", () => loadHistory(true));
  byId("save-history").addEventListener("click", async () => {
    const r = await api("GET", "/api/history/export");
    if (r.status === 200) download("history.json", JSON.stringify(r.data, null, 1) + "\n");
  });

  byId("password-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const msg = byId("password-error");
    byId("password-status").textContent = msg.textContent = "";
    if (f.password.value !== f.again.value) { msg.textContent = "The two passwords differ."; return; }
    const r = await api("POST", "/api/account/password", { current: f.current.value, new: f.password.value, ...(f.code.required && { code: f.code.value }) });
    if (r.status !== 200) { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); return; }
    f.reset();
    byId("password-status").textContent = "Changed. Your other sessions have ended.";
  });

  byId("logout").addEventListener("click", async () => {
    try { await api("POST", "/auth/logout"); } finally { leave(); }
  });

  for (const id of ["earlier-file", "cbom-file"]) byId(id).addEventListener("change", compareFiles);
  byId("record-print").addEventListener("click", () => print());
  byId("to-compare").addEventListener("click", (ev) => { ev.preventDefault(); byId("compare-h").focus(); });

  byId("answers-start").addEventListener("click", async () => {
    const status = byId("answers-status");
    const file = byId("cbom-file").files[0];
    if (!file) { status.textContent = "Choose the CBOM first."; return; }
    let answers;
    try { answers = answersSkeleton(JSON.parse(await file.text()), new Date().toISOString()); }
    catch (_e) { status.textContent = "This file is not a CycloneDX JSON document."; return; }
    const link = el("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(answers, null, 2) + "\n"], { type: "application/json" }));
    link.download = "answers.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    status.textContent = "Made in this browser; nothing was sent. answers.json has " + answers.interfaces.length +
      " interface(s). Fill in the blanks, then choose it above: the tool refuses a file with blanks left.";
  });

  byId("run-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const msg = byId("run-error");
    const status = byId("run-status");
    const button = byId("run-button");
    const named = f.product.value.trim();
    const file = f.cbom.files[0];  // the field may hold another one by the time the answer comes
    msg.textContent = "";
    status.textContent = "Running the check…";
    button.disabled = true;
    try {
      const cbom = await readBase64(file);
      const answers = f.answers.files.length ? await readBase64(f.answers.files[0]) : null;
      const policy = f.policy.files.length ? await readBase64(f.policy.files[0]) : null;
      const product = await productId(named);
      const r = await api("POST", "/api/evaluate", { cbom, answers, policy, ...(product && { product }) });
      if (r.status === 200 && r.data && r.data.replayed) {
        status.textContent = "";
        byId("report").hidden = true;
        msg.textContent = "This repeats request " + r.data.requestId + "; nothing was run.";
      } else if (r.status === 200) {
        renderSteps(r.data);
        renderRecord(r.data, file, await file.text());
        status.textContent = (r.data.result === "evaluated"
          ? "Done." : resultText(r.data) + ".") + " The report is below.";
        await loadProducts();
        await loadHistory();
        byId("report-h").focus();
      } else if (r.data && Array.isArray(r.data.steps)) {
        // A tool failed, a limit stopped it, or the service could not run a
        // step: what happened, and the steps as they ran. Not counted.
        renderSteps(r.data);
        status.textContent = "";
        msg.textContent = r.data.error + (r.data.retryAfter
          ? " (try again in " + r.data.retryAfter + " s)" : "");
        await loadHistory();
        byId("report-h").focus();
      } else if (r.status === 401) {
        leave();
      } else if (r.status === 422 && r.data && r.data.tool) {
        // The tool refused the input: its message, as it printed it. The
        // history keeps the run's line.
        status.textContent = "";
        byId("report").hidden = true;
        msg.textContent = "The step \"" + stepName(r.data) + "\" refused the input. " + r.data.error;
        await loadHistory();
      } else {
        status.textContent = "";
        msg.textContent = ((r.data && r.data.error) || ("HTTP " + r.status)) +
          (r.data && r.data.retryAfter ? " (try again in " + r.data.retryAfter + " s)" : "");
      }
    } catch (e) {
      status.textContent = "";
      msg.textContent = String(e);
    } finally {
      button.disabled = false;
    }
  });

  byId("delete-history").addEventListener("click", () => {
    byId("delete-question").textContent = "Delete all " + historyCount + " entries of your " +
      "history? This cannot be undone.";
    byId("history-status").textContent = "";
    byId("delete-confirm").hidden = false;
    byId("delete-no").focus();
  });

  byId("delete-no").addEventListener("click", () => {
    closeConfirm();
    byId("delete-history").focus();
  });

  byId("delete-yes").addEventListener("click", async () => {
    const r = await api("DELETE", "/api/history");
    closeConfirm();
    if (r.status === 200) {
      byId("history-status").textContent = "Deleted " + r.data.deleted + " entries.";
    } else {
      byId("history-status").textContent = (r.data && r.data.error) || ("HTTP " + r.status);
    }
    await loadHistory();
    byId("history-h").focus();
  });

  window.addEventListener("hashchange", () => { if (inviteFromAddress() || sharedFromAddress()) start(); else showView(); });
  start();
});
