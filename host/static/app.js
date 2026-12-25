"use strict";

// Every value from the server is put on the page with textContent, never as HTML.

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function byId(id) { return document.getElementById(id); }

// The result types of a run (host/tools.py, RESULTS).
const RESULT_TEXT = {
  evaluated: "evaluated",
  input_rejected: "the input was refused (not counted)",
  tool_error: "a tool failed (not counted)",
  limit: "a limit stopped a tool (not counted)",
  infra_failure: "the service could not run or keep it (not counted)",
};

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

// The start of an answers file for a CBOM: an interface for each protocol it lists, or one to name when it lists none.
// What only the producer knows is left "", which scanner_to_profile.py refuses, so a blank is never read as an answer.
function answersSkeleton(cbom, now) {
  const crypto = [];
  (function walk(items) {
    for (const c of Array.isArray(items) ? items : []) {
      if (!c || typeof c !== "object") continue;
      if (c.type === "cryptographic-asset") crypto.push(c);
      walk(c.components);
    }
  })(cbom.components);
  const kind = (c) => (c.cryptoProperties || {}).assetType;
  const named = (c) => c["bom-ref"] ? { "bom-ref": c["bom-ref"] } : c.name;
  const blank = { interfaceType: "", endpointRoles: { client: "", server: "" }, uses: [] };
  const protocols = crypto.filter((c) => kind(c) === "protocol");
  const answers = {
    $comment: "Fill in every \"\" and delete what does not apply. interfaceType: management, service, interconnect, " +
      "peer or storage. lifecycleStage: intended, implemented, configured or observed. coverage: all, all-external or " +
      "partial. uses: which of these algorithms the interface uses: " +
      JSON.stringify(crypto.filter((c) => kind(c) === "algorithm").map(named)),
    producer: { name: "", timestamp: now },
    lifecycleStage: "",
    coverage: "",
    interfaces: protocols.length
      ? protocols.map((c, i) => ({ "bom-ref": "interface-" + (i + 1), name: c.name, scannerElement: named(c), ...blank }))
      : [{ "bom-ref": "interface-1", name: "", ...blank }],
  };
  if (!((cbom.metadata || {}).component || {}).name) answers.subject = { type: "product", componentType: "application", name: "" };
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

function show(id) {
  byId("login").hidden = id !== "login";
  byId("invite").hidden = id !== "invite";
  byId("app").hidden = id !== "app";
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
  const dl = byId("sandbox");
  dl.replaceChildren();
  const ll = sb.landlock || {};
  if (sb.mode === "confined") {
    line.className = "status-line ok";
    line.textContent = "Confined: each tool runs in its own network namespace and under " +
      "Landlock ABI " + ll.abi + ".";
  } else if (sb.mode === "none") {
    line.className = "status-line warn";
    line.textContent = "Not confined: CBOM_HOST_ALLOW_NO_SANDBOX=1 is set, so the tools run " +
      "without the sandbox (no network namespace, no Landlock). For local development only.";
  } else {
    line.className = "status-line warn";
    line.textContent = "The sandbox is not available, so runs are refused.";
  }
  if (sb.network) {
    kv(dl, "Network namespace", (sb.network.ok ? "" : "Not available: ") + sb.network.detail);
  }
  if (sb.landlock) {
    if (ll.ok && sb.mode !== "confined") {
      kv(dl, "Landlock", "ABI " + ll.abi + ", and the start-up check passed; not used, since " +
        (sb.mode === "none" ? "the tools run without the sandbox." : "runs are refused."));
    } else if (ll.ok) {
      kv(dl, "Landlock", "ABI " + ll.abi);
      kv(dl, "The tools can read", list(ll.readOnly));
      kv(dl, "They can write", ll.readWrite);
      kv(dl, "Denied", list(ll.denies));
      kv(dl, "Not covered", list(ll.notCovered));
    } else {
      kv(dl, "Landlock", "Not available: " + ll.detail);
    }
  }
  if (!sb.network && !sb.landlock) kv(dl, "Detail", sb.detail);
}

function renderStatus(s) {
  const dl = byId("status");
  dl.replaceChildren();
  kv(dl, "Tool commit", s.toolCommit);
  kv(dl, "Tool files", s.toolFiles.join(", "));
  kv(dl, "Tool files SHA-256", s.toolFilesSha256);
  kv(dl, "Limits", "CBOM " + s.limits.cbomBytes + " bytes, answers " + s.limits.answersBytes +
    " bytes, " + s.limits.stepTimeoutSeconds + " s per tool");
  renderSandbox(s.sandbox);

  // The answers file's format is pkic/cbom's, described at the pinned commit.
  const ref = /^[0-9a-f]{40}$/.test(s.toolCommit) ? s.toolCommit : "main";
  const doc = el("a", "scanner-to-profile.md");
  doc.href = "https://github.com/pkic/cbom/blob/" + ref + "/docs/methodology/scanner-to-profile.md";
  byId("answers-note").replaceChildren(
    "What only the producer knows about the CBOM's subject and interfaces, in the format of ",
    doc, ", as JSON, at most " + s.limits.answersBytes + " bytes. With it, " +
    "scanner_to_profile.py reads the CBOM and the answers and writes the profile form, which " +
    "the other tools then read.");
  byId("cbom-hint").textContent = "CycloneDX 1.6, 1.7 or 2.0, as JSON, at most " +
    s.limits.cbomBytes + " bytes.";
  if (s.billing && s.billing.enabled) {
    const b = s.billing;
    kv(dl, "Evaluations left", b.available + " (" + b.allowanceLeft + " of this month's " +
      b.monthlyAllowance + ", " + b.creditsLeft + " in credits)");
  }
  byId("run-button").disabled = s.sandbox.mode === "unavailable";
  byId("who").textContent = s.name;
  byId("retention").textContent =
    "Kept for each run: the SHA-256 of the CBOM and of the answers file (when sent), the " +
    "date, the tool commit, the result, and each tool's exit status and counts. Entries " +
    "older than " + s.retentionDays + " days are removed. You can delete the evaluation " +
    "history; the separate billing record (account, time, result type, credits; no CBOM, " +
    "answers or SHA-256) remains.";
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

function renderSteps(r) {
  const head = byId("report-head");
  head.replaceChildren();
  const warn = byId("report-warning");
  warn.hidden = !r.unassessable;
  warn.textContent = r.unassessable
    ? (r.assessment || "Not assessed: the CBOM declares no interfaces; an empty summary is not a finding.")
    : "";
  kv(head, "SHA-256 of the CBOM", r.sha256);
  if (r.answersSha256) kv(head, "SHA-256 of the answers file", r.answersSha256);
  kv(head, "Date (UTC)", r.date);
  kv(head, "Tool commit", r.toolCommit);
  if (r.result) kv(head, "Result", RESULT_TEXT[r.result] || r.result);
  if (r.requestId) kv(head, "Request id", r.requestId);
  const out = byId("report-steps");
  out.replaceChildren();
  r.steps.forEach((s, i) => {
    const a = el("article", null, "step");
    a.append(el("h3", (i + 1) + ". " + s.tool));
    const dl = el("dl", null, "kv");
    kv(dl, "Arguments", el("code", s.args.join(" ")));
    kv(dl, "Exit status", s.timedOut ? "stopped after the step timeout" : s.exit);
    if (s.truncated) kv(dl, "Output", "cut at the size limit");
    a.append(dl);
    if (s.outputWithheld) {
      a.append(el("p", "Its output is not returned: this run is not counted as an " +
                       "evaluation.", "none"));
      out.append(a);
      return;
    }
    outputBlock(a, "Output", s.stdout, "Output of " + s.tool);
    outputBlock(a, "Errors (stderr)", s.stderr, "Errors of " + s.tool);
    const actions = el("div", null, "actions");
    if (s.stdout && s.stdout.trimStart().startsWith("{")) {
      const b = el("button", "Download the output", "secondary");
      b.type = "button";
      b.addEventListener("click", () => download(s.tool.replace(".py", "") + "-output.json",
                                                 s.stdout));
      actions.append(b);
    }
    if (s.outputFile) {
      const b = el("button", "Download " + s.outputFile.name, "secondary");
      b.type = "button";
      b.addEventListener("click", () => download(s.outputFile.name, s.outputFile.text));
      actions.append(b);
    }
    if (actions.childElementCount) a.append(actions);
    out.append(a);
  });
  byId("report").hidden = false;
}

// ----------------------------------------------------------------- history

function countsText(step) {
  const parts = [];
  for (const key of ["failedRows", "summary"]) {
    if (step[key]) {
      const label = key === "failedRows" ? "failed rows" : "summary";
      const entries = Object.entries(step[key]);
      parts.push(label + ": " + (entries.length
        ? entries.map(([k, v]) => k + " " + v).join(", ") : "empty"));
    }
  }
  return parts.join("; ");
}

let historyCount = 0;

async function loadHistory() {
  const r = await api("GET", "/api/history");
  if (r.status === 401) { show("login"); return; }
  const body = document.querySelector("#history tbody");
  body.replaceChildren();
  const entries = r.status === 200 ? r.data.entries.slice().reverse() : [];
  historyCount = entries.length;
  for (const e of entries) {
    const tr = el("tr");
    const cells = [["Date (UTC)", e.date, "date"], ["SHA-256 of the CBOM", e.sha256, "mono"],
                   ["SHA-256 of the answers file", e.answersSha256 || "none sent",
                    e.answersSha256 ? "mono" : ""],
                   ["Tool commit", e.toolCommit, "mono"]];
    for (const [label, v, cls] of cells) {
      const td = el("td", v, cls);
      td.setAttribute("data-label", label);
      tr.append(td);
    }
    const td = el("td");
    td.setAttribute("data-label", "Exit status and counts, by tool");
    const lines = e.steps.map((s) => {
      const counts = countsText(s);
      return s.tool + ": " + (s.timedOut ? "stopped after the step timeout"
        : "exit " + (s.exit === undefined ? "none" : s.exit)) + (counts ? "; " + counts : "");
    });
    if (e.result) lines.unshift("Result: " + (RESULT_TEXT[e.result] || e.result));
    td.append(list(lines));
    tr.append(td);
    body.append(tr);
  }
  byId("history").hidden = entries.length === 0;
  byId("history-empty").hidden = entries.length !== 0;
  byId("delete-history").disabled = entries.length === 0;
}

function closeConfirm() {
  byId("delete-confirm").hidden = true;
}

// ------------------------------------------------------------------- start

// The invite of a link /#invite=<name>.<token>. What follows "#" is never sent to the server by the browser.
function inviteFromAddress() {
  const m = /^#invite=([a-z0-9][a-z0-9._-]{0,31})\.([A-Za-z0-9_-]{43})$/.exec(location.hash);
  return m && { name: m[1], token: m[2] };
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
  const r = await api("GET", "/api/status");
  if (r.status !== 200) { show("login"); byId("login-name").focus(); return; }
  renderStatus(r.data);
  show("app");
  await loadHistory();
}

document.addEventListener("DOMContentLoaded", () => {
  byId("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const r = await api("POST", "/auth/login", { name: f.name.value, password: f.password.value });
    f.password.value = "";
    const msg = byId("login-error");
    if (r.status === 200) { msg.textContent = ""; await start(); byId("main").focus(); }
    else { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); }
  });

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

  byId("password-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const msg = byId("password-error");
    byId("password-status").textContent = msg.textContent = "";
    if (f.password.value !== f.again.value) { msg.textContent = "The two passwords differ."; return; }
    const r = await api("POST", "/api/account/password", { current: f.current.value, new: f.password.value });
    if (r.status !== 200) { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); return; }
    f.reset();
    byId("password-status").textContent = "Changed. Your other sessions have ended.";
  });

  byId("logout").addEventListener("click", async () => {
    await api("POST", "/auth/logout");
    byId("report-steps").replaceChildren();
    byId("report").hidden = true;
    document.querySelector("#history tbody").replaceChildren();
    closeConfirm();
    show("login");
    byId("login-name").focus();
  });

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
    msg.textContent = "";
    status.textContent = "Running the tools…";
    button.disabled = true;
    try {
      const cbom = await readBase64(f.cbom.files[0]);
      const answers = f.answers.files.length ? await readBase64(f.answers.files[0]) : null;
      const r = await api("POST", "/api/evaluate", { cbom, answers });
      if (r.status === 200 && r.data && r.data.replayed) {
        status.textContent = "";
        byId("report").hidden = true;
        msg.textContent = "This repeats request " + r.data.requestId + "; nothing was run.";
      } else if (r.status === 200) {
        renderSteps(r.data);
        status.textContent = (r.data.result === "evaluated"
          ? "Done: " + r.data.steps.length + " tool runs."
          : "Result: " + r.data.result + ". " + r.data.steps.length + " tool runs.") +
          " The report is below.";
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
        status.textContent = "";
        show("login");
      } else if (r.status === 422 && r.data && r.data.tool) {
        // The tool refused the input: its message, as it printed it. The
        // history keeps the run's line.
        status.textContent = "";
        byId("report").hidden = true;
        msg.textContent = r.data.tool + " refused the input (exit " + r.data.exit + "): " +
          r.data.error;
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

  window.addEventListener("hashchange", () => { if (inviteFromAddress()) start(); });
  start();
});
