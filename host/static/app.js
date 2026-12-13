"use strict";

// Every value from the server is put on the page with textContent, never as HTML.

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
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
  for (const s of ["login", "app"]) document.getElementById(s).hidden = s !== id;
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

function renderStatus(s) {
  const dl = document.getElementById("status");
  dl.replaceChildren();
  const rows = [
    ["Tool commit", s.toolCommit],
    ["Tool files", s.toolFiles.join(", ")],
    ["Tool files SHA-256", s.toolFilesSha256],
    ["scanner_to_profile.py", s.scannerToProfile ? "present" : "not in the pinned commit"],
    ["Network sandbox", s.sandbox.mode + ": " + s.sandbox.detail],
    ["Limits", "CBOM " + s.limits.cbomBytes + " bytes, answers " + s.limits.answersBytes +
      " bytes, " + s.limits.stepTimeoutSeconds + " s per tool"],
  ];
  for (const [k, v] of rows) { dl.append(el("dt", k), el("dd", v)); }
  const answers = document.querySelector("#run-form input[name=answers]");
  answers.disabled = !s.scannerToProfile;
  if (!s.scannerToProfile) answers.value = "";
  document.getElementById("answers-note").textContent = s.scannerToProfile
    ? "Read by scanner_to_profile.py, which makes the profile form of the CBOM."
    : "Not available yet: the pinned pkic/cbom commit has no scanner_to_profile.py to read " +
      "it. Send the CBOM alone.";
  document.getElementById("who").textContent = s.name;
  document.getElementById("retention").textContent =
    "Kept for each run: the SHA-256 of the CBOM, the date, the tool commit, and each tool's " +
    "exit status and counts. Entries older than " + s.retentionDays + " days are removed.";
}

function renderSteps(r) {
  const out = document.getElementById("result");
  out.replaceChildren();
  const head = el("dl");
  head.append(el("dt", "SHA-256"), el("dd", r.sha256), el("dt", "Date (UTC)"), el("dd", r.date),
    el("dt", "Tool commit"), el("dd", r.toolCommit));
  out.append(head);
  for (const s of r.steps) {
    const a = el("article");
    const dl = el("dl");
    dl.append(el("dt", "Tool"), el("dd", s.tool));
    dl.append(el("dt", "Arguments"), el("dd", s.args.join(" ")));
    dl.append(el("dt", "Exit status"), el("dd", s.timedOut ? "timed out" : s.exit));
    if (s.truncated) dl.append(el("dt", "Output"), el("dd", "truncated"));
    a.append(dl);
    if (s.stdout) {
      a.append(el("h4", "Output"), el("pre", s.stdout));
      const isJson = s.stdout.trimStart().startsWith("{");
      if (isJson) {
        const b = el("button", "Download output");
        b.type = "button";
        b.addEventListener("click", () => download(s.tool.replace(".py", "") + "-output.json", s.stdout));
        a.append(b);
      }
    }
    if (s.stderr) a.append(el("h4", "Output (stderr)"), el("pre", s.stderr));
    if (s.outputFile) {
      const b = el("button", "Download " + s.outputFile.name);
      b.type = "button";
      b.addEventListener("click", () => download(s.outputFile.name, s.outputFile.text));
      a.append(b);
    }
    out.append(a);
  }
}

function countsText(step) {
  const parts = [];
  for (const key of ["failedRows", "summary"]) {
    if (step[key]) {
      parts.push(key + ": " + Object.entries(step[key]).map(([k, v]) => k + " " + v).join(", "));
    }
  }
  return parts.join("; ");
}

async function loadHistory() {
  const r = await api("GET", "/api/history");
  const body = document.querySelector("#history tbody");
  body.replaceChildren();
  if (r.status !== 200) return;
  for (const e of r.data.entries.slice().reverse()) {
    e.steps.forEach((s, i) => {
      const tr = el("tr");
      if (i === 0) {
        for (const [v, cls] of [[e.date], [e.sha256, "hash"], [e.toolCommit, "hash"]]) {
          const td = el("td", v, cls);
          td.rowSpan = e.steps.length;
          tr.append(td);
        }
      }
      tr.append(el("td", s.tool), el("td", s.exit === undefined ? "" : s.exit), el("td", countsText(s)));
      body.append(tr);
    });
  }
}

async function start() {
  const r = await api("GET", "/api/status");
  if (r.status === 401) { show("login"); return; }
  if (r.status !== 200) { show("login"); return; }
  renderStatus(r.data);
  show("app");
  await loadHistory();
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const r = await api("POST", "/auth/login", { name: f.name.value, password: f.password.value });
    f.password.value = "";
    const msg = document.getElementById("login-error");
    if (r.status === 200) { msg.textContent = ""; await start(); }
    else { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); }
  });

  document.getElementById("logout").addEventListener("click", async () => {
    await api("POST", "/auth/logout");
    document.getElementById("result").replaceChildren();
    show("login");
  });

  document.getElementById("run-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const msg = document.getElementById("run-error");
    const button = f.querySelector("button");
    msg.textContent = "";
    button.disabled = true;
    try {
      const cbom = await readBase64(f.cbom.files[0]);
      const answers = !f.answers.disabled && f.answers.files.length
        ? await readBase64(f.answers.files[0]) : null;
      const r = await api("POST", "/api/evaluate", { cbom, answers });
      if (r.status === 200) { renderSteps(r.data); await loadHistory(); }
      else if (r.status === 401) { show("login"); }
      else { msg.textContent = (r.data && r.data.error) || ("HTTP " + r.status); }
    } catch (e) {
      msg.textContent = String(e);
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById("delete-history").addEventListener("click", async () => {
    if (!window.confirm("Delete your whole history?")) return;
    await api("DELETE", "/api/history");
    await loadHistory();
  });

  start();
});
