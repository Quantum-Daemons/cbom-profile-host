"use strict";

// The operator's page (host/admin.py). Every value from the server is put on the page with textContent, never as HTML.

const byId = (id) => document.getElementById(id);
const regions = new Intl.DisplayNames(["en"], { type: "region" });
const countryName = (code) => code ? regions.of(code) : "no country yet";
let state = null;       // the last answer of GET /api/accounts
let open = "";          // the name of the account shown in full
let messages = [];      // the last answer of GET /api/messages
let message = null;     // the message shown in full

function el(tag, text, label) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (label) e.dataset.label = label;
  return e;
}

function button(text, cls, fn) {
  const b = el("button", text);
  b.type = "button";
  b.className = cls;
  b.addEventListener("click", fn);
  return b;
}

async function call(method, path, body) {
  const headers = { Authorization: "Bearer " + sessionStorage.getItem("session") };
  if (body) headers["Content-Type"] = "application/json";
  let r;
  try {
    r = await fetch(path, { method, headers, body: body && JSON.stringify(body) });
  } catch (_e) {
    throw ended("The page has no connection to the server any more.");
  }
  const data = await r.json();
  if (r.status === 401) throw ended(data.error[0].toUpperCase() + data.error.slice(1) + ".");
  if (!r.ok) throw new Error(data.error[0].toUpperCase() + data.error.slice(1) + ".");
  return data;
}

function ended(why) {
  sessionStorage.removeItem("session");
  byId("app").hidden = byId("end").hidden = true;
  byId("note").textContent = "This page has ended. Run the command again to open it.";
  return new Error(why);
}

// One action at a time; what went wrong is said at the top, where the reader is taken.
async function act(fn) {
  byId("error").textContent = "";
  const buttons = [...document.querySelectorAll("#app button")].filter((b) => !b.disabled);
  buttons.forEach((b) => { b.disabled = true; });
  try {
    await fn();
  } catch (e) {
    byId("error").textContent = e.message;
    byId("error").scrollIntoView({ block: "center" });
  }
  buttons.forEach((b) => { b.disabled = false; });
}

function show(about, text) {
  byId("made-about").textContent = about;
  byId("made-text").value = text;
  byId("made-status").textContent = "";
  byId("made").hidden = false;
  byId("made-h").focus();
  byId("made").scrollIntoView({ block: "start" });
}

function showLink(made) {
  show("The link for " + made.name + " is shown once. Send it to its person only.",
    "Your personal link: " + made.link + "\n\nIt works once, until " + day(new Date(made.ends + "T00:00:00")) + ". You choose your own password there, and I " +
    "never see it.\n\nPlease check your details in the Account tab and accept the terms there; then you can run a check.");
}

const day = (d) => d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
const loginText = (a) => (a.password ? (a.twoStep ? "Password and two-step login set" : "Password set") : a.inviteEnds ? "Link open" : "Link ended, no password") +
  (a.password && a.inviteEnds ? "; a new link is open" : "") +
  (a.inviteEnds ? " until " + day(new Date(a.inviteEnds * 1000)) : "");
const minutes = (seconds) => { const m = Math.max(0, Math.round((Date.now() / 1000 - seconds) / 60));
  return m === 0 ? "less than a minute ago" : m + (m === 1 ? " minute ago" : " minutes ago"); };
const nowText = (a) => a.sessions.length === 0 ? "Not logged in"
  : (a.sessions.length === 1 ? "Logged in" : a.sessions.length + " sessions") + ", last used " + minutes(a.sessions[0].lastUsed);
const checksText = (a) => a.checks ? a.checks + ", last on " + a.lastCheck : "None yet";

function draw() {
  byId("note").textContent = "This page runs only while the command does, and ends in " + state.endsInMinutes +
    " minutes at the latest.";
  const here = state.accounts.filter((a) => a.sessions.length);
  byId("now").textContent = here.length === 0 ? "Nobody is logged in."
    : `Logged in now: ${here.map((a) => a.name + " (last used " + minutes(a.sessions[0].lastUsed) + ")").join(", ")}. ` +
      "An update of the service keeps them logged in; a check that runs longer than 8 seconds is stopped by it, and not counted.";
  byId("none").hidden = state.accounts.length > 0;
  byId("list").hidden = state.accounts.length === 0;
  byId("list").tBodies[0].replaceChildren(...state.accounts.map((a) => {
    const row = el("tr"), last = el("td", undefined, "Action"), show1 = button("Open " + a.name, "secondary", () => {
      open = a.name;
      drawOne();
      byId("one-h").focus();
      byId("one").scrollIntoView();
    });
    last.append(show1);
    row.append(el("td", a.name, "Account"),
      el("td", a.company ? a.company + ", " + countryName(a.country) : "Nothing entered yet", "Organization"),
      el("td", loginText(a) + ". " + nowText(a), "Log-in"), el("td", checksText(a), "Checks"), last);
    return row;
  }));
  drawOne();
}

function drawOne() {
  const a = state.accounts.find((x) => x.name === open);
  byId("one").hidden = !a;
  if (!a) return;
  byId("one-h").textContent = "Account " + a.name;
  const s = a.screening;
  const facts = [["Organization", a.company || "Nothing entered yet"], ["Place", [a.location, countryName(a.country)].filter(Boolean).join(", ")],
    ["Use", a.purpose], ["Log-in", loginText(a)], ["Now", nowText(a)], ["Can run a check", a.usable ? "Yes" : "No: " + a.reason],
    ["Terms " + state.termsVersion, a.termsAccepted ? "Accepted on " + a.termsAccepted.slice(0, 10) : "Not accepted yet; only the holder can"],
    ["Foreign User List", !a.needsCheck ? "Not needed" : s ? `${s.result}, ${s.decision} (${s.date}, list ${s.listVersion}, by ${s.checker})` : "No check yet for these details"],
    ["Checks", checksText(a)]];
  byId("one-facts").replaceChildren(...facts.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", k), el("dd", v)]));
  byId("again").hidden = !a.needsCheck;
  byId("again-about").textContent = `For ${a.company}, ${a.location}, ${countryName(a.country)}.`;
  byId("again-form").querySelector(".slot").replaceChildren(checkFields("again-check-"));
  byId("tokens").hidden = a.tokens.length === 0;
  byId("tokens").tBodies[0].replaceChildren(...a.tokens.map((t) => {
    const row = el("tr"), last = el("td", undefined, "Action");
    last.append(button("Revoke " + t.label, "secondary", () => act(async () => {
      await call("DELETE", `/api/accounts/${a.name}/tokens/${t.id}`);
      await load();
    })));
    row.append(el("td", t.label, "Label"), el("td", t.created.slice(0, 10), "Made"), last);
    return row;
  }));
}

function drawMessages() {
  const fresh = messages.filter((m) => m.state === "new").length;
  byId("messages-new").hidden = fresh === 0;
  byId("messages-new").firstElementChild.textContent = fresh + (fresh === 1 ? " new message" : " new messages");
  byId("messages-none").hidden = messages.length > 0;
  byId("messages").hidden = messages.length === 0;
  byId("messages").tBodies[0].replaceChildren(...messages.map((m) => {
    const row = el("tr"), last = el("td", undefined, "Action");
    last.append(button("Open " + m.receipt, "secondary", () => act(async () => {
      message = (await call("GET", "/api/messages/" + m.receipt)).message;
      drawMessage();
      byId("message-h").focus();
      byId("message").scrollIntoView();
    })));
    row.append(el("td", received(m), "Received (UTC)"), el("td", m.topic, "Topic"), el("td", m.state === "new" ? "New" : "Read", "State"), last);
    return row;
  }));
}

const received = (m) => m.received.slice(0, 16).replace("T", " ");

function drawMessage() {
  byId("message").hidden = !message;
  byId("message-confirm").hidden = true;
  if (!message) return;
  byId("message-h").textContent = "Message " + message.receipt;
  const facts = [["Received", received(message) + " UTC"], ["Topic", message.topic], ["Email", message.email], ["Name", message.name],
    ["Organization", message.organization], ["Country", message.country]];
  byId("message-facts").replaceChildren(...facts.filter(([, v]) => v).flatMap(([k, v]) => {
    const value = el("dd", v);
    value.dir = "auto";
    return [el("dt", k), value];
  }));
  byId("message-text").textContent = message.message;
  byId("message-read").hidden = message.state === "read";
}

// Empty fields for a check, for the form with this prefix; the list's version and the checker stay from the last one.
function checkFields(prefix) {
  const box = byId("check").content.firstElementChild.cloneNode(true);
  for (const e of box.querySelectorAll("[data-id]")) e.id = prefix + e.dataset.id;
  for (const e of box.querySelectorAll("[data-for]")) e.htmlFor = prefix + e.dataset.for;
  box.querySelector(`#${prefix}list`).value = state.listVersion;
  box.querySelector(`#${prefix}checker`).value = state.checker;
  return box;
}

function placeNewCheck() {
  const country = byId("new-country").value, slot = byId("new-check");
  slot.hidden = country === "" || country === "JP";
  slot.replaceChildren(...(slot.hidden ? [] : [checkFields("new-check-")]));
}

function readCheck(prefix) {
  const [result, decision] = byId(prefix + "result").value.split(" ");
  const now = new Date();
  const date = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((n) => String(n).padStart(2, "0")).join("-");
  return { date, listVersion: byId(prefix + "list").value, checker: byId(prefix + "checker").value, result, decision };
}

async function load() {
  state = await call("GET", "/api/accounts");
  messages = (await call("GET", "/api/messages")).messages;
  if (byId("new-country").options.length === 0) {
    byId("new-country").append(...[["", "Choose one"], ...state.countries.map((c) => [c, countryName(c)])
      .sort((x, y) => x[1].localeCompare(y[1], "en"))].map(([v, t]) => { const o = el("option", t); o.value = v; return o; }));
  }
  draw();
  drawMessages();
}

function onSubmit(id, fn) {
  byId(id).addEventListener("submit", (ev) => {
    ev.preventDefault();
    act(() => fn(ev.target));
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  onSubmit("new-form", async (form) => {
    const v = (id) => byId("new-" + id).value;
    const body = { name: v("name"), company: v("company"), location: v("location"), country: v("country"),
      purpose: v("purpose"), days: Number(v("days")) };
    if (body.country !== "JP") body.screening = readCheck("new-check-");
    const made = await call("POST", "/api/accounts", body);
    form.reset();
    placeNewCheck();
    open = made.name;
    await load();
    showLink(made);
  });
  onSubmit("link-form", async () => {
    const made = await call("POST", `/api/accounts/${open}/invite`, { days: Number(byId("link-days").value) });
    await load();
    showLink(made);
  });
  onSubmit("again-form", async () => {
    const a = state.accounts.find((x) => x.name === open);
    const about = { company: a.company, location: a.location, country: a.country, purpose: a.purpose };
    try {
      await call("POST", `/api/accounts/${open}/screening`, { ...readCheck("again-check-"), about });
    } finally {
      await load();     // what the holder may have changed meanwhile
    }
  });
  onSubmit("token-form", async (form) => {
    const made = await call("POST", `/api/accounts/${open}/tokens`, { label: byId("token-label").value });
    form.reset();
    await load();
    show("A new API token for " + open + ", shown once. Whoever has it can run checks for the account.", made.token);
  });
  onSubmit("close-form", async (form) => {
    if (byId("close-name").value !== open) throw new Error("The name does not match " + open + ".");
    await call("DELETE", "/api/accounts/" + open);
    form.reset();
    byId("note").textContent = open + " is closed.";
    open = "";
    await load();
  });
  byId("new-country").addEventListener("change", placeNewCheck);
  byId("new-company").addEventListener("change", () => {
    const word = (byId("new-company").value.toLowerCase().match(/[a-z0-9]+/) || ["account"])[0].slice(0, 20);
    const end = [...crypto.getRandomValues(new Uint8Array(4))].map((n) => "0abcdefghjkmnpqrstuvwxyz23456789"[n % 32]).join("");
    if (!byId("new-name").value) byId("new-name").value = word + "-" + end;
  });
  byId("made-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(byId("made-text").value);
      byId("made-status").textContent = "Copied.";
    } catch (_e) {
      byId("made-text").select();
      byId("made-status").textContent = "The browser did not allow it. The text is selected: copy it with the keyboard.";
    }
  });
  byId("again-list").addEventListener("click", () => act(load));
  byId("message-read").addEventListener("click", () => act(async () => {
    await call("POST", `/api/messages/${message.receipt}/read`);
    message.state = "read";
    drawMessage();
    byId("message-h").focus();
    await load();
  }));
  byId("message-delete").addEventListener("click", () => { byId("message-confirm").hidden = false; byId("message-no").focus(); });
  byId("message-no").addEventListener("click", () => { byId("message-confirm").hidden = true; byId("message-delete").focus(); });
  byId("message-yes").addEventListener("click", () => act(async () => {
    await call("DELETE", "/api/messages/" + message.receipt);
    message = null;
    drawMessage();
    await load();
    byId("messages-h").focus();
  }));
  byId("made-done").addEventListener("click", () => { byId("made-text").value = ""; byId("made").hidden = true; });
  byId("end").addEventListener("click", () => act(async () => {
    await call("POST", "/api/end");
    byId("made").hidden = true;
    ended("");
  }));

  const key = new URLSearchParams(location.hash.slice(1)).get("key");
  history.replaceState(null, "", "/");
  await act(async () => {
    if (key) {
      const r = await fetch("/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key }) });
      const data = await r.json();
      if (!r.ok) throw ended(data.error[0].toUpperCase() + data.error.slice(1) + ".");
      sessionStorage.setItem("session", data.session);
    }
    await load();
    byId("app").hidden = false;
  });
});
