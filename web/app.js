"use strict";

const state = { view: "queue", alerts: [], summary: null, selected: null, package: null, tab: "evidence", filter: "all", request: 0 };
const workspace = document.querySelector("#workspace");
const dialog = document.querySelector("#raw-dialog");
// The rules keep their exact wording in rules/endpoint-rules.json. This is how the page says it.
const PLAIN = {
  "EP-101": ["A program was set to run later", "Someone used schtasks to make a scheduled task. Office admins do this too, so it’s a reason to look, not proof."],
  "EP-102": ["One computer told another to run something", "A computer asked a different computer to start a program. Check what it asked for, then check the other computer."],
  "EP-103": ["A program reached into saved passwords", "A program opened LSASS, which holds sign-in details, with permission to read its memory. Security software does this too."],
  "EP-104": ["PowerShell ran a scrambled command", "The command was encoded so you can’t read it at a glance. That’s not always bad. This page never runs it or decodes it."],
  "EP-201": ["A task was sent to another computer, and it showed up there", "Within 30 seconds of the request, the other computer recorded a new task with the same name."],
  "EP-202": ["One computer told another to make an account, and it did", "Within 30 seconds of the request, the other computer recorded a new account with the same name."],
};
const EXERCISE = { "wmi-account": "The secret account", "remote-task": "The task from another computer", "scheduled-task": "The scheduled task", "lsass-access": "The password memory" };
const title = item => (PLAIN[item.rule_id || item.id] || [item.title])[0];
const why = item => (PLAIN[item.rule_id || item.id] || [0, item.explanation])[1];
const exercise = name => EXERCISE[name] || name;
const LEVEL = { high: "Look now", medium: "Look soon" };
const STATUS = { open: "New", investigating: "Looking into it", escalated: "Passed on", closed: "Closed", unassessed: "Not decided", suspicious: "Suspicious", benign: "Harmless", false_positive: "False alarm" };
const word = value => STATUS[value] || value;
const number = new Intl.NumberFormat("en-CA");

// Telemetry, commands and analyst notes always enter the DOM as text nodes.
function element(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "value") node.value = value;
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined) node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function toast(message, error = false) {
  const node = document.querySelector("#toast");
  node.textContent = message;
  node.className = error ? "error" : "";
  node.style.display = "block";
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { node.style.display = "none"; }, error ? 9000 : 4500);
}

async function api(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Request failed: ${response.status}`);
  return data;
}

function time(value) {
  return value ? value.replace("T", " ").replace("Z", " UTC").replace("+00:00", " UTC") : "Time zone not recorded";
}

function shortHost(value) { return value.replace(".theshire.local", ""); }
function clockLabel(value) { return { capture_utc: "when it was collected", sysmon_utc: "Sysmon’s clock", event_utc: "the event’s own clock", unresolved: "no clear clock" }[value] || value; }
function tag(text, kind = "") { return element("span", { class: `tag ${kind}` }, text); }

function openRaw(value, caption = "Commands in here are only shown, never run.") {
  document.querySelector("#raw-caption").textContent = caption;
  document.querySelector("#raw-content").textContent = JSON.stringify(value, null, 2);
  dialog.showModal();
}
document.querySelector("#close-raw").addEventListener("click", () => dialog.close());

function download(value, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }));
  const link = element("a", { href: url, download: filename });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

async function refresh() {
  [state.summary, state.alerts] = await Promise.all([api("/api/summary"), api("/api/alerts")]);
  const summary = state.summary;
  document.querySelector("#source-strip").replaceChildren(
    element("span", {}, element("strong", {}, number.format(summary.normalized_events)), " real records"),
    element("span", {}, "4 staged break-ins"),
    element("span", {}, number.format(summary.unresolved_timestamps), " with no clear time"),
    element("span", {}, "Recorded September to December 2020")
  );
  state.selected ||= state.alerts.find(alert => alert.rule_id === "EP-202")?.id || state.alerts[0]?.id;
}

function queueView() {
  const filtered = state.alerts.filter(alert => state.filter === "all" || (state.filter === "correlated" ? alert.rule_id.startsWith("EP-2") : alert.review.status === state.filter));
  const select = element("select", { "aria-label": "Which cases to show", onchange: event => { state.filter = event.target.value; queueView(); } },
    ["all", "correlated", "open", "investigating", "escalated", "closed"].map(value => element("option", { value }, value === "all" ? "Every case" : value === "correlated" ? "Seen on two computers" : word(value))));
  select.value = state.filter;
  const list = element("div", { class: "case-list" }, filtered.map(alert => element("button", {
    class: `case-row ${alert.id === state.selected ? "selected" : ""}`,
    "data-case": alert.id,
    onclick: () => { state.selected = alert.id; state.tab = "evidence"; queueView(); }
  },
  element("div", { class: "row-top" }, tag(LEVEL[alert.severity] || alert.severity, alert.severity), element("span", { class: "count" }, word(alert.review.status))),
  element("h3", {}, title(alert)),
  element("div", { class: "case-meta" }, alert.hosts.map(shortHost).join(" and "), element("br"), exercise(alert.scenario))
  )));
  if (!filtered.length) list.append(element("p", { class: "empty" }, "No cases like that."));
  workspace.replaceChildren(element("div", { class: "queue-layout" },
    element("aside", { class: "queue", "aria-label": "Cases" },
      element("div", { class: "queue-header" }, element("h2", {}, "Cases", element("span", { class: "count" }, `${filtered.length} to read`)), select), list),
    element("section", { class: "case-main", id: "case-main", "aria-label": "The case you picked" })
  ));
  if (window.innerWidth <= 760) list.querySelector(".selected")?.scrollIntoView({ block: "nearest", inline: "center" });
  if (state.selected) loadCase().catch(error => toast(error.message, true));
}

async function loadCase() {
  const request = ++state.request;
  const pack = await api(`/api/alerts/${state.selected}`);
  if (request !== state.request || state.view !== "queue") return;
  state.package = pack;
  renderCase();
}

function renderCase() {
  const main = document.querySelector("#case-main");
  if (!main) return;
  const { alert, review } = state.package;
  const heading = element("div", { class: "case-heading" },
    element("div", {}, element("h1", {}, title(alert)),
      element("div", { class: "metadata" }, tag(LEVEL[alert.severity] || alert.severity, alert.severity), tag(word(review.status), review.status === "escalated" ? "good" : ""), element("span", {}, `Rule ${alert.rule_id}, MITRE ATT&CK ${alert.techniques.join(" and ")}`))),
    element("div", { class: "actions" },
      element("button", { onclick: () => loadCase().catch(error => toast(error.message, true)) }, "Refresh"),
      element("button", { onclick: () => download(state.package, `case-${alert.id}.json`) }, "Download")));
  const tabs = element("div", { class: "subtabs", role: "tablist", "aria-label": "Parts of the case" },
    ["evidence", "review"].map(tab => element("button", { class: state.tab === tab ? "active" : "", role: "tab", "aria-selected": String(state.tab === tab), onclick: () => { state.tab = tab; renderCase(); } }, tab === "evidence" ? "What happened" : "Your notes")));
  main.replaceChildren(heading, tabs, state.tab === "evidence" ? evidenceView() : reviewView());
}

function evidenceView() {
  const { alert, evidence } = state.package;
  const wrapper = element("div");
  wrapper.append(element("div", { class: "reason" }, element("p", {}, why(alert)),
    element("p", { class: "caution" }, alert.time_basis === "capture_utc" ? "These are in the order they were collected. One coming after another doesn’t prove it was the cause." : "These are in the order Sysmon recorded them.")));
  wrapper.append(element("div", { class: "section-head" }, element("h2", {}, `The proof: ${evidence.length} record${evidence.length === 1 ? "" : "s"}`), element("span", {}, `${alert.hosts.length} computer${alert.hosts.length > 1 ? "s" : ""}, timed by ${clockLabel(alert.time_basis)}`)));
  const timeline = element("div", { class: "timeline" });
  for (const item of evidence) {
    const event = item.event;
    const fields = element("dl", { class: "event-fields" });
    const add = (label, value, command = false) => {
      if (!value) return;
      fields.append(element("dt", {}, label), element("dd", {}, element(command ? "pre" : "span", { class: command ? "command" : "mono" }, value)));
    };
    add("Recorded by", `${event.provider}, event ${event.event_code}`);
    add("Program", event.image);
    add("Started by", event.parent_image);
    add("Words typed", event.command_line, true);
    add("Task", event.task_name);
    add("Account", event.account_name || event.user);
    add("Reached into", event.target_image);
    add("Permission", event.granted_access);
    timeline.append(element("article", { class: "event" },
      element("div", { class: "event-header" }, element("strong", { class: "mono" }, event.host), element("time", {}, time(event.recorded_at))),
      fields,
      element("div", { class: "event-footer" }, element("code", {}, `Record ${event.id}, line ${event.line}`),
        element("button", { onclick: () => openRaw(item.raw, `${exercise(event.scenario)}, line ${event.line} of the recording. Commands in here are only shown, never run.`) }, "See the original"))));
  }
  wrapper.append(timeline);
  return wrapper;
}

function labeledSelect(label, name, options, selected) {
  const select = element("select", { name, "aria-label": label }, options.map(value => element("option", { value }, word(value))));
  select.value = selected;
  return element("label", {}, label, select);
}

function reviewView() {
  const { review, history, alert } = state.package;
  const form = element("form", { class: "review-form" });
  const rationale = element("textarea", { name: "rationale", required: "", minlength: "20", maxlength: "4000", placeholder: "What you saw, what you think it means, and what should happen next" });
  rationale.value = review.rationale;
  form.append(
    element("p", { class: "muted" }, "Write down what you think, so the next person can pick it up. The records themselves never change."),
    element("div", { class: "form-row" },
      labeledSelect("Where it stands", "status", ["open", "investigating", "escalated", "closed"], review.status),
      labeledSelect("Your call", "disposition", ["unassessed", "suspicious", "benign", "false_positive"], review.disposition),
      element("label", {}, "Your name", element("input", { name: "analyst", value: review.analyst || "Me", required: "", maxlength: "80" }))),
    element("label", {}, "Notes", rationale),
    element("div", { class: "metadata" }, element("span", {}, `Version ${review.version}`), element("span", {}, "Every save is kept.")),
    element("button", { type: "submit", class: "primary" }, "Save notes")
  );
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const button = form.querySelector("button[type=submit]");
    const fields = new FormData(form);
    const payload = { version: review.version, status: fields.get("status"), disposition: fields.get("disposition"), rationale: fields.get("rationale"), analyst: fields.get("analyst") };
    button.disabled = true;
    try {
      await api(`/api/reviews/${alert.id}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      await refresh();
      queueView();
      toast("Notes saved.");
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  });
  const section = element("div", {}, form, element("div", { class: "section-head" }, element("h2", {}, "Everything saved so far"), element("span", {}, `${history.length} save${history.length === 1 ? "" : "s"}`)));
  if (!history.length) section.append(element("p", { class: "muted" }, "Nothing yet."));
  for (const entry of [...history].reverse()) section.append(element("article", { class: "history" },
    element("div", { class: "metadata" }, tag(word(entry.status)), element("span", {}, `${entry.analyst}, version ${entry.version}`), element("time", {}, time(entry.updated_at))), element("p", {}, entry.rationale)));
  return section;
}

function huntView() {
  const result = element("div", { id: "hunt-results" });
  const host = element("select", { name: "host", "aria-label": "Which computer" }, element("option", { value: "" }, "Every computer"), state.summary.hosts.map(value => element("option", { value }, value)));
  const phrase = element("input", { name: "q", placeholder: "A program, a name, or an event number", maxlength: "200" });
  const form = element("form", { class: "search-form" }, element("label", {}, "Find these words", phrase), element("label", {}, "On this computer", host), element("button", { class: "primary" }, "Search"));
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const query = new URLSearchParams(new FormData(form));
    try {
      const response = await api(`/api/events?${query}`);
      if (state.view !== "hunt") return;
      const body = element("tbody");
      for (const row of response.events) body.append(element("tr", {},
        element("td", { class: "mono" }, time(row.recorded_at)), element("td", {}, row.host),
        element("td", { class: "mono" }, row.event_code),
        element("td", {}, (row.command_line || row.image || row.task_name || row.account_name || row.provider).slice(0, 240)),
        element("td", {}, element("button", { onclick: () => openRaw(row, "The record after tidying up. Commands in here are only shown, never run.") }, "Look"))));
      result.replaceChildren(element("p", { class: "muted" }, `${number.format(response.total)} found.${response.total > response.events.length ? ` Here are the first ${response.events.length}.` : ""}`),
        element("div", { class: "table-wrap" }, element("table", { class: "search-table" }, element("thead", {}, element("tr", {}, ["Time", "Computer", "Event", "What it says", ""].map(value => element("th", {}, value)))), body)));
    } catch (error) { toast(error.message, true); }
  });
  workspace.replaceChildren(element("section", { class: "page" }, element("h1", {}, "Search every record"),
    element("p", {}, "All 72,816 records from the four recordings. Try “backdoor”."), form, result));
}

async function rulesView() {
  const rules = await api("/api/rules");
  if (state.view !== "rules") return;
  const list = element("div", { class: "rules-list" });
  for (const rule of rules) {
    const hits = state.summary.rule_hits[rule.id] || 0;
    list.append(element("article", { class: "rule-card" },
      element("header", {}, element("div", {}, element("h2", {}, title(rule))), tag(hits ? `Went off ${hits === 1 ? "once" : `${hits} times`}` : "Never went off here", hits ? "good" : "medium")),
      element("p", {}, why(rule)),
      element("p", { class: "metadata" }, `Rule ${rule.id}, MITRE ATT&CK ${rule.techniques.join(" and ")}`),
      element("details", {}, element("summary", {}, "See the exact rule"), element("pre", {}, JSON.stringify(rule, null, 2)))));
  }
  workspace.replaceChildren(element("section", { class: "page" }, element("h1", {}, "What sets off an alarm"),
    element("p", {}, "There are six rules. Five went off in these recordings. The scrambled-command one is only tested with made-up records, because nothing in here matches it. Four staged break-ins can’t tell you how often a rule would be wrong in a real office."), list));
}

async function qualityView() {
  const quality = await api("/api/quality");
  if (state.view !== "quality") return;
  const summary = state.summary;
  const body = element("tbody", {}, summary.sources.map(source => element("tr", {},
    element("td", {}, exercise(source.scenario)), element("td", {}, number.format(source.rows_seen)), element("td", {}, number.format(source.rows_inserted)), element("td", {}, source.duplicates), element("td", {}, source.quarantined))));
  const counts = [[summary.source_rows, "Records"], [summary.duplicate_events, "Exact copies, removed"], [summary.unresolved_timestamps, "No clear time"], [summary.quality_warnings.capture_sysmon_difference_over_5s || 0, "Two clocks more than 5 seconds apart"]];
  workspace.replaceChildren(element("section", { class: "page" }, element("h1", {}, "About the records"),
    element("p", {}, "Security researchers staged four break-ins on their own test network and shared what Windows recorded. The files are checked against their fingerprints every time."),
    element("div", { class: "quality-summary" }, counts.map(([value, label]) => element("div", {}, element("strong", {}, number.format(value)), element("span", {}, label)))),
    element("div", { class: "table-wrap" }, element("table", {}, element("thead", {}, element("tr", {}, ["Recording", "Records", "Kept", "Copies", "Unreadable"].map(value => element("th", {}, value)))), body)),
    element("div", { class: "note" }, element("h2", {}, "Which clock to trust"), element("p", {}, "A record can carry several times. The one from when it was collected wins, then Sysmon’s, then Windows’ own if it says its time zone. If there’s no time zone, the record is kept but never used to say what came first."), element("p", { class: "muted" }, "When two clocks disagree, it could be a delay, a wrong clock, or both. The records don’t say which.")),
    element("div", { class: "note" }, element("h2", {}, "Where they come from"), element("p", {}, quality.source.data_kind),
      element("p", {}, "Version: ", element("code", {}, quality.source.revision)),
      element("p", {}, "Licence: ", quality.source.licence, ". ", quality.source.licence_note),
      element("button", { onclick: () => download(quality.source, "source-manifest.json") }, "Download the source list"))));
}

async function navigate(view) {
  state.view = view;
  state.request += 1;
  document.querySelectorAll("[data-view]").forEach(button => button.classList.toggle("active", button.dataset.view === view));
  if (view === "queue") queueView();
  if (view === "hunt") huntView();
  if (view === "rules") await rulesView();
  if (view === "quality") await qualityView();
}
document.querySelectorAll("[data-view]").forEach(button => button.addEventListener("click", () => navigate(button.dataset.view).catch(error => toast(error.message, true))));

refresh().then(() => navigate("queue")).catch(error => {
  workspace.replaceChildren(element("p", { class: "empty" }, "Couldn’t load the records: ", error.message));
});
