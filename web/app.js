"use strict";

const state = { view: "queue", alerts: [], summary: null, selected: null, package: null, tab: "evidence", filter: "all", request: 0 };
const workspace = document.querySelector("#workspace");
const dialog = document.querySelector("#raw-dialog");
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
  return value ? value.replace("T", " ").replace("Z", " UTC").replace("+00:00", " UTC") : "Unresolved timezone";
}

function shortHost(value) { return value.replace(".theshire.local", ""); }
function clockLabel(value) { return { capture_utc: "Capture UTC", sysmon_utc: "Sysmon UTC", event_utc: "Event UTC", unresolved: "Unresolved" }[value] || value; }
function tag(text, kind = "") { return element("span", { class: `tag ${kind}` }, text); }

function openRaw(value, caption = "Source fields are untrusted text; commands are never executed.") {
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
    element("span", {}, element("strong", {}, number.format(summary.normalized_events)), " captured events"),
    element("span", {}, "4 research exercises · OTRF"),
    element("span", {}, number.format(summary.unresolved_timestamps), " unresolved timestamps"),
    element("span", {}, "Offline replay · September–December 2020")
  );
  state.selected ||= state.alerts.find(alert => alert.rule_id === "EP-202")?.id || state.alerts[0]?.id;
}

function queueView() {
  const filtered = state.alerts.filter(alert => state.filter === "all" || (state.filter === "correlated" ? alert.rule_id.startsWith("EP-2") : alert.review.status === state.filter));
  const select = element("select", { "aria-label": "Filter investigations", onchange: event => { state.filter = event.target.value; queueView(); } },
    ["all", "correlated", "open", "investigating", "escalated", "closed"].map(value => element("option", { value }, value === "all" ? "All investigations" : value === "correlated" ? "Correlated activity" : value[0].toUpperCase() + value.slice(1))));
  select.value = state.filter;
  const list = element("div", { class: "case-list" }, filtered.map(alert => element("button", {
    class: `case-row ${alert.id === state.selected ? "selected" : ""}`,
    "data-case": alert.id,
    onclick: () => { state.selected = alert.id; state.tab = "evidence"; queueView(); }
  },
  element("div", { class: "row-top" }, tag(alert.severity, alert.severity), element("span", { class: "mono count" }, alert.rule_id)),
  element("h3", {}, alert.title),
  element("div", { class: "case-meta" }, alert.hosts.map(shortHost).join(" / "), element("br"), alert.scenario, " · ", alert.review.status)
  )));
  if (!filtered.length) list.append(element("p", { class: "empty" }, "No investigations match this filter."));
  workspace.replaceChildren(element("div", { class: "queue-layout" },
    element("aside", { class: "queue", "aria-label": "Investigation queue" },
      element("div", { class: "queue-header" }, element("h2", {}, "Investigations", element("span", { class: "count" }, `${filtered.length} cases`)), select), list),
    element("section", { class: "case-main", id: "case-main", "aria-label": "Selected investigation" })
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
    element("div", {}, element("span", { class: "eyebrow mono" }, `${alert.rule_id} / VERSION ${alert.rule_version}`),
      element("h1", {}, alert.title),
      element("div", { class: "metadata" }, tag(alert.severity, alert.severity), tag(review.status, review.status === "escalated" ? "good" : ""), element("span", {}, alert.techniques.join(" · ")))),
    element("div", { class: "actions" },
      element("button", { onclick: () => loadCase().catch(error => toast(error.message, true)) }, "Reload case"),
      element("button", { onclick: () => download(state.package, `case-${alert.id}.json`) }, "Export case")));
  const tabs = element("div", { class: "subtabs", role: "tablist", "aria-label": "Case sections" },
    ["evidence", "review"].map(tab => element("button", { class: state.tab === tab ? "active" : "", role: "tab", "aria-selected": String(state.tab === tab), onclick: () => { state.tab = tab; renderCase(); } }, tab === "evidence" ? "Evidence timeline" : "Assessment & handoff")));
  main.replaceChildren(heading, tabs, state.tab === "evidence" ? evidenceView() : reviewView());
}

function evidenceView() {
  const { alert, evidence } = state.package;
  const wrapper = element("div");
  wrapper.append(element("div", { class: "reason" }, element("p", {}, alert.explanation),
    element("p", { class: "caution" }, alert.time_basis === "capture_utc" ? "Ordering uses the capture clock. Cross-source timing supports investigation; it does not establish causality." : "Ordering uses the recorded Sysmon UTC clock. Unresolved local timestamps are excluded from correlation.")));
  wrapper.append(element("div", { class: "section-head" }, element("h2", {}, `${evidence.length} contributing events`), element("span", {}, `${alert.hosts.length} endpoint${alert.hosts.length > 1 ? "s" : ""} · ${clockLabel(alert.time_basis)}`)));
  const timeline = element("div", { class: "timeline" });
  for (const item of evidence) {
    const event = item.event;
    const fields = element("dl", { class: "event-fields" });
    const add = (label, value, command = false) => {
      if (!value) return;
      fields.append(element("dt", {}, label), element("dd", {}, element(command ? "pre" : "span", { class: command ? "command" : "mono" }, value)));
    };
    add("Provider", `${event.provider} · ${event.event_code}`);
    add("Process", event.image);
    add("Parent", event.parent_image);
    add("Command", event.command_line, true);
    add("Task", event.task_name);
    add("Account", event.account_name || event.user);
    add("Target", event.target_image);
    add("Access mask", event.granted_access);
    timeline.append(element("article", { class: "event" },
      element("div", { class: "event-header" }, element("strong", { class: "mono" }, event.host), element("time", {}, time(event.recorded_at))),
      fields,
      element("div", { class: "event-footer" }, element("code", {}, `event ${event.id} · source line ${event.line}`),
        element("button", { onclick: () => openRaw(item.raw, `${event.scenario}, source line ${event.line}. Retained captured fields; never executed.`) }, "View source event"))));
  }
  wrapper.append(timeline);
  return wrapper;
}

function labeledSelect(label, name, options, selected) {
  const select = element("select", { name, "aria-label": label }, options.map(value => element("option", { value }, value.replaceAll("_", " "))));
  select.value = selected;
  return element("label", {}, label, select);
}

function reviewView() {
  const { review, history, alert } = state.package;
  const form = element("form", { class: "review-form" });
  const rationale = element("textarea", { name: "rationale", required: "", minlength: "20", maxlength: "4000", placeholder: "Evidence, interpretation, uncertainty and next action…" });
  rationale.value = review.rationale;
  form.append(
    element("p", { class: "muted" }, "Record an analyst assessment with supporting evidence. This annotation does not change the source logs or corpus labels."),
    element("div", { class: "form-row" },
      labeledSelect("Case status", "status", ["open", "investigating", "escalated", "closed"], review.status),
      labeledSelect("Assessment", "disposition", ["unassessed", "suspicious", "benign", "false_positive"], review.disposition),
      element("label", {}, "Analyst label", element("input", { name: "analyst", value: review.analyst || "Portfolio analyst", required: "", maxlength: "80" }))),
    element("label", {}, "Evidence and handoff notes", rationale),
    element("div", { class: "metadata" }, element("span", {}, `Revision ${review.version}`), element("span", {}, "Every saved assessment creates a durable journal entry.")),
    element("button", { type: "submit", class: "primary" }, "Save assessment")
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
      toast("Assessment saved. The revision is recorded in the case journal.");
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  });
  const section = element("div", {}, form, element("div", { class: "section-head" }, element("h2", {}, "Case journal"), element("span", {}, `${history.length} saved revision${history.length === 1 ? "" : "s"}`)));
  if (!history.length) section.append(element("p", { class: "muted" }, "No assessment recorded."));
  for (const entry of [...history].reverse()) section.append(element("article", { class: "history" },
    element("div", { class: "metadata" }, tag(entry.status), element("span", {}, `${entry.analyst} · revision ${entry.version}`), element("time", {}, time(entry.updated_at))), element("p", {}, entry.rationale)));
  return section;
}

function huntView() {
  const result = element("div", { id: "hunt-results" });
  const host = element("select", { name: "host", "aria-label": "Endpoint filter" }, element("option", { value: "" }, "All endpoints"), state.summary.hosts.map(value => element("option", { value }, value)));
  const phrase = element("input", { name: "q", placeholder: "Process, account, task or event ID", maxlength: "200" });
  const form = element("form", { class: "search-form" }, element("label", {}, "Literal text search", phrase), element("label", {}, "Endpoint", host), element("button", { class: "primary" }, "Search events"));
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
        element("td", {}, element("button", { onclick: () => openRaw(row, "Normalized event fields. The source line and event ID link this record to the archive.") }, "Inspect"))));
      result.replaceChildren(element("p", { class: "muted" }, `${number.format(response.total)} matching events. Showing the first ${response.events.length} in recorded-time order (maximum ${response.limit}).`),
        element("div", { class: "table-wrap" }, element("table", { class: "search-table" }, element("thead", {}, element("tr", {}, ["Recorded time", "Endpoint", "Code", "Activity", "Evidence"].map(value => element("th", {}, value)))), body)));
    } catch (error) { toast(error.message, true); }
  });
  workspace.replaceChildren(element("section", { class: "page" }, element("h1", {}, "Event search"),
    element("p", {}, "Search all normalized source events, including events without a resolved timestamp. Search terms are literal text, not executable SQL."), form, result));
}

async function rulesView() {
  const rules = await api("/api/rules");
  if (state.view !== "rules") return;
  const list = element("div", { class: "rules-list" });
  for (const rule of rules) {
    const hits = state.summary.rule_hits[rule.id] || 0;
    list.append(element("article", { class: "rule-card" },
      element("header", {}, element("div", {}, element("span", { class: "eyebrow mono" }, `${rule.id} / v${rule.version}`), element("h2", {}, rule.title)), tag(hits ? `${hits} corpus alert${hits === 1 ? "" : "s"}` : "Fixture coverage only", hits ? "good" : "medium")),
      element("p", {}, rule.explanation),
      element("p", { class: "metadata" }, `${rule.kind} · ${rule.window_seconds}s window · ${rule.techniques.join(" · ")}`),
      element("details", {}, element("summary", {}, "Inspect rule definition"), element("pre", {}, JSON.stringify(rule, null, 2)))));
  }
  workspace.replaceChildren(element("section", { class: "page" }, element("h1", {}, "Detection rules"),
    element("p", {}, "Six versioned rules. Corpus hits show observed scenario coverage; they are not production precision or recall. The encoded-command rule has authored regression coverage but no matching start event in these captures."), list));
}

async function qualityView() {
  const quality = await api("/api/quality");
  if (state.view !== "quality") return;
  const summary = state.summary;
  const body = element("tbody", {}, summary.sources.map(source => element("tr", {},
    element("td", {}, source.scenario), element("td", {}, number.format(source.rows_seen)), element("td", {}, number.format(source.rows_inserted)), element("td", {}, source.duplicates), element("td", {}, source.quarantined))));
  const counts = [[summary.source_rows, "Source rows"], [summary.duplicate_events, "Exact duplicates"], [summary.unresolved_timestamps, "Unresolved timestamps"], [summary.quality_warnings.capture_sysmon_difference_over_5s || 0, "Clock differences >5s"]];
  workspace.replaceChildren(element("section", { class: "page" }, element("h1", {}, "Source quality"),
    element("p", {}, "Actual Windows telemetry from four OTRF research exercises. The archived files are retained byte for byte and verified before every replay."),
    element("div", { class: "quality-summary" }, counts.map(([value, label]) => element("div", {}, element("strong", {}, number.format(value)), element("span", {}, label)))),
    element("div", { class: "table-wrap" }, element("table", {}, element("thead", {}, element("tr", {}, ["Captured exercise", "Source rows", "Unique events", "Duplicates", "Quarantine"].map(value => element("th", {}, value)))), body)),
    element("div", { class: "note" }, element("h2", {}, "Clock policy"), element("p", {}, "Prefer capture timestamps with an explicit offset, then Sysmon UtcTime, then offset-bearing TimeCreated. Naive local times stay unresolved. Correlations require the same clock basis, source scenario, resolved entity and strictly increasing millisecond time."), element("p", { class: "muted" }, "The capture/Sysmon difference combines delivery delay, timestamp interpretation and clock differences. It is not a measured ingestion latency. Capture-clock ordering does not prove event causality.")),
    element("div", { class: "note" }, element("h2", {}, "Provenance and labels"), element("p", {}, quality.source.data_kind),
      element("p", {}, "Publisher revision: ", element("code", {}, quality.source.revision)),
      element("p", {}, "Licence: ", quality.source.licence, ". ", quality.source.licence_note),
      element("button", { onclick: () => download(quality.source, "source-manifest.json") }, "Export source manifest"))));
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
  workspace.replaceChildren(element("p", { class: "empty" }, "Could not load evidence: ", error.message));
});
