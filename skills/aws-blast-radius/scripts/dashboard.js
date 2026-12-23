"use strict";
// Everything from the AWS account is written with textContent (through el), never as HTML.
const D = JSON.parse(document.getElementById("data").textContent);
let pageSize = 25;
const redraws = [];

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "onclick" || key === "oninput" || key === "onchange") node[key] = value;
    else if (value !== false && value !== null && value !== undefined) node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
}
const soft = (...c) => el("p", { class: "soft" }, ...c);
const list = items => el("ul", null, items.map(i => el("li", null, i)));
const button = (text, onclick, props) => el("button", { type: "button", onclick, ...props }, text);
const plural = (n, one, many) => n + " " + (n === 1 ? one : many);

// Redrawing replaces the buttons, so put keyboard focus back where it was.
const focusIndex = host => [...host.querySelectorAll("button, summary")].indexOf(document.activeElement);
function focusAgain(host, index) {
  if (index >= 0) host.querySelectorAll("button, summary")[index]?.focus();
}

// A table with search, sort, pages and rows that open. spec.rows() gives the rows to show.
function table(spec) {
  const host = el("div");
  const body = el("div");
  const open = new Set();
  let page = 0, query = "", sort = null, down = false;
  function draw() {
    const focused = focusIndex(body);
    let rows = spec.rows();
    if (query) rows = rows.filter(r => spec.search(r).toLowerCase().includes(query));
    if (sort !== null) {
      const value = spec.columns[sort].sort;
      rows = [...rows].sort((a, b) => (value(a) > value(b) ? 1 : value(a) < value(b) ? -1 : 0) * (down ? -1 : 1));
    }
    const pages = Math.max(1, Math.ceil(rows.length / pageSize));
    page = Math.min(page, pages - 1);
    const head = el("tr", null, spec.columns.map((c, i) => el("th", { scope: "col" }, c.sort
      ? button(c.title + (sort === i ? (down ? " (high to low)" : " (low to high)") : ""), () => {
        down = sort === i && !down; sort = i; draw();
      })
      : c.title)));
    const lines = [];
    rows.slice(page * pageSize, (page + 1) * pageSize).forEach(row => {
      const key = spec.key ? spec.key(row) : row;
      const toggle = () => { open.has(key) ? open.delete(key) : open.add(key); draw(); };
      lines.push(el("tr", { class: spec.rowClass ? spec.rowClass(row) : null }, spec.columns.map((c, i) =>
        el("td", { "data-label": i ? c.title : null }, i === 0 && spec.detail
          ? button(c.cell(row), toggle,
            { class: "open", "aria-expanded": String(open.has(key)) })
          : c.cell(row)))));
      if (spec.detail && open.has(key)) {
        lines.push(el("tr", { class: "detail" }, el("td", { colspan: spec.columns.length }, spec.detail(row))));
      }
    });
    const pager = pages > 1 ? el("div", { class: "pager" },
      button("Previous", () => { page = Math.max(0, page - 1); draw(); }),
      "Page " + (page + 1) + " of " + pages + ", " + rows.length + " rows",
      button("Next", () => { page = Math.min(pages - 1, page + 1); draw(); })) : null;
    body.replaceChildren(rows.length
      ? el("table", null, el("thead", null, head), el("tbody", null, lines))
      : soft(spec.empty || "Nothing matches."), pager || "");
    focusAgain(body, focused);
  }
  if (spec.search) {
    host.append(el("div", { class: "controls" },
      el("input", { type: "search", placeholder: "Search", "aria-label": "Search this table",
        oninput: e => { query = e.target.value.toLowerCase(); page = 0; draw(); } })));
  }
  host.append(body);
  draw();
  redraws.push(draw);
  host.redraw = () => { page = 0; draw(); };
  return host;
}
const column = (title, cell, sort) => ({ title, cell, sort: sort === false ? null : sort || (r => String(cell(r))) });

// ------------------------------------------------------------- roles

const label = Object.fromEntries(D.kinds.map(k => [k.key, k.label]));
const kindsOf = r => D.kinds.filter(k => k.key in r.can || k.key in r.limited).map(k => k.key);
const words = r => [
  ...D.kinds.filter(k => k.key in r.can).map(k => label[k.key]),
  ...D.kinds.filter(k => k.key in r.limited).map(k => label[k.key] + " (may be limited)"),
].join(", ");
const usedBy = r => r.internet ? "Exposed server" : r.pod ? "Pod or EKS node"
  : r.used ? "Server or app" : "No server or pod seen";

const roleFilters = [
  ["all", "All", () => true],
  ["full", "Full control", r => "admin" in r.can],
  ["maybe", "May have full control", r => "admin" in r.limited],
  ["outside", "Outside account", r => "outside" in r.can || "outside" in r.limited],
  ["web", "Any web sign-in", r => "web" in r.can],
  ["internet", "Internet-facing", r => r.internet],
  ["pod", "Pod", r => r.pod],
  ["unused", "No server or pod seen", r => !r.used],
  ["shared", "Shared", r => "shared" in r.can],
].filter(([id, , test]) => id === "all" || D.roles.some(test));
let roleFilter = "all";

function nextStep(r) {
  const steps = [];
  if ("admin" in r.can) steps.push("Find what it really uses (guide step 2), then replace full control with only that (step 4).");
  if ("admin" in r.limited) steps.push("Check whether the limit really stops it from taking full control.");
  if ("web" in r.can) steps.push("Add a condition to its trust rules that names who may sign in.");
  if ("outside" in r.can || "outside" in r.limited) steps.push("Confirm you know the outside account and still need it.");
  if ("shared" in r.can) steps.push("Give each app its own role (guide step 5).");
  if (!steps.length) steps.push("Check what it really uses and remove the rest (guide step 2).");
  return steps;
}

function roleDetail(r) {
  const sentences = [...Object.values(r.can), ...Object.values(r.limited)];
  return el("div", null,
    el("h3", null, "What it can do"), list(sentences.map(s => "This role " + s + ".")),
    r.grants.length ? [el("h3", null, "Permissions behind it"), table({
      rows: () => r.grants,
      columns: [
        column("For", g => label[g.right] || g.right),
        column("Policy", g => g.policy || "no name"),
        column("Actions", g => g.actions.join(", ")),
        column("On", g => (g.except_listed ? "everything except " : "") + g.resources.join(", ")
          + (g.more_resources ? " and " + g.more_resources + " more" : "")
          + (g.conditions?.length ? " (condition: " + g.conditions.join("; ") + ")" : "")),
      ],
    })] : soft("The policy lines are not in this report."),
    el("h3", null, "Who can use it"),
    r.trusted_by.length ? list(r.trusted_by.map(t => t.who
      + (t.conditions.length ? ", with conditions: " + t.conditions.join("; ") : ", with no condition")))
      : soft("Not in this report."),
    r.trusted_by.some(t => t.conditions.length)
      ? soft("Conditions are shown as written. They were not tested, and a condition alone does not make a role safe.") : null,
    r.apps.length ? [el("h3", null, "Apps seen using it"), list(r.apps)] : null,
    r.servers.length ? [el("h3", null, "Exposed servers using it"),
      r.exposure ? el("p", null, r.exposure + ".") : null, list(r.servers)] : null,
    r.used || r.apps.length ? null : soft("No EC2 server or pod was seen using it. Lambda and ECS were not read, and last use was not checked."),
    r.notes.length ? [el("h3", null, "Limits of this check"), list(r.notes)] : null,
    el("h3", null, "Next step"), list(nextStep(r)));
}

// Roles that read the same are shown as one row that opens.
function groups(rows) {
  const found = new Map();
  rows.forEach(r => {
    const key = [Object.keys(r.can).sort(), Object.keys(r.limited).sort(), usedBy(r)].join("|");
    if (!found.has(key)) found.set(key, []);
    found.get(key).push(r);
  });
  return [...found.entries()].map(([key, roles]) => ({ key, roles }));
}

function groupTitle(g) {
  if (g.roles.length === 1) return g.roles[0].name;
  const r = g.roles[0];
  const main = D.kinds.find(k => k.key in r.can);
  const what = main ? main.these
    : "admin" in r.limited ? "may be able to take full control" : "have access that may be limited";
  return g.roles.length + " roles " + what;
}

function roleColumns(name) {
  return [
    column("Role", name, r => (r.name || "").toLowerCase()),
    column("What it can do", words),
    column("Used by", usedBy),
  ];
}

function rolesPanel() {
  const chips = el("div", { class: "chips", role: "group", "aria-label": "Filter roles" });
  const shown = () => D.roles.filter(roleFilters.find(f => f[0] === roleFilter)[2]);
  const view = table({
    rows: () => groups(shown()),
    key: g => g.key,
    search: g => g.roles.map(r => r.name + " " + words(r) + " " + r.apps.join(" ")).join(" "),
    empty: D.roles.length ? "Nothing matches." : "No role was flagged. This does not mean there is no risk.",
    rowClass: g => g.roles.length === 1 ? "role-row" : "group-row",
    columns: [
      column("Role or group of roles", groupTitle, g => g.roles.length),
      column("What it can do", g => words(g.roles[0])),
      column("Used by", g => usedBy(g.roles[0])),
    ],
    detail: g => g.roles.length === 1 ? roleDetail(g.roles[0]) : table({
      rows: () => g.roles,
      key: r => r.name,
      search: r => r.name + " " + r.apps.join(" "),
      rowClass: () => "role-row",
      columns: roleColumns(r => r.name),
      detail: roleDetail,
    }),
  });
  function drawChips() {
    const focused = focusIndex(chips);
    chips.replaceChildren(...roleFilters.map(([id, text, test]) => button(
      text + " (" + D.roles.filter(test).length + ")",
      () => { setRoleFilter(id); }, { "aria-pressed": String(roleFilter === id) })));
    focusAgain(chips, focused);
  }
  setRoleFilter = id => {
    roleFilter = roleFilters.some(f => f[0] === id) ? id : "all";
    drawChips();
    view.redraw();
  };
  drawChips();
  return el("div", null,
    D.roles_read === "all" ? null : el("p", { class: "mark" }, "Not every role or policy could be read. This list is not complete."),
    chips, view);
}
let setRoleFilter = () => {};

// ------------------------------------------------------------- workloads

function workloadsPanel() {
  const roleOf = w => D.roles.find(r => r.name === w.role);
  const canDo = w => !w.role ? "Not known" : roleOf(w) ? words(roleOf(w)) : "Nothing flagged";
  return el("div", null,
    soft("Apps, their roles and whether they can be reached. The pods behind a service are not known without "
      + "Kubernetes access. Lambda and ECS were not read."),
    D.seen_days ? soft("The \"Seen\" column comes from CloudTrail for the last " + D.seen_days + " days only: "
      + "service accounts taking a role, and images that running servers pulled. Empty does not mean unused. "
      + "How far back each search reached:") : null,
    D.seen_window.length ? list(D.seen_window) : null,
    table({
      rows: () => D.workloads,
      search: w => [w.app, w.type, w.role, w.exposed, canDo(w), w.seen, ...(w.images || [])].join(" "),
      empty: "No app was seen: no EC2 server, service account role or public load balancer.",
      rowClass: () => "workload-row",
      columns: [
        column("App", w => w.app),
        column("Type", w => w.type),
        column("Role", w => w.role || "Not known"),
        column("What it can do", canDo),
        column("Exposed", w => w.exposed),
        column("Seen", w => w.seen || ""),
      ],
      detail: w => {
        const role = roleOf(w);
        return el("div", null,
          w.images?.length ? [el("h3", null, "Images pulled"), list(w.images)] : null,
          role ? roleDetail(role) : soft(w.role
            ? "No risk pattern was flagged for the role " + w.role + ". This does not mean it is safe."
            : "Which role serves this is not known without Kubernetes access."));
      },
    }));
}

// ------------------------------------------------------------- other panels

const SHOWN = 8;
function events(found) {
  if (!found.length) return "none seen";
  const lines = found.map(f => f.event + " x" + f.n + (f.targets.length ? " (" + f.targets.join(", ") + ")" : ""));
  return el("div", { class: "events" }, list(lines.slice(0, SHOWN)), lines.length > SHOWN
    ? el("details", null, el("summary", null, (lines.length - SHOWN) + " more"), list(lines.slice(SHOWN))) : null);
}

function signsPanel() {
  if (!D.signs.length) return soft("No sign of a break-in was seen. A break-in can happen without one. See Not checked.");
  return el("div", null,
    el("div", { class: "box alarm" },
      el("p", { class: "mark" }, "! These may be a break-in. They can also come from your own team, so check each one."),
      list(D.signs.map(s => s.text))),
    D.identities.map(i => el("section", { class: "box" },
      el("h3", null, i.who),
      soft("Management events from " + i.from + " to " + i.to + "."),
      el("h3", null, "Access keys"),
      i.keys.length ? list(i.keys.map(k => "Key ending " + k.end + ": " + k.state))
        : soft(i.key_note || "No key to show for this identity."),
      el("h3", null, "Source addresses"), soft(i.sources.join(", ") || "none seen"),
      el("h3", null, "Day by day"),
      table({
        rows: () => i.days,
        empty: "No events were seen for this identity.",
        columns: [column("Day", d => el("span", { class: "nowrap" }, d.day), d => d.day),
          column("Worked", d => events(d.worked), false),
          column("Refused or failed", d => events(d.refused), false)],
      }),
      el("h3", null, "What to do next"), list(i.next))));
}

function peoplePanel() {
  if (D.people === null) return soft("People were not checked, or this report does not have them.");
  return el("div", null,
    soft("IAM users only. People who sign in through another system use roles; see Roles."),
    table({
      rows: () => D.people,
      search: p => p.user + " " + p.groups.join(" "),
      empty: "No IAM user was seen that can take full control.",
      columns: [
        column("Person", p => p.user),
        column("Gets it through", p => [p.own_policy ? "their own policies" : "", ...p.groups.map(g => "group " + g)]
          .filter(Boolean).join(" and ")),
        column("Policy", p => p.policies.join(", ")),
        column("Action", p => p.how.join(", ")),
        column("How sure", p => p.limited ? "May be limited by " + p.reasons.join(" and ") : "Their policies allow it"),
      ],
    }));
}

function keysPanel() {
  if (D.keys === null) return soft("Access keys were not checked: IAM users could not be read.");
  return table({
    rows: () => D.keys,
    search: k => k.user,
    empty: "No active key older than 90 days was seen.",
    columns: [
      column("Person", k => k.user),
      column("Key ending", k => k.key_ends),
      column("Age in days", k => k.age_days, k => k.age_days),
      column("Console password", k => k.console_password === null ? "not checked" : k.console_password ? "yes" : "no"),
    ],
  });
}

function guardPanel() {
  const state = e => e.status === "on" ? "On" : e.status === "off" ? "Off" : "Not checked";
  return el("div", null,
    el("h3", null, "GuardDuty (AWS threat detection) by region"),
    el("div", { class: "grid" }, D.guardduty.map(e => el("div", { class: e.status === "on" ? "cell" : "cell off" },
      el("strong", null, e.region),
      el("div", null, state(e)),
      e.status === "on" ? el("div", { class: "soft" }, e.findings_checked === false
        ? "findings not read" : plural(e.findings.length, "open finding", "open findings")) : null))),
    D.guardduty.some(e => e.findings.length) ? [el("h3", null, "Open findings"), table({
      rows: () => D.guardduty.flatMap(e => e.findings.map(f => ({ ...f, region: e.region }))),
      search: f => f.type + " " + f.resource + " " + f.region,
      columns: [column("Severity", f => f.severity, f => f.severity), column("Finding", f => f.type),
        column("Resource", f => f.resource), column("Region", f => f.region)],
    })] : null,
    el("h3", null, "CloudTrail logging"),
    D.trails.length ? list(D.trails.map(t => t.name + ": "
      + (t.logging === null ? "status not checked" : t.logging ? "recording" : "NOT recording")))
      : soft("No trail was seen. See Not checked."));
}

// The account is named at the top of the page, so names drop that part of the address.
const short = who => who.replace(/^arn:aws:(iam|sts)::\d{12}:/, "");
const kept = text => el("span", { class: "nowrap" }, text);

function changesPanel() {
  let person = "", event = "";
  const pick = (text, field, set) => el("select", { "aria-label": text, onchange: e => { set(e.target.value); view.redraw(); } },
    el("option", { value: "" }, text),
    [...new Set(D.changes.map(c => c[field]))].sort().map(v => el("option", { value: v }, short(v))));
  const view = table({
    rows: () => D.changes.filter(c => (!person || c.who === person) && (!event || c.event === event)),
    search: c => c.who + " " + c.event + " " + c.targets.join(" ") + " " + c.from.join(" "),
    empty: "No matching changes were seen in the searches that ran.",
    columns: [
      column("Person or role", c => short(c.who), c => short(c.who)),
      column("Event", c => kept(c.event), c => c.event),
      column("Result", c => c.worked ? kept("Worked") : "Refused or failed", c => c.worked),
      column("Times", c => c.n, c => c.n),
      column("First", c => kept(c.first), c => c.first),
      column("Last", c => kept(c.last), c => c.last),
      column("On", c => c.targets.join(", ")),
      column("From", c => c.from.join(", ")),
    ],
  });
  return el("div", null,
    soft("Account changes and Bedrock (AWS AI model) calls from the last 90 days."),
    el("div", { class: "controls" }, pick("Every person and role", "who", v => { person = v; }),
      pick("Every event", "event", v => { event = v; })),
    view);
}

function statePanel() {
  const s = D.state;
  if (!s.bucket) return soft("Not checked: " + (s.why || "no bucket was named") + ". Run again with --state-bucket NAME.");
  const rows = [
    ...(s.roles || []).map(r => ({ who: r.role, type: r.app ? "Role used by a server or pod" : "Role",
      sure: r.conditional ? "May be limited by " + ((r.limited || []).join(" and ") || "a condition") : "Yes" })),
    ...(s.users || []).map(u => ({ who: u, type: "Person", sure: "Yes" })),
    ...(s.limited_users || []).map(u => ({ who: u, type: "Person", sure: "May be limited" })),
  ];
  return el("div", null,
    el("p", null, "Who can read " + s.bucket + ", the Terraform state bucket."),
    s.status === "not checked" ? soft("Roles and people were not checked: " + s.why) : table({
      rows: () => rows,
      search: r => r.who,
      empty: "No role or person was seen with read access in their own policies.",
      columns: [column("Who", r => r.who), column("Type", r => r.type), column("Can read", r => r.sure)],
    }),
    el("h3", null, "Bucket policy"),
    s.bucket_policy === null ? soft("Not checked.") : s.bucket_policy.length
      ? list(s.bucket_policy.map(p => p.principal + (p.conditional ? " (with conditions)" : "")))
      : soft("No read access was seen in the bucket policy."));
}

function serversPanel() {
  return table({
    rows: () => D.servers,
    search: i => i.name + " " + i.id + " " + i.region + " " + i.cluster,
    empty: "No running EC2 server was seen in the regions that could be read.",
    columns: [
      column("Server", i => i.name || i.id),
      column("Region", i => i.region),
      column("Exposed", i => [i.public_ip ? "has a public IP" : "",
        i.balancers?.length ? "reachable through a public load balancer (" + i.balancers.join(", ") + ")" : ""]
        .filter(Boolean).join(" and ") || "not seen"),
      column("Metadata service (hands the server its role)", i => !i.metadata_on ? "off"
        : "IMDSv2 " + i.tokens + ", hop limit " + i.hops),
      column("EKS cluster", i => i.cluster || "none"),
    ],
  });
}

function missedPanel() {
  return el("div", null,
    table({
      rows: () => D.missed,
      search: m => m.what + " " + m.why,
      empty: "Every read that was tried worked. The limits below still apply.",
      columns: [column("What", m => m.what), column("Why", m => m.why), column("Region", m => m.regions.join(", "))],
    }),
    D.others.length ? [el("h3", null, "Other accounts, not checked"), table({
      rows: () => D.others,
      search: a => a.name + " " + a.id,
      columns: [column("Account", a => a.name), column("ID", a => a.id)],
    })] : null,
    el("h3", null, "This check never covers"), list(D.limits));
}

// ------------------------------------------------------------- page

const panels = [
  ["signs", "Break-in signs", signsPanel],
  ["roles", "Roles", rolesPanel],
  ["workloads", "Workloads", workloadsPanel],
  ["people", "People", peoplePanel],
  ["keys", "Access keys", keysPanel],
  ["guardduty", "GuardDuty and logging", guardPanel],
  ["changes", "Changes", changesPanel],
  ["state", "State bucket", statePanel],
  ["servers", "Servers", serversPanel],
  ["missed", "Not checked", missedPanel],
];
const tabs = el("div", { class: "tabs", role: "tablist" });
const sections = {};

function show(id, filter, jump) {
  for (const [key] of panels) sections[key].hidden = key !== id;
  for (const tab of tabs.children) tab.setAttribute("aria-selected", String(tab.dataset.tab === id));
  if (id === "roles") setRoleFilter(filter || "all");
  if (jump) { tabs.scrollIntoView(); sections[id].focus({ preventScroll: true }); }
}

function start() {
  for (const [id, name, make] of panels) {
    tabs.append(button(name, () => show(id), { role: "tab", "data-tab": id, "aria-controls": id }));
    sections[id] = el("section", { class: "panel", id, tabindex: "-1", role: "tabpanel", "aria-label": name },
      el("h2", null, name), make());
  }
  const tiles = el("div", { class: "tiles" }, D.tiles.map(t => button([
    el("span", { class: "n" }, String(t.n)),
    el("span", { class: "label" }, (t.alarm ? "! " : "") + t.label),
    el("span", { class: "note" }, t.note),
  ], () => show(t.tab, t.filter, true), { class: t.alarm ? "tile alarm" : "tile", "data-tile": t.id })));
  const top = D.top.length ? el("ol", { class: "top" }, D.top.map((t, n) => el("li", null,
    el("span", { class: "rank" }, String(n + 1)),
    el("div", null, el("div", { class: "title", title: t.title }, t.title),
      el("div", { class: "soft" }, t.why + ". Guide: " + t.step + ".")),
    el("div", { class: "go" },
      t.count ? el("span", { class: "soft" }, t.count + " affected") : null,
      t.tab ? button("See them", () => show(t.tab, t.filter, true)) : null))))
    : soft("Nothing in the checks that ran made this list. Read what was not checked.");
  document.getElementById("app").replaceChildren(el("main", null,
    soft("Account " + D.account + ", checked " + D.time + " in " + plural(D.regions.length, "region", "regions")
      + ". This page lists weak spots. Keep it private."),
    el("h1", { class: D.signs.length ? "mark" : null }, D.verdict),
    D.age === null ? null : soft("The newest sign was " + plural(Math.max(D.age, 0), "day", "days") + " old at the time of this check."),
    D.scope.length ? el("div", { class: "box scope" }, D.scope.map(line => el("p", null, line))) : null,
    tiles,
    el("h2", null, "Fix these first"),
    top,
    tabs,
    panels.map(([id]) => sections[id]),
    el("p", { class: "soft" }, "Checked as " + D.identity + ". Regions: " + D.regions.join(", ") + ". ",
      "Not finding something does not mean it is not there. ",
      el("a", { href: D.guide, rel: "noreferrer" }, "Read the guide"), ".")));
  show(D.signs.length ? "signs" : "roles");
}

window.addEventListener("beforeprint", () => { pageSize = Infinity; redraws.forEach(d => d()); });
window.addEventListener("afterprint", () => { pageSize = 25; redraws.forEach(d => d()); });
start();
