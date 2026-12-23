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
  if ("admin" in r.can) steps.push("Find what it really uses, then replace full control with only that.");
  if ("admin" in r.limited) steps.push("Check whether the limit really stops it from taking full control.");
  if ("web" in r.can) steps.push("Add a condition to its trust rules that names who may sign in.");
  if ("outside" in r.can || "outside" in r.limited) steps.push("Confirm you know the outside account and still need it.");
  if ("shared" in r.can) steps.push("Give each app its own role.");
  if (!steps.length) steps.push("Check what it really uses and remove the rest.");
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

// ------------------------------------------------------------- activity and state

const SHOWN = 8;
function events(found) {
  if (!found.length) return "none seen";
  const lines = found.map(f => f.event + " x" + f.n + (f.targets.length ? " (" + f.targets.join(", ") + ")" : ""));
  return el("div", { class: "events" }, list(lines.slice(0, SHOWN)), lines.length > SHOWN
    ? el("details", null, el("summary", null, (lines.length - SHOWN) + " more"), list(lines.slice(SHOWN))) : null);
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

// ------------------------------------------------------------- tables used by the lists and tabs

const roleColumns = () => [
  column("Role", r => r.name, r => (r.name || "").toLowerCase()),
  column("What it can do", words),
  column("Used by", usedBy),
];
// Only the list under an action marks its rows "listed".
const roleTable = (rows, more) => table({
  rows, key: r => r.name, rowClass: () => "role-row", columns: roleColumns(), detail: roleDetail, ...more,
});

const reach = i => [i.public_ip ? "has a public IP" : "",
  i.balancers?.length ? "public load balancer (" + i.balancers.join(", ") + ")" : ""]
  .filter(Boolean).join(" and ") || "not seen";
const roleOf = name => D.roles.find(r => r.name === name);
const canDo = role => !role ? "Not known" : roleOf(role) ? words(roleOf(role)) : "Nothing flagged";

const serverTable = (rows, mark) => table({
  rows: () => rows,
  rowClass: () => mark,
  columns: [
    column("Server", i => i.name || i.id),
    column("ID", i => kept(i.id), i => i.id),
    column("Region", i => i.region),
    column("Reached from the internet", reach),
    column("Role", i => i.role || "none seen"),
    column("Metadata service", i => !i.metadata_on ? "off" : "IMDSv2 " + i.tokens + ", hop limit " + i.hops),
  ],
});

const peopleTable = mark => table({
  rows: () => D.people,
  search: p => p.user + " " + p.groups.join(" "),
  empty: "No IAM user was seen that can take full control.",
  rowClass: () => mark,
  columns: [
    column("Person", p => p.user),
    column("Gets it through", p => [p.own_policy ? "their own policies" : "", ...p.groups.map(g => "group " + g)]
      .filter(Boolean).join(" and ")),
    column("Policy", p => p.policies.join(", ")),
    column("Action", p => p.how.join(", ")),
    column("How sure", p => p.limited ? "May be limited by " + p.reasons.join(" and ") : "Their policies allow it"),
  ],
});

const keyTable = mark => table({
  rows: () => D.keys,
  search: k => k.user,
  empty: "No active key older than 90 days was seen.",
  rowClass: () => mark,
  columns: [
    column("Person", k => k.user),
    column("Key ending", k => k.key_ends),
    column("Age in days", k => k.age_days, k => k.age_days),
    column("Console password", k => k.console_password === null ? "not checked" : k.console_password ? "yes" : "no"),
  ],
});

// The rows behind one action. A new table each time, so no earlier search or filter is left in it.
function actionList(a) {
  const wanted = new Set(a.rows);
  if (a.kind === "roles") return roleTable(() => a.rows.map(roleOf), { rowClass: () => "listed role-row" });
  if (a.kind === "servers") return serverTable(D.servers.filter(i => wanted.has(i.id)), "listed");
  if (a.kind === "people") return peopleTable("listed");
  if (a.kind === "keys") return keyTable("listed");
  if (a.kind === "regions") return table({
    rows: () => D.guardduty.filter(e => wanted.has(e.region)),
    rowClass: () => "listed",
    columns: [column("Region", e => e.region), column("GuardDuty", e => e.status === "on" ? "On" : "Off"),
      column("Open findings", e => e.status === "on" ? String(e.findings.length) : "none read")],
  });
  return table({ rows: () => a.rows, rowClass: () => "listed", columns: [column("Name", n => n)] });
}

// ------------------------------------------------------------- who has access

function rolesView() {
  let chosen = "all";
  const chips = el("div", { class: "chips", role: "group", "aria-label": "Filter roles" });
  const view = roleTable(() => D.roles.filter(roleFilters.find(f => f[0] === chosen)[2]), {
    search: r => r.name + " " + words(r) + " " + r.apps.join(" "),
    empty: D.roles.length ? "Nothing matches." : "No role was flagged. This does not mean there is no risk.",
  });
  function drawChips() {
    const focused = focusIndex(chips);
    chips.replaceChildren(...roleFilters.map(([id, text, test]) => button(text + " (" + D.roles.filter(test).length + ")",
      () => { chosen = id; drawChips(); view.redraw(); }, { "aria-pressed": String(chosen === id) })));
    focusAgain(chips, focused);
  }
  drawChips();
  return el("div", null, chips, view);
}

const whoViews = [
  ["roles", "Roles", rolesView],
  ["people", "People", () => D.people === null ? soft("People were not checked.")
    : el("div", null, soft("IAM users only. People who sign in through another system use roles."), peopleTable())],
  ["keys", "Access keys", () => D.keys === null ? soft("Access keys were not checked: IAM users could not be read.")
    : el("div", null, soft("Active keys older than 90 days."), keyTable())],
];
const whoParts = {};

function whoPanel() {
  const chips = el("div", { class: "chips switch", role: "group", "aria-label": "Show" }, whoViews.map(([id, text]) =>
    button(text, () => go("#who=" + id), { "data-who": id })));
  for (const [id, , make] of whoViews) whoParts[id] = el("div", null, make());
  return el("div", null, chips, whoViews.map(([id]) => whoParts[id]));
}

// ------------------------------------------------------------- what is reachable

function reachPanel() {
  const groups = new Map();
  D.servers.forEach(i => {
    const key = JSON.stringify([i.cluster || i.group || i.name || i.id, i.region, i.role || ""]);
    if (!groups.has(key)) groups.set(key, { app: i.cluster || i.group || i.name || i.id, region: i.region,
      cluster: i.cluster, role: i.role || "", servers: [] });
    groups.get(key).servers.push(i);
  });
  const open = g => g.servers.filter(i => i.public_ip || i.balancers?.length).length;
  const rows = [...groups.values()].sort((a, b) => open(b) - open(a));
  const serverRows = w => (w.type === "EKS nodes" || w.type === "EC2 servers") && w.exposed !== "No running server seen";
  const apps = D.workloads.filter(w => !serverRows(w))
    .sort((a, b) => (a.exposed === "Not known") - (b.exposed === "Not known"));
  return el("div", null,
    el("h3", null, "Server groups"),
    table({
      rows: () => rows,
      search: g => g.app + " " + g.role + " " + g.servers.map(i => i.id + " " + i.name).join(" "),
      empty: "No running EC2 server was seen in the regions that could be read.",
      columns: [
        column("Server group", g => g.app + (g.cluster ? " (EKS nodes)" : "")),
        column("Servers", g => g.servers.length, g => g.servers.length),
        column("Reachable from the internet", g => open(g) + " of " + g.servers.length, open),
        column("Role", g => g.role || "none seen"),
        column("What it can do", g => canDo(g.role)),
      ],
      detail: g => {
        const images = D.workloads.filter(w => serverRows(w) && w.app === g.app && w.role === g.role)
          .flatMap(w => w.images || []);
        return el("div", null, serverTable(g.servers),
          images.length ? [el("h3", null, "Images pulled"), list(images)] : null,
          roleOf(g.role) ? roleDetail(roleOf(g.role)) : null);
      },
    }),
    el("h3", null, "Apps and the roles they use"),
    soft("The pods behind a service are not known without Kubernetes access. Lambda and ECS were not read."),
    D.seen_days ? soft("The \"Seen\" column comes from CloudTrail for the last " + D.seen_days + " days only. "
      + "Empty does not mean unused. How far back each search reached:") : null,
    D.seen_window.length ? list(D.seen_window) : null,
    table({
      rows: () => apps,
      search: w => [w.app, w.type, w.role, w.exposed, canDo(w.role), w.seen].join(" "),
      empty: "No app was seen: no service account role or public load balancer.",
      rowClass: () => "workload-row",
      columns: [
        column("App", w => w.app),
        column("Type", w => w.type),
        column("Role", w => w.role || "Not known"),
        column("What it can do", w => canDo(w.role)),
        column("Exposed", w => w.exposed),
        column("Seen", w => w.seen || ""),
      ],
      detail: w => el("div", null, roleOf(w.role) ? roleDetail(roleOf(w.role)) : soft(w.role
        ? "No risk pattern was flagged for the role " + w.role + ". This does not mean it is safe."
        : "Which role serves this is not known without Kubernetes access.")),
    }));
}

// ------------------------------------------------------------- activity

function activityPanel() {
  const changed = el("div", null, el("h3", null, "Account changes"), changesPanel());
  if (!D.signs.length) {
    return el("div", null, soft("No sign of a break-in was seen. A break-in can happen without one."), changed);
  }
  return el("div", null,
    el("h3", null, "Break-in evidence"),
    el("div", { class: D.breakin.state === "red" ? "box alarm" : "box" },
      soft("These can also come from your own team, so check each one."), list(D.signs.map(s => s.text))),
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
      el("h3", null, "What to do next"), list(i.next))),
    el("details", null, el("summary", null, "Account changes (" + D.changes.length + ")"), changesPanel()));
}

// ------------------------------------------------------------- coverage

function threatPanel() {
  if (!D.guardduty.length) return soft("GuardDuty was not checked.");
  const names = status => D.guardduty.filter(e => e.status === status).map(e => e.region);
  const line = (status, text) => names(status).length
    ? el("p", null, text + " in " + plural(names(status).length, "region", "regions") + ": " + names(status).join(", "))
    : null;
  const found = D.guardduty.flatMap(e => e.findings.map(f => ({ ...f, region: e.region })));
  const unread = D.guardduty.filter(e => e.findings_checked === false).map(e => e.region);
  return el("div", null,
    line("on", "On"), line("off", "Off"), line("not checked", "Not checked"),
    unread.length ? el("p", null, "Findings could not be read in: " + unread.join(", ")) : null,
    found.length ? table({
      rows: () => found,
      search: f => f.type + " " + f.resource + " " + f.region,
      columns: [column("Severity", f => f.severity, f => f.severity), column("Finding", f => f.type),
        column("Resource", f => f.resource), column("Region", f => f.region)],
    }) : soft("No open finding was read."));
}

const notChecked = el("h3", { tabindex: "-1" }, "Not checked");

function coveragePanel() {
  return el("div", null,
    el("h3", null, "Threat detection (GuardDuty)"), threatPanel(),
    el("h3", null, "Logging (CloudTrail)"),
    D.trails.length ? list(D.trails.map(t => t.name + ": "
      + (t.logging === null ? "status not checked" : t.logging ? "recording" : "NOT recording")))
      : soft("No trail was seen."),
    el("h3", null, "Terraform state bucket"), statePanel(),
    notChecked,
    table({
      rows: () => D.missed,
      search: m => m.what + " " + m.why,
      empty: "Every read that was tried in the regions that are switched on worked. The limits below still apply.",
      columns: [column("What", m => m.what), column("Why", m => m.why), column("Region", m => m.regions.join(", "))],
    }),
    D.switched_off.length ? soft(plural(D.switched_off.length, "region is", "regions are")
      + " switched off for this account and not checked.") : null,
    D.scope.map(line => el("p", null, line)),
    D.others.length ? [el("h3", null, "Other accounts, not checked"), table({
      rows: () => D.others,
      search: a => a.name + " " + a.id,
      columns: [column("Account", a => a.name), column("ID", a => a.id)],
    })] : null,
    el("details", null, el("summary", null, "What this check never covers"), list(D.limits)));
}

// ------------------------------------------------------------- page

const panels = [
  ["who", "Who has access", whoPanel],
  ["reach", "What is reachable", reachPanel],
  ["activity", "Activity", activityPanel],
  ["coverage", "Coverage", coveragePanel],
];
const tabs = el("div", { class: "tabs", role: "tablist" });
const sections = {};
const drawers = {};
let shownTab = "who";

// Every view has an address (#fix=full, #who=people), so Back works and a view can be linked.
function route() {
  const [name, value] = location.hash.slice(1).split("=");
  // Changing tabs leaves an open list as it is, so the page does not jump.
  const lists = !name || name === "fix" || name === "how" ? Object.entries(drawers) : [];
  for (const [id, d] of lists) {
    const mode = value === id && (name === "fix" || name === "how") ? name : "";
    if (d.mode !== mode) {
      d.mode = mode;
      d.body.replaceChildren(...(mode === "fix" ? [actionList(d.action)]
        : mode === "how" ? [el("ol", { class: "how" }, d.action.how.map(s => el("li", null, s)))] : []));
      d.body.hidden = !mode;
    }
    for (const [key, b] of Object.entries(d.buttons)) b.setAttribute("aria-expanded", String(mode === key));
  }
  const tab = name === "missed" ? "coverage" : panels.some(p => p[0] === name) ? name : null;
  if (tab) shownTab = tab;
  for (const [key] of panels) sections[key].hidden = key !== shownTab;
  for (const t of tabs.children) {
    t.setAttribute("aria-selected", String(t.dataset.tab === shownTab));
    t.setAttribute("tabindex", t.dataset.tab === shownTab ? "0" : "-1");
  }
  const who = name === "who" && whoParts[value] ? value : shownWho;
  shownWho = who;
  for (const [id] of whoViews) whoParts[id].hidden = id !== who;
  for (const b of document.querySelectorAll("[data-who]")) b.setAttribute("aria-pressed", String(b.dataset.who === who));
}
let shownWho = "roles";

function go(hash, jump) {
  history.pushState(null, "", hash || "#");
  route();
  if (jump === "tab") { tabs.scrollIntoView(); sections[shownTab].focus({ preventScroll: true }); }
  if (jump === "missed") { notChecked.scrollIntoView(); notChecked.focus({ preventScroll: true }); }
}

// One action or the break-in line: buttons, and the place under them that they fill.
function drawer(id, action, wanted) {
  const body = el("div", { class: "drawer" });
  body.hidden = true;
  const d = drawers[id] = { action, body, mode: "", buttons: {} };
  for (const [mode, text] of wanted) {
    d.buttons[mode] = button(text, () => go(d.mode === mode ? "#" : "#" + mode + "=" + id), { "aria-expanded": "false" });
  }
  return d;
}

function breakinBox() {
  const b = D.breakin;
  if (b.state === "none") return el("p", { class: "soft" }, b.text);
  const d = drawer("breakin", b, [["how", "How to respond"]]);
  return el("div", { class: "breakin " + b.state },
    el("p", null, b.state === "red" ? "! " + b.text : b.text),
    el("div", { class: "go" }, button("Evidence", () => go("#activity", "tab")), d.buttons.how),
    d.body);
}

function actionRows() {
  if (!D.actions.length) return soft("Nothing in the checks that ran made this list. Read what was not checked.");
  return el("ol", { class: "actions" }, D.actions.map((a, n) => {
    const d = drawer(a.id, a, [["fix", "See them (" + a.count + ")"], ["how", "How to fix"]]);
    return el("li", { "data-action": a.id, "data-count": a.count },
      el("span", { class: "rank" }, String(n + 1)),
      el("strong", null, a.title),
      el("span", { class: "why" }, a.why),
      el("span", { class: "go" }, d.buttons.fix, d.buttons.how),
      d.body);
  }));
}

function arrows(e) {
  const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
  if (!step) return;
  const all = [...tabs.children];
  const next = all[(all.findIndex(t => t.dataset.tab === shownTab) + step + all.length) % all.length];
  e.preventDefault();
  go("#" + next.dataset.tab);
  next.focus();
}

function start() {
  for (const [id, name, make] of panels) {
    tabs.append(button(name, () => go("#" + id), { role: "tab", "data-tab": id, "aria-controls": id }));
    sections[id] = el("section", { class: "panel", id: "panel-" + id, tabindex: "-1", role: "tabpanel",
      "aria-label": name }, make());
    tabs.lastChild.setAttribute("aria-controls", "panel-" + id);
  }
  tabs.addEventListener("keydown", arrows);
  document.getElementById("app").replaceChildren(el("main", null,
    el("header", null,
      el("h1", null, "AWS check, account " + D.account + ", " + plural(D.regions.length, "region", "regions")
        + ", " + D.time.slice(0, 10)),
      button("What was not checked", () => go("#missed", "missed"))),
    el("p", { class: "soft" }, D.scope.join(" "), " This page lists weak spots. Keep it private."),
    D.gaps.map(g => el("p", { class: "mark" }, g)),
    breakinBox(),
    el("h2", null, "Fix first"),
    actionRows(),
    tabs,
    el("div", { class: "panels" }, panels.map(([id]) => sections[id])),
    el("p", { class: "soft" }, "Checked as " + D.identity + " at " + D.time + ". Regions: " + D.regions.join(", ") + ". ",
      "Not finding something does not mean it is not there. ",
      el("a", { href: D.guide, rel: "noreferrer" }, "Read the guide"), ".")));
  route();
  document.querySelector("button[aria-expanded=true]")?.closest("li")?.scrollIntoView();
}

window.addEventListener("popstate", route);
window.addEventListener("hashchange", route);
window.addEventListener("beforeprint", () => { pageSize = Infinity; redraws.forEach(d => d()); });
window.addEventListener("afterprint", () => { pageSize = 25; redraws.forEach(d => d()); });
start();
