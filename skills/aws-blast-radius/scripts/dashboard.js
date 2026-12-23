"use strict";
// Everything from the AWS account is written with textContent (through el), never as HTML.
const D = JSON.parse(document.getElementById("data").textContent);
// Rows that fit on one screen, so a tab is paged instead of scrolled.
const fit = () => innerWidth <= 620 ? 3 : Math.max(5, Math.floor((innerHeight - 460) / 52));
let pageSize = fit();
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

// A table with search, sort and pages. An opened row takes the whole table, so nothing scrolls far.
function table(spec) {
  const host = el("div");
  const body = el("div");
  let open = null, page = 0, query = "", sort = null, down = false;
  function draw() {
    const focused = focusIndex(body);
    let rows = spec.rows();
    if (query) rows = rows.filter(r => spec.search(r).toLowerCase().includes(query));
    if (sort !== null) {
      const value = spec.columns[sort].sort;
      rows = [...rows].sort((a, b) => (value(a) > value(b) ? 1 : value(a) < value(b) ? -1 : 0) * (down ? -1 : 1));
    }
    const key = row => spec.key ? spec.key(row) : row;
    // spec.share shrinks the page for tables whose rows are tall.
    const size = spec.share ? Math.max(3, Math.floor(pageSize * spec.share)) : pageSize;
    const opened = spec.detail && pageSize !== Infinity ? rows.find(r => key(r) === open) : undefined;
    const pages = Math.max(1, Math.ceil(rows.length / size));
    page = Math.min(page, pages - 1);
    const head = el("tr", null, spec.columns.map((c, i) => el("th", { scope: "col" }, c.sort
      ? button(c.title + (sort === i ? (down ? " (high to low)" : " (low to high)") : ""), () => {
        down = sort === i && !down; sort = i; draw();
      })
      : c.title)));
    const lines = [];
    (opened === undefined ? rows.slice(page * size, (page + 1) * size) : [opened]).forEach(row => {
      const toggle = () => { open = open === key(row) ? null : key(row); draw(); };
      lines.push(el("tr", { class: spec.rowClass ? spec.rowClass(row) : null }, spec.columns.map((c, i) =>
        el("td", { "data-label": i ? c.title : null }, i === 0 && spec.detail
          ? button(c.cell(row), toggle, { class: "open", "aria-expanded": String(opened !== undefined) })
          : c.cell(row)))));
      if (opened !== undefined) {
        lines.push(el("tr", { class: "detail" }, el("td", { colspan: spec.columns.length }, spec.detail(row))));
      }
    });
    const pager = opened !== undefined ? button("Back to the list", () => { open = null; draw(); })
      : pages > 1 ? el("div", { class: "pager" },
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
        oninput: e => { query = e.target.value.toLowerCase(); page = 0; open = null; draw(); } })));
  }
  host.append(body);
  draw();
  redraws.push(draw);
  host.redraw = () => { page = 0; open = null; draw(); };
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

function roleDetail(r) {
  const sentences = [...Object.values(r.can), ...Object.values(r.limited)];
  return el("div", { class: "role-detail" },
    el("h3", null, "What it can do"), list(sentences.map(s => "This role " + s + ".")),
    r.grants.length ? [el("h3", null, "Permissions behind it"), table({
      rows: () => r.grants,
      share: 0.34,
      columns: [
        column("For", g => label[g.right] || g.right),
        column("Policy", g => g.policy || "no name"),
        column("Actions", g => g.actions.join(", ")),
        column("On", g => (g.except_listed ? "everything except " : "") + g.resources.join(", ")
          + (g.more_resources ? " and " + g.more_resources + " more" : "")
          + (g.conditions?.length ? " (condition: " + g.conditions.join("; ") + ")" : "")),
      ],
    })] : soft("Not in this report."),
    el("h3", null, "Who can use it"),
    r.trusted_by.length ? list(r.trusted_by.map(t => short(t.who)
      + (t.conditions.length ? ", only if: " + t.conditions.join("; ") : ", with no condition")))
      : soft("Not in this report."),
    r.trusted_by.some(t => t.conditions.length)
      ? soft("Conditions were not tested.") : null,
    r.apps.length ? [el("h3", null, "Apps using it"), list(r.apps)] : null,
    r.servers.length ? [el("h3", null, "Open servers using it"),
      r.exposure ? el("p", null, r.exposure + ".") : null, list(r.servers)] : null,
    r.used || r.apps.length ? null : soft("No server or pod seen using it. That does not mean it is unused."),
    r.notes.length ? [el("h3", null, "Notes"), list(r.notes)] : null);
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
    share: 0.34,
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
    soft("Account changes and AI model (Bedrock) calls, last 90 days."),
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
    el("p", null, "Who can read " + s.bucket + ". Terraform's state file there can hold passwords."),
    s.status === "not checked" ? soft("Not checked: " + s.why) : table({
      rows: () => rows,
      search: r => r.who,
      empty: "No role or person was seen with read access.",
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
    column("Open to the internet", reach),
    column("Role", i => i.role || "none seen"),
    column("Role key protection", i => !i.metadata_on ? "off" : (i.tokens === "required" ? "new version only" : "old version allowed")
      + ", hop limit " + i.hops),
  ],
});

const peopleTable = mark => table({
  rows: () => D.people,
  search: p => p.user + " " + p.groups.join(" "),
  empty: "No AWS user was seen that can take full control.",
  rowClass: () => mark,
  columns: [
    column("Person", p => p.user),
    column("Gets it through", p => [p.own_policy ? "their own policies" : "", ...p.groups.map(g => "group " + g)]
      .filter(Boolean).join(" and ")),
    column("Sure?", p => p.limited ? "May be limited" : "Yes"),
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
    column("Sign-in password", k => k.console_password === null ? "not checked" : k.console_password ? "yes" : "no"),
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
    columns: [column("Region", e => e.region), column("Threat alarms", e => e.status === "on" ? "On" : "Off"),
      column("Open alerts", e => e.status === "on" ? String(e.findings.length) : "none read")],
  });
  return table({ rows: () => a.rows, rowClass: () => "listed", columns: [column("Name", n => n)] });
}

// ------------------------------------------------------------- who has access

function rolesView() {
  return roleTable(() => D.roles, {
    search: r => r.name + " " + words(r) + " " + r.apps.join(" "),
    empty: D.roles.length ? "Nothing matches." : "No role was flagged. This does not mean there is no risk.",
  });
}

const whoViews = () => [
  ["roles", "Roles", rolesView],
  ["people", "People", () => D.people === null ? soft("People were not checked.")
    : el("div", null, soft("AWS users only. People who sign in another way use roles."), peopleTable())],
  ["keys", "Access keys", () => D.keys === null ? soft("Not checked: users could not be read.")
    : el("div", null, soft("Active keys older than 90 days."), keyTable())],
];
// ------------------------------------------------------------- what is reachable

function reachViews() {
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
  return [
    ["groups", "Server groups", () => table({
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
          images.length ? [el("h3", null, "Images pulled"), table({ rows: () => images, share: 0.34,
            columns: [column("Image", n => n)] })] : null,
          roleOf(g.role) ? roleDetail(roleOf(g.role)) : null);
      },
    })],
    ["apps", "Apps and their roles", () => el("div", null,
    soft("Which pods (running apps) sit behind a service is not known. Lambda and ECS were not checked."),
    D.seen_days ? soft("\"Seen\" covers the last " + D.seen_days + " days of the activity log. Empty does not mean unused.") : null,
    D.seen_window.length ? list(D.seen_window) : null,
    table({
      rows: () => apps,
      share: 0.56,
      search: w => [w.app, w.type, w.role, w.exposed, canDo(w.role), w.seen].join(" "),
      empty: "No app was seen.",
      rowClass: () => "workload-row",
      columns: [
        column("App", w => w.app),
        column("Type", w => w.type),
        column("Role", w => w.role || "Not known"),
        column("What it can do", w => canDo(w.role)),
        column("Open to the internet", w => w.exposed),
        column("Seen", w => w.seen || ""),
      ],
      detail: w => el("div", null, roleOf(w.role) ? roleDetail(roleOf(w.role)) : soft(w.role
        ? "Nothing was flagged for the role " + w.role + ". This does not mean it is safe."
        : "Which role serves this is not known without Kubernetes access.")),
    }))],
  ];
}

// ------------------------------------------------------------- activity

const evidence = i => el("div", null,
  soft("Actions from " + i.from + " to " + i.to + ". Came from: " + (i.sources.join(", ") || "none seen") + "."),
  i.keys.length ? list(i.keys.map(k => "Key ending " + k.end + ": " + k.state)) : soft(i.key_note || "No key to show."),
  table({
    rows: () => i.days,
    share: 0.34,
    empty: "Nothing was seen.",
    columns: [column("Day", d => el("span", { class: "nowrap" }, d.day), d => d.day),
      column("Worked", d => events(d.worked), false),
      column("Refused or failed", d => events(d.refused), false)],
  }),
  el("h3", null, "What to do next"), list(i.next));

function activityViews() {
  const changes = ["changes", "Account changes", changesPanel];
  if (!D.signs.length) return [changes];
  return [
    ["signs", "Signs", () => el("div", { class: D.breakin.state === "red" ? "box alarm" : "box" },
      soft("Your own team can cause these too. Check each one."), list(D.signs.map(s => s.text)))],
    ...D.identities.map((i, n) => ["user" + n, short(i.who), () => evidence(i)]),
    changes,
  ];
}

// ------------------------------------------------------------- coverage

function threatPanel() {
  if (!D.guardduty.length) return soft("Not checked.");
  const names = status => D.guardduty.filter(e => e.status === status).map(e => e.region);
  const line = (status, text) => names(status).length
    ? el("p", null, text + " in " + plural(names(status).length, "region", "regions") + ": " + names(status).join(", "))
    : null;
  const found = D.guardduty.flatMap(e => e.findings.map(f => ({ ...f, region: e.region })));
  const unread = D.guardduty.filter(e => e.findings_checked === false).map(e => e.region);
  return el("div", null,
    line("on", "On"), line("off", "Off"), line("not checked", "Not checked"),
    unread.length ? el("p", null, "Alerts could not be read in: " + unread.join(", ")) : null,
    found.length ? table({
      rows: () => found,
      search: f => f.type + " " + f.resource + " " + f.region,
      columns: [column("Severity", f => f.severity, f => f.severity), column("Alert", f => f.type),
        column("Resource", f => f.resource), column("Region", f => f.region)],
    }) : soft("No open alert was read."));
}

function coverageViews() {
  return [
    ["missed", "Not checked", () => el("div", null,
      table({
        rows: () => D.missed,
        share: 0.34,
        search: m => m.what + " " + m.why,
        empty: "Every read worked. The limits still apply.",
        columns: [column("What", m => m.what), column("Why", m => m.why), column("Region", m => m.regions.join(", "))],
      }),
      D.switched_off.length ? soft(plural(D.switched_off.length, "region is", "regions are")
        + " switched off and not checked.") : null,
      D.scope.map(line => el("p", null, line)))],
    D.others.length ? ["others", "Other accounts", () => table({
      rows: () => D.others,
      search: a => a.name + " " + a.id,
      columns: [column("Account", a => a.name), column("ID", a => a.id)],
    })] : null,
    ["alarms", "Threat alarms", threatPanel],
    ["log", "Activity log", () => D.trails.length ? list(D.trails.map(t => t.name + " (CloudTrail): "
      + (t.logging === null ? "status not checked" : t.logging ? "recording" : "NOT recording")))
      : soft("No activity log (trail) was seen.")],
    ["state", "Terraform state", statePanel],
    ["never", "Never covered", () => list(D.limits)],
  ].filter(Boolean);
}

// ------------------------------------------------------------- page

const tabs = el("div", { class: "tabs", role: "tablist" });
const sections = {}, parts = {};
const TAB_FOR = { roles: "who", people: "who", keys: "who", servers: "reach", regions: "coverage", names: "coverage" };
let shownTab = "fix";

// A tab with a row of buttons that picks one view at a time.
function views(tab, list_) {
  const part = parts[tab] = { current: list_[0][0], views: {} };
  const chips = list_.length > 1 ? el("div", { class: "chips" }, list_.map(([id, text]) =>
    button(text, () => go("#" + tab + "=" + id), { "data-view": id }))) : null;
  for (const [id, , make] of list_) part.views[id] = el("div", null, make());
  return el("div", null, chips, Object.values(part.views));
}

// What an action or the break-in line opens: its rows or its steps, and the way back.
function focusView(mode, id) {
  const a = id === "breakin" ? D.breakin : D.actions.find(x => x.id === id);
  return el("div", null,
    button("\u2190 Back to Fix first", () => go("#")),
    el("h2", null, id === "breakin" ? "How to respond" : a.title),
    id === "breakin" ? el("p", null, a.text) : [el("p", null, a.why + "."), soft("Attack: " + a.attack),
      mode === "fix" ? button("How to fix", () => go("#how=" + id))
        : button("See them (" + a.count + ")", () => go("#fix=" + id))],
    mode === "how" ? el("ol", { class: "how" }, a.how.map(s => el("li", null, s))) : actionList(a));
}

// Every view has an address (#fix=full, #who=people), so Back works and a view can be linked.
function route() {
  const [name, value] = location.hash.slice(1).split("=");
  const action = D.actions.find(a => a.id === value) || (value === "breakin" && D.breakin.how.length ? D.breakin : null);
  const focus = (name === "fix" && action && value !== "breakin") || (name === "how" && action) ? name : "";
  shownTab = focus ? value === "breakin" ? "activity" : TAB_FOR[action.kind] : sections[name] ? name : "fix";
  for (const [id, s] of Object.entries(sections)) {
    s.node.hidden = id !== shownTab;
    s.focus.replaceChildren(...(focus && id === shownTab ? [focusView(focus, value)] : []));
    s.normal.hidden = Boolean(focus) && id === shownTab;
  }
  const part = parts[shownTab];
  if (part) {
    if (name === shownTab && part.views[value]) part.current = value;
    for (const [id, node] of Object.entries(part.views)) node.hidden = id !== part.current;
    for (const b of sections[shownTab].node.querySelectorAll("[data-view]")) {
      b.setAttribute("aria-pressed", String(b.dataset.view === part.current));
    }
  }
  for (const t of tabs.children) {
    t.setAttribute("aria-selected", String(t.dataset.tab === shownTab));
    t.setAttribute("tabindex", t.dataset.tab === shownTab ? "0" : "-1");
  }
}

function go(hash) {
  history.pushState(null, "", hash || "#");
  route();
  scrollTo(0, 0);
}

function breakinBox() {
  const b = D.breakin;
  if (b.state === "none") return el("p", { class: "soft" }, b.text);
  return el("div", { class: "breakin " + b.state },
    el("p", null, b.state === "red" ? "! " + b.text : b.text),
    el("div", { class: "go" }, button("Evidence", () => go("#activity")),
      button("How to respond", () => go("#how=breakin"))));
}

function actionRows() {
  if (!D.actions.length) {
    return soft("Nothing this check saw calls for action. That is not the same as safe. Read what was not checked.");
  }
  return el("ol", { class: "actions" }, D.actions.map((a, n) =>
    el("li", { "data-action": a.id, "data-count": a.count },
      el("span", { class: "rank" }, String(n + 1)),
      el("strong", null, a.title),
      el("span", { class: "why" }, a.why + ".", el("span", { class: "soft attack" }, "Attack: " + a.attack)),
      el("span", { class: "go" }, button("See them (" + a.count + ")", () => go("#fix=" + a.id)),
        button("How to fix", () => go("#how=" + a.id))))));
}

const fixPanel = () => el("div", null, breakinBox(),
  soft("A role is a set of permissions that apps borrow. Full control means it can do anything."), actionRows());

const panels = [
  ["fix", "Fix first", fixPanel],
  ["who", "Who has access", () => views("who", whoViews())],
  ["reach", "What is reachable", () => views("reach", reachViews())],
  ["activity", "Activity", () => views("activity", activityViews())],
  ["coverage", "Coverage", () => views("coverage", coverageViews())],
];

function arrows(e) {
  const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
  if (!step) return;
  const all = [...tabs.children];
  const next = all[(all.findIndex(t => t.dataset.tab === shownTab) + step + all.length) % all.length];
  e.preventDefault();
  go(next.dataset.tab === "fix" ? "#" : "#" + next.dataset.tab);
  next.focus();
}

function start() {
  for (const [id, name, make] of panels) {
    tabs.append(button(name, () => go(id === "fix" ? "#" : "#" + id),
      { role: "tab", "data-tab": id, "aria-controls": "panel-" + id }));
    const normal = el("div", null, make()), focus = el("div");
    sections[id] = { normal, focus, node: el("section", { class: "panel", id: "panel-" + id, tabindex: "-1",
      role: "tabpanel", "aria-label": name }, focus, normal) };
  }
  tabs.addEventListener("keydown", arrows);
  document.getElementById("app").replaceChildren(el("main", null,
    el("header", null,
      el("h1", null, "AWS check: account " + D.account + ", " + D.time.slice(0, 10)),
      button("What was not checked", () => go("#coverage=missed"))),
    el("p", { class: "soft" }, D.scope.join(" "), " Keep this page private."),
    D.gaps.map(g => el("p", { class: "mark" }, g)),
    tabs,
    Object.values(sections).map(s => s.node),
    el("p", { class: "soft" }, "Checked by " + short(D.identity) + " at " + D.time + " in "
      + plural(D.regions.length, "region", "regions") + ". ",
      "Not finding something does not mean it is not there. ",
      el("a", { href: D.guide, rel: "noreferrer" }, "Read the guide"), ".")));
  route();
}

window.addEventListener("popstate", route);
window.addEventListener("hashchange", route);
window.addEventListener("beforeprint", () => { pageSize = Infinity; redraws.forEach(d => d()); });
window.addEventListener("afterprint", () => { pageSize = fit(); redraws.forEach(d => d()); });
start();
