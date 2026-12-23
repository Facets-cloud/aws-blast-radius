"use strict";
// Everything from the AWS account is written with textContent (through el), never as HTML.
const D = JSON.parse(document.getElementById("data").textContent);
let printing = false;
const redraws = [];

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "onclick" || key === "oninput" || key === "onchange") node[key] = value;
    else if (value !== false && value !== null && value !== undefined) node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined && child !== false && child !== "") node.append(child);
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

// A table with search and sort that shows every row. An opened row takes the whole table.
function table(spec) {
  const host = el("div");
  const body = el("div");
  let open = null, back = 0, query = "", sort = null, down = false;
  function draw() {
    const focused = focusIndex(body);
    let rows = spec.rows();
    if (query) rows = rows.filter(r => spec.search(r).toLowerCase().includes(query));
    if (sort !== null) {
      const value = spec.columns[sort].sort;
      rows = [...rows].sort((a, b) => (value(a) > value(b) ? 1 : value(a) < value(b) ? -1 : 0) * (down ? -1 : 1));
    }
    const key = row => spec.key ? spec.key(row) : row;
    const opened = spec.detail && !printing ? rows.find(r => key(r) === open) : undefined;
    const head = el("tr", null, spec.columns.map((c, i) => el("th", { scope: "col", width: spec.widths && spec.widths[i] + "%" }, c.sort
      ? button(c.title + (sort === i ? (down ? " (high to low)" : " (low to high)") : ""), () => {
        down = sort === i && !down; sort = i; draw();
      })
      : c.title)));
    const lines = [];
    (opened === undefined ? rows : [opened]).forEach(row => {
      // Closing a row goes back to the same place in the list.
      const toggle = () => {
        if (open === key(row)) return close();
        open = key(row); back = scrollY; draw();
        if (host.getBoundingClientRect().top < 0) host.scrollIntoView();
      };
      lines.push(el("tr", { class: spec.rowClass ? spec.rowClass(row) : null }, spec.columns.map((c, i) =>
        el("td", { "data-label": i ? c.title : null }, i === 0 && spec.detail
          ? button(c.cell(row), toggle, { class: "open", "aria-expanded": String(opened !== undefined) })
          : c.cell(row)))));
      if (opened !== undefined) {
        lines.push(el("tr", { class: "detail" }, el("td", { colspan: spec.columns.length }, spec.detail(row))));
      }
    });
    const done = opened !== undefined ? button("Back to the list", close) : null;
    body.replaceChildren(rows.length
      ? el("table", null, el("thead", null, head), el("tbody", null, lines))
      : soft(spec.empty || "Nothing matches."), done || "");
    focusAgain(body, focused);
  }
  function close() { open = null; draw(); scrollTo(0, back); }
  if (spec.search) {
    host.append(el("div", { class: "controls" },
      el("input", { type: "search", placeholder: "Search", "aria-label": "Search this table",
        oninput: e => { query = e.target.value.toLowerCase(); open = null; draw(); } })));
  }
  host.append(body);
  draw();
  redraws.push(draw);
  host.redraw = () => { open = null; draw(); };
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
  : r.used ? "Server or app" : r.node.length ? "Any pod on " + r.node.join(", ") : "No server or pod seen";

// Servers in one group often share a name. Say it once, with how many.
const counted = names => [...names.reduce((found, n) => found.set(n, (found.get(n) || 0) + 1), new Map())]
  .map(([n, times]) => times > 1 ? n + " (" + times + " servers)" : n);

function roleDetail(r) {
  const sentences = [...Object.values(r.can), ...Object.values(r.limited)];
  return el("div", { class: "role-detail" },
    el("h3", null, "What it can do"), list(sentences.map(s => "This role " + s + ".")),
    r.grants.length ? [el("h3", null, "Permissions behind it"), table({
      rows: () => r.grants,
      widths: [16, 24, 30, 30],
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
    r.last_used ? [el("h3", null, "Role last used"),
      el("p", null, r.last_used.date ? r.last_used.date + " in " + r.last_used.region
        : "No use recorded. AWS keeps up to 400 days.")] : null,
    r.apps.length ? [el("h3", null, "Apps using it"), list(r.apps)] : null,
    r.servers.length ? [el("h3", null, "Open servers using it"),
      r.exposure ? el("p", null, r.exposure + ".") : null, list(counted(r.servers))] : null,
    r.node.length ? soft("Pods on " + r.node.join(", ") + "'s servers can take it, for example if the cluster "
      + "runs kube2iam.") : null,
    r.used || r.apps.length || r.node.length ? null
      : soft("No server or pod seen using it. That does not mean it is unused."),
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
// A borrowed role's session often repeats the role's name. Show the role once, then what differs.
function actor(who) {
  const [, role, session] = short(who).match(/^assumed-role\/([^/]+)\/(.+)$/) || [];
  if (!role) return short(who);
  return el("div", null, "assumed-role/" + role,
    el("div", { class: "soft" }, "session " + session.replace(role, "\u2026")));
}

function changesPanel() {
  let person = "", event = "";
  const pick = (text, field, set) => el("select", { "aria-label": text, onchange: e => { set(e.target.value); view.redraw(); } },
    el("option", { value: "" }, text),
    [...new Set(D.changes.map(c => c[field]))].sort().map(v => el("option", { value: v }, short(v))));
  const view = table({
    rows: () => D.changes.filter(c => (!person || c.who === person) && (!event || c.event === event)),
    search: c => c.who + " " + c.event + " " + c.targets.join(" ") + " " + c.from.join(" "),
    empty: "No matching changes were seen in the searches that ran.",
    widths: [22, 14, 9, 6, 10, 10, 16, 13],
    columns: [
      column("Person or role", c => actor(c.who), c => short(c.who)),
      column("Event", c => c.event),
      column("Result", c => c.worked ? "Worked" : "Refused or failed", c => c.worked),
      column("Times", c => c.n, c => c.n),
      column("First", c => c.first),
      column("Last", c => c.last),
      column("On", c => c.targets.join(", ")),
      column("From", c => c.from.length ? el("div", null, c.from.map(a => el("div", null, a))) : "", c => c.from.join(", ")),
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
      widths: [50, 30, 20],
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
  rows, key: r => r.name, rowClass: () => "role-row", widths: [34, 52, 14], columns: roleColumns(), detail: roleDetail, ...more,
});

const reach = i => [i.public_ip ? "has a public IP" : "",
  i.balancers?.length ? "public load balancer (" + i.balancers.join(", ") + ")" : ""]
  .filter(Boolean).join(" and ") || "not seen";
const roleOf = name => D.roles.find(r => r.name === name);
const canDo = role => roleOf(role) ? words(roleOf(role)) : "Nothing flagged";

// Opening a row shows what its role can do.
const roleBehind = name => roleOf(name) ? roleDetail(roleOf(name))
  : soft(name ? "Nothing was flagged for the role " + name + ". This does not mean it is safe." : "No role was seen.");

const serverTable = (rows, mark) => {
  const images = rows.some(i => i.images.length);
  return table({
    rows: () => rows,
    search: i => [i.name, i.id, i.region, i.cluster, i.role, ...i.images].join(" "),
    rowClass: () => mark,
    detail: i => el("div", null, i.images.length ? [el("h3", null, "Images pulled"), list(i.images)] : null,
      roleBehind(i.role)),
    widths: images ? [16, 15, 8, 11, 16, 12, 9, 13] : [19, 17, 9, 13, 19, 13, 10],
    columns: [
      column("Server", i => i.name || i.id),
      column("ID", i => i.id),
      column("Region", i => i.region),
      column("EKS cluster", i => i.cluster || "none"),
      column("Open to the internet", reach),
      column("Role", i => i.role || "none seen"),
      column("Role key protection", i => !i.metadata_on ? "off" : (i.tokens === "required" ? "new version only" : "old version allowed")
        + ", hop limit " + i.hops),
      images ? column("Images pulled", i => i.images.length ? plural(i.images.length, "image", "images") : "",
        i => i.images.length) : null,
    ].filter(Boolean),
  });
};

// Public load balancers, and servers with their own public IP.
const openRows = () => [
  ...D.open.map(s => ({ name: s.service || s.name, type: s.kind || "Load balancer", ports: s.ports.join(", "),
    balancer: s.type + " " + s.name + " (" + s.region + ")", cluster: s.cluster })),
  ...D.servers.filter(i => i.public_ip).map(i => ({ name: i.name || i.id, type: "Server", ports: "",
    balancer: "none, the server has a public IP (" + i.region + ")", cluster: i.cluster })),
];
const openTable = (rows, mark) => table({
  rows: () => rows,
  search: s => [s.name, s.type, s.ports, s.balancer, s.cluster].join(" "),
  empty: "No public load balancer or public IP was seen in the regions that could be read.",
  rowClass: () => mark,
  widths: [27, 14, 11, 30, 18],
  columns: [
    column("Name", s => s.name),
    column("Type", s => s.type),
    column("Ports", s => s.ports),
    column("Load balancer", s => s.balancer),
    column("Cluster", s => s.cluster),
  ],
});

const appTable = (rows, mark) => {
  const seen = rows.some(w => w.seen), used = rows.some(w => w.role_last_used);
  const lastUsed = w => !w.role_last_used ? "" : w.role_last_used.date || "no use recorded";
  return table({
    rows: () => rows,
    search: w => [w.app, w.type, w.role, canDo(w.role), w.seen].join(" "),
    empty: "No app with a service account role was seen.",
    rowClass: () => mark,
    detail: w => roleBehind(w.role),
    widths: seen && used ? [20, 13, 20, 23, 14, 10] : seen || used ? [22, 14, 23, 27, 14] : [26, 16, 26, 32],
    columns: [
      column("App", w => w.app),
      column("Role given by", w => w.type.replace(/^Service account \((.*)\)$/, "$1")),
      column("Role", w => w.role),
      column("What it can do", w => canDo(w.role)),
      seen ? column("This app seen", w => w.seen) : null,
      used ? column("Role last used", lastUsed) : null,
    ].filter(Boolean),
  });
};

// Only filled when the scan was given a kubeconfig.
const pathTable = mark => table({
  rows: () => D.kubernetes.paths,
  search: p => [p.balancer, p.app, p.cluster, p.role, p.how, p.harm, ...p.through].join(" "),
  empty: D.unread
    ? D.unread
    : D.kubernetes.not_understood?.length
    ? "Some ways pods get roles were not understood, so a path may be missing."
    : "No likely path to a harmful role was found in what was read.",
  rowClass: () => mark,
  detail: p => el("div", null, el("h3", null, "How it is reached"), list(p.through), roleBehind(p.role)),
  widths: [18, 19, 11, 6, 20, 13, 13],
  columns: [
    column("Public load balancer", p => p.balancer),
    column("App (namespace/service account)", p => p.app),
    column("Cluster", p => p.cluster),
    column("Pods", p => p.pods, p => p.pods),
    column("Role", p => p.role),
    column("Role given by", p => p.how),
    column("What it can do", p => p.harm),
  ],
});

const nodeTable = mark => table({
  rows: () => D.kubernetes.node_role_pods,
  search: p => [p.app, p.cluster, p.role, p.why, p.harm].join(" "),
  empty: D.unread || "No pod that can use its server's role was seen.",
  rowClass: () => mark,
  detail: p => roleBehind(p.role),
  widths: [24, 16, 8, 20, 18, 14],
  columns: [
    column("App (namespace/service account)", p => p.app),
    column("Cluster", p => p.cluster),
    column("Pods", p => p.pods, p => p.pods),
    column("Server's role", p => p.role),
    column("Why it can", p => p.why),
    column("Harm", p => p.harm || "none flagged"),
  ],
});

const peopleTable = mark => table({
  rows: () => D.people,
  search: p => p.user + " " + p.groups.join(" "),
  empty: "No AWS user was seen that can take full control.",
  rowClass: () => mark,
  widths: [35, 45, 20],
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
  widths: [35, 25, 20, 20],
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
  if (a.kind === "exposure") {
    const open = openRows(), servers = D.servers.filter(i => a.servers.includes(i.id));
    return el("div", null,
      D.kubernetes.paths?.length ? [el("h3", null, "Likely paths from the internet"), pathTable("listed")] : null,
      a.open.length ? [el("h3", null, "Open to the internet"), openTable(a.open.map(n => open[n]), "listed")] : null,
      a.apps.length ? [el("h3", null, "Apps with harmful access"), appTable(a.apps.map(n => D.workloads[n]), "listed")] : null,
      servers.length ? [el("h3", null, "Servers with harmful roles"), serverTable(servers, "listed")] : null);
  }
  if (a.kind === "people") return peopleTable("listed");
  if (a.kind === "keys") return keyTable("listed");
  if (a.kind === "regions") return table({
    rows: () => D.guardduty.filter(e => wanted.has(e.region)),
    rowClass: () => "listed",
    widths: [40, 30, 30],
    columns: [column("Region", e => e.region), column("Threat alarms", e => e.status === "on" ? "On" : "Off"),
      column("Open alerts", e => e.status === "on" ? String(e.findings.length) : "none read")],
  });
  return table({ rows: () => a.rows, rowClass: () => "listed", widths: [100], columns: [column("Name", n => n)] });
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
  const apps = D.workloads.filter(w => w.type.startsWith("Service account") || w.type === "Any pod on these servers");
  const idle = D.workloads.filter(w => w.exposed === "No running server seen");
  const kept = D.workloads.some(w => w.role_last_used) || D.roles.some(r => r.last_used);
  return [
    ["open", "Open to the internet", () => el("div", null,
      soft(D.kubernetes.clusters?.length
        ? "Pods behind these are under Likely paths. Firewall rules, Lambda and ECS were not checked."
        : "AWS does not show which pods (running apps) sit behind a service. Scan with --kubeconfig to see them. "
          + "Firewall rules, Lambda and ECS were not checked."),
      D.unread ? el("p", { class: "mark" }, D.unread) : null,
      D.kubernetes.empty?.length ? soft("No pods are behind these public load balancers, so you can check and "
        + "remove them: " + D.kubernetes.empty.join(", ") + ".") : null,
      openTable(openRows(), "open-row"))],
    D.kubernetes.read ? ["paths", "Likely paths", () => el("div", null,
      soft("From a public load balancer to pods, their service account and a harmful role. Open does not mean breakable."),
      D.unread ? el("p", { class: "mark" }, D.unread) : null, pathTable("path-row"))] : null,
    D.kubernetes.read ? ["noderole", "Pods using the server's role", () => nodeTable("node-row")] : null,
    ["apps", "Apps and their access", () => el("div", null,
      soft(kept ? "\"Role last used\" is the last use of the role by anyone, not by this app. AWS keeps up to 400 days."
        : "This report is from a scan that did not keep when roles were last used."),
      D.seen_days ? soft("\"This app seen\" covers the last " + D.seen_days + " days of the activity log. Empty does not mean unused.") : null,
      D.seen_window.length ? soft(D.seen_window[0]) : null,
      appTable(apps, "app-row"))],
    ["servers", "Servers", () => el("div", null,
      D.seen_window.length > 1 ? soft(D.seen_window[1]) : null,
      D.servers.length ? serverTable(D.servers, "server-row")
        : soft("No running EC2 server was seen in the regions that could be read."),
      idle.length ? [el("h3", null, "EKS node groups with no running server"),
        list(idle.map(w => w.app + ": role " + w.role))] : null)],
  ].filter(Boolean);
}

// ------------------------------------------------------------- activity

const evidence = i => el("div", null,
  soft("Actions from " + i.from + " to " + i.to + ". Came from: " + (i.sources.join(", ") || "none seen") + "."),
  i.keys.length ? list(i.keys.map(k => "Key ending " + k.end + ": " + k.state)) : soft(i.key_note || "No key to show."),
  table({
    rows: () => i.days,
    empty: "Nothing was seen.",
    widths: [12, 44, 44],
    columns: [column("Day", d => d.day),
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
      widths: [12, 40, 30, 18],
      columns: [column("Severity", f => f.severity, f => f.severity), column("Alert", f => f.type),
        column("Resource", f => f.resource), column("Region", f => f.region)],
    }) : soft("No open alert was read."));
}

function coverageViews() {
  return [
    ["missed", "Not checked", () => el("div", null,
      table({
        rows: () => D.missed,
        search: m => m.what + " " + m.why,
        empty: "Every read worked. The limits still apply.",
        widths: [30, 52, 18],
        columns: [column("What", m => m.what), column("Why", m => m.why), column("Region", m => m.regions.join(", "))],
      }),
      D.switched_off.length ? soft(plural(D.switched_off.length, "region is", "regions are")
        + " switched off and not checked.") : null,
      D.scope.map(line => el("p", null, line)))],
    D.others.length ? ["others", "Other accounts", () => table({
      rows: () => D.others,
      search: a => a.name + " " + a.id,
      widths: [60, 40],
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
const TAB_FOR = { roles: "who", people: "who", keys: "who", servers: "reach", exposure: "reach", regions: "coverage", names: "coverage" };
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
    id === "breakin" ? el("p", null, a.text) : [el("p", null, a.why + "."), ...a.more.map(x => el("p", null, x)),
      soft("Attack: " + a.attack),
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
      el("span", { class: "why" }, a.why + ".", a.more.map(x => el("span", { class: "line" }, x)),
        el("span", { class: "soft attack" }, "Attack: " + a.attack)),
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
      el("a", { href: D.guide, rel: "noreferrer" }, "Read the guide"), "."),
    D.assessment && soft("Want help with the roles? Facets offers a ",
      el("a", { href: D.assessment, rel: "noreferrer" }, "free assessment"),
      ": one AWS account, read-only, up to ten servers or databases and their roles. It shows which have too much access.")));
  route();
}

window.addEventListener("popstate", route);
window.addEventListener("hashchange", route);
window.addEventListener("beforeprint", () => { printing = true; redraws.forEach(d => d()); });
window.addEventListener("afterprint", () => { printing = false; redraws.forEach(d => d()); });
start();
