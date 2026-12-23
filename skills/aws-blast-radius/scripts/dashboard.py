"""Builds report.html, one self-contained page, from the same data as report.json.

Account text is untrusted. It goes into the page only as escaped JSON, and
dashboard.js writes it with textContent. The page's security policy allows no
network at all.
"""
import base64
import datetime
import hashlib
import ipaddress
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Short words for each kind of access. Most serious first.
KINDS = [
    ("admin", "Full control"),
    ("web", "Open web sign-in"),
    ("outside", "Used from outside the account"),
    ("passrole", "Hand roles to services"),
    ("files", "Read any stored file"),
    ("secrets", "Read secrets"),
    ("secret_named", "Read named secrets only"),
    ("backups", "Copy or restore backups"),
    ("except", "Everything except a list"),
    ("wildcard", "Everything in some services"),
    ("shared", "Shared by apps"),
    ("any_resource", "Change any item of some kinds"),
]


def plain(text):
    """report.md wraps account text in backticks; the page does not need them."""
    return str(text).replace("`", "")


def day(stamp):
    return str(stamp)[:10]


def not_checked(data):
    found = {}
    for item in data.get("not_checked", []):
        if item["what"] != "limit":
            found.setdefault((item["what"], item["why"]), set()).add(item["region"])
    return [{"what": what, "why": why, "regions": sorted(regions)} for (what, why), regions in found.items()]


def page_words(item):
    """AWS command names, in words, for the page."""
    what = item["what"].replace("cloudtrail lookup-events", "activity log search:")
    return {**item, "what": what}


def script_error(item):
    """A request this script got wrong that only loses a label. It stays in report.json and report.md."""
    return item["what"].endswith("describe-tags") and "ParamValidation" in item["why"]


def server_roles(instances, pod_roles):
    """{role on an EKS server: its clusters}."""
    found = {}
    for i in instances:
        if i.get("cluster") and i.get("role"):
            found.setdefault(i["role"], set()).add(i["cluster"])
    for p in pod_roles:
        if p["how"] == "EKS node role":
            found.setdefault(p["role"], set()).add(p["app"].split("/")[0])
    return found


def node_takers(trusted_by, name, nodes, account):
    """{cluster: limited by a condition} for clusters whose server role the trust rules name."""
    found = {}
    for t in trusted_by:
        taker = t["who"].rsplit("/", 1)[-1]
        if t["who"].startswith(f"arn:aws:iam::{account}:role/") and taker != name:
            for cluster in nodes.get(taker, ()):
                found[cluster] = found.get(cluster, True) and bool(t["conditions"])
    return found


def on_servers(clusters):
    return f"pods on {', '.join(clusters)}'s servers can take it"


def role_rows(data):
    nodes = server_roles(data.get("instances", []), data.get("pod_roles", []))
    pods = {p["role"] for p in data.get("pod_roles", [])}
    rows = []
    for r in data.get("roles") or []:
        risks, limited = r["risks"], r.get("limited", {})
        rows.append({
            "name": r["role"],
            "can": {k: plain(v) for k, v in risks.items()},
            "limited": {k: plain(v) for k, v in limited.items()},
            "notes": [plain(n) for n in r.get("notes", [])],
            # The same permission line can come from several statements. Show it once.
            "grants": list({json.dumps(g, sort_keys=True): g for g in r.get("grants", [])}.values()),
            "trusted_by": r.get("trusted_by", []),
            "apps": r.get("apps", []),
            "servers": r.get("public_instances", []),
            "exposure": r.get("exposure", ""),
            "internet": r.get("internet_facing", False),
            "pod": r.get("node_role", False) or r["role"] in pods,
            "used": r.get("used_by_app", False),
            "node": sorted(node_takers(r.get("trusted_by", []), r["role"], nodes, data.get("account"))),
            "node_limited": all(node_takers(r.get("trusted_by", []), r["role"], nodes, data.get("account")).values()),
            "boundary": r.get("boundary", False),
            # A report from an older scan has no last use. Leave the key out, so nothing is guessed.
            **({"last_used": r["last_used"]} if "last_used" in r else {}),
        })
    return rows


def event_list(found):
    """Changes before reads, then the most frequent."""
    rows = [{"event": name, **v, "targets": v["targets"][:3]} for name, v in found.items()]
    return sorted(rows, key=lambda r: (r["event"].startswith(("Get", "List", "Describe", "BatchGet", "Lookup")),
                                       -r["n"]))


def identity_panels(data):
    """One panel for each flagged identity: what worked and what was refused, day by day."""
    panels = []
    for a in data.get("activity", []):
        days = {}
        for e in sorted(a["events"], key=lambda e: e["time"]):
            sides = days.setdefault(day(e["time"]), ({}, {}))
            found = sides[1 if e["error"] else 0].setdefault(e["event"], {"n": 0, "targets": []})
            found["n"] += 1
            found["targets"] += [t for t in e["target"] if t not in found["targets"]]
        keys = a.get("keys") or {}
        note = keys.get("note", "")
        states = [] if note else [{"end": end, "state": state} for end, state in keys.items()]
        live = [k["end"] for k in states if k["state"].startswith("active, used")]
        next_steps = []
        if live:
            next_steps.append(f"If you cannot explain this, switch off the key ending {', '.join(live)} now.")
        next_steps.append("Ask the owner if they did each thing below.")
        next_steps.append("If nobody did, follow \"If you find something\" in the guide.")
        panels.append({
            "who": a["who"], "from": day(a["start"]), "to": day(a["end"]),
            "keys": states, "key_note": note,
            "sources": sorted({e["from"] for e in a["events"] if e["from"]}),
            "days": [{"day": d, "worked": event_list(ok), "refused": event_list(no)}
                     for d, (ok, no) in days.items()],
            "next": next_steps,
        })
    return panels


def change_rows(events):
    groups = {}
    for e in events:
        groups.setdefault((e["who"], e["event"], not e["error"]), []).append(e)
    return sorted(({"who": who, "event": name, "worked": worked, "n": len(found),
                    "first": day(min(e["time"] for e in found)), "last": day(max(e["time"] for e in found)),
                    "from": sorted({e["from"] for e in found})[:5],
                    "targets": list(dict.fromkeys(t for e in found for t in e["target"]))[:5]}
                   for (who, name, worked), found in groups.items()),
                  key=lambda r: r["last"], reverse=True)


# ------------------------------------------------------------- what to do
#
# The first screen is a list of actions. An action is listed only when this account's own data makes it
# matter, and it says what was seen (why) and the attack it assumes (attack). The order is fixed here,
# most urgent first.

# Rights that let someone who gets a role do real harm.
HARM = {"admin", "secrets", "secret_named", "files", "passrole", "wildcard", "backups", "except"}
LOOKBACK_DAYS = 90
# What the activity log is searched for that makes or changes who can get in.
IAM_EVENTS = ["CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile",
              "CreateRole", "UpdateAssumeRolePolicy", "AttachRolePolicy", "PutRolePolicy",
              "AttachUserPolicy", "PutUserPolicy", "CreatePolicy", "CreatePolicyVersion",
              "SetDefaultPolicyVersion", "AddUserToGroup", "AttachGroupPolicy", "PutGroupPolicy"]
AI_CALLS = {"InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"}


def count_of(n, one, many=None):
    return f"{n} {one if n == 1 else many or one + 's'}"


def action(key, title, why, attack, rows, kind, how):
    return {"id": key, "title": title, "why": why, "attack": attack, "count": len(rows), "kind": kind,
            "rows": rows, "how": how}


def has(role, kind):
    return kind in role["can"] or kind in role["limited"]


def harmful(role):
    return any(has(role, kind) for kind in HARM)


def by_service(role):
    """An AWS service other than the servers themselves may run code as this role."""
    return any(t["who"].endswith(".amazonaws.com") and t["who"] != "ec2.amazonaws.com"
               for t in role["trusted_by"])


def way_in(role):
    """Has this scan seen how an outsider could get to hold this role?"""
    return role["used"] or bool(role["node"]) or has(role, "outside") or has(role, "web") or by_service(role)


def stolen(data):
    """The day stolen keys were last seen tried on this account, or ''."""
    return day(max((s["last"] for s in data.get("signs", []) if s.get("kind") == 0), default=""))


def logging_action(data):
    off = [t["name"] for t in data.get("trails", []) if t["logging"] is False]
    return off and action(
        "logging", "Turn the activity log back on", f"{count_of(len(off), 'log')} (CloudTrail) not recording",
        "An attacker turns the log off so you cannot see what they did.", off, "names",
        ["Ask who stopped it.", "Turn it on: aws cloudtrail start-logging --name TRAIL"])


def anyone_inside(role, account):
    """The trust rules let the whole account take this role, with no condition."""
    return any(t["who"] in (account, f"arn:aws:iam::{account}:root") and not t["conditions"]
               for t in role["trusted_by"])


def full_action(roles, account):
    every = [r for r in roles if has(r, "admin")]
    seen = [r for r in every if way_in(r)]
    inside = [r for r in every if not way_in(r) and anyone_inside(r, account)]
    found = seen + inside
    if not found:
        return None
    found.sort(key=lambda r: "admin" not in r["can"])
    parts = []
    if seen:
        ways = [(sum(r["used"] for r in seen), "used by a server or pod"),
                (sum(has(r, "outside") for r in seen), "open to other accounts"),
                (sum(has(r, "web") for r in seen), "open to web sign-in"),
                (sum(by_service(r) for r in seen), "used by an AWS service"),
                (sum(bool(r["node"]) for r in seen), "open to pods on your clusters' servers")]
        if len(seen) == 1:
            services = sorted({t["who"].split(".")[0] for t in seen[0]["trusted_by"]
                               if t["who"].endswith(".amazonaws.com") and t["who"] != "ec2.amazonaws.com"})
            words = [w + (f" ({', '.join(services)})" if w.endswith("AWS service") else "") for n, w in ways if n]
            parts.append(f"1 role with full control is {' and '.join(words)}")
        else:
            parts.append(f"{len(seen)} roles with full control can be reached: "
                         + ", ".join(f"{n} {words}" for n, words in ways if n))
    if inside:
        kind = "more role" if seen else "role"
        parts.append(f"{count_of(len(inside), kind)} with full control that anyone in this account "
                     "with the sts:AssumeRole right (take on a role) could take, including with a stolen key")
    maybe = sum("admin" not in r["can"] for r in found)
    if maybe:
        parts.append(f"{maybe} of them may be limited")
    rest = len(every) - len(found)
    if rest:
        parts.append(f"{rest} more have no way in seen (Lambda and ECS were not checked)")
    attack = "Someone breaks into that server, app or account and then controls your whole account."
    if inside:
        attack += " Or a stolen key takes one of these roles."
    return action(
        "full", "Take full control away from roles", ". ".join(parts), attack,
        [r["name"] for r in found], "roles",
        ["Start with roles on servers open to the internet. Do one role at a time.",
         "See what a role has used: aws iam generate-service-last-accessed-details --arn ROLE_ARN, "
         "then aws iam get-service-last-accessed-details --job-id JOB_ID",
         "Give it only what it uses. Test first. Keep the old permissions so you can undo."])


def nodes_action(roles):
    """Roles that name a server role in their trust rules. kube2iam and similar tools hand these to pods."""
    found = [r for r in roles if r["node"] and harmful(r)]
    if not found:
        return None
    clusters = sorted({c for r in found for c in r["node"]})
    why = (f"{count_of(len(found), 'role')} that can do harm "
           f"{'trusts' if len(found) == 1 else 'trust'} the server role of {few(clusters, len(clusters), 3)}. "
           "Pods there can take them, for example if the cluster runs kube2iam")
    full = sum(has(r, "admin") for r in found)
    if full:
        why += f". {full} with full control"
    limited = sum(r["node_limited"] for r in found)
    if limited:
        why += f". For {limited}, a condition may limit it"
    return action(
        "nodes", "Limit which roles pods can take", why,
        "Someone breaks into one pod and takes one of these roles.", [r["name"] for r in found], "roles",
        ["In each role's trust rule (who may use it), check why the server's role is named.",
         "Give the app that needs it its own role (IRSA or EKS Pod Identity), then remove the server's role.",
         "With kube2iam or kiam, limit which namespaces may name which roles."])


def people_action(data):
    if not data.get("users_read") or "admin_users" not in data:
        return None
    limited = data.get("limited_admin_users", [])
    found = data["admin_users"] + limited
    if not found:
        return None
    groups = {g for p in found for g in p["groups"]}
    through = sum(bool(p["groups"]) and not p["own_policy"] for p in found)
    how = (f"all through {count_of(len(groups), 'group')}" if through == len(found)
           else f"{through} only through a group" if through else "through their own permissions")
    why = f"{count_of(len(found), 'person', 'people')}, {how}"
    if limited:
        reasons = " and ".join(sorted({r for p in limited for r in p["reasons"]}))
        some = "" if len(limited) == len(found) else f"{len(limited)} of them "
        why += f" ({some}may be limited by {reasons})"
    names_ = {p["user"] for p in found}
    old = len({k["user"] for k in data.get("old_keys", []) if k["user"] in names_})
    if old:
        why += f". {old} of them have keys over 90 days old"
    attack = "One stolen password or key of theirs gives away the whole account."
    if stolen(data):
        attack += f" Stolen keys were tried here, last on {stolen(data)}."
    return action(
        "people", "Check who needs to be an admin", why, attack, [p["user"] for p in found], "people",
        ["Ask each person if they need full control every day.",
         "If not, take them out of the admin group and give them less.",
         "A Deny rule blocks actions. If it has a condition, test that it really blocks."])


def harm_words(role):
    """The most serious harm a role can do, in a few words."""
    sure = [label for key, label in KINDS if key in HARM and key in role["can"]]
    maybe = [f"{label}, may be limited" for key, label in KINDS if key in HARM and key in role["limited"]]
    return (sure + maybe)[0][0].lower() + (sure + maybe)[0][1:]


def harm_rank(role):
    order = [key for key, _ in KINDS if key in HARM]
    return min((part == "limited", n) for n, key in enumerate(order)
               for part in ("can", "limited") if key in role[part])


def few(words, total, shown):
    """'a, b and 3 more'."""
    rest = total - shown
    return ", ".join(words[:shown]) + (f" and {rest} more" if rest > 0 else "")


def unread_words(inside, mark=str):
    """What was not read inside Kubernetes, or ''. Such a cluster must never look safe."""
    unread = inside.get("unread", [])
    said = []
    if unread:
        total = len(unread) + len(inside.get("clusters", []))
        said.append(f"{len(unread)} of {count_of(total, 'cluster')} {'was' if len(unread) == 1 else 'were'} "
                    f"not read ({few([mark(c['cluster']) for c in unread], len(unread), 3)}). A path may be there.")
    if inside.get("list_incomplete"):
        said.append("Clusters could not be listed in every region.")
    return " ".join(said)


def path_lines(paths):
    """(title, why, how many other apps) for the worst likely path, in short plain words."""
    worst = paths[0]
    if worst["how"].startswith("the node's role"):
        role = f"Its pods can use their server's role {worst['role']}, which has harmful access"
    else:
        role = f"Its role {worst['role']} has harmful access"
    why = (f"{worst['app']} in cluster {worst['cluster']} is behind a public load balancer. "
           f"{role}: {worst['harm']}")
    others = len({(p["cluster"], p["app"]) for p in paths}) - 1
    return f"Close the path from the internet to {worst['app']}", why, others


def exposed_action(data, roles):
    by_name = {r["name"]: r for r in roles}
    harm = {n for n, r in by_name.items() if harmful(r)}
    open_ = data.get("public_services", [])
    services = [n for n, s in enumerate(open_) if s["kind"]]
    workloads = data.get("workloads", [])
    apps = [n for n, w in enumerate(workloads) if w["type"].startswith("Service account") and w["role"] in harm]
    # Most serious first, then the most recently seen.
    apps.sort(key=lambda n: workloads[n].get("seen", ""), reverse=True)
    apps.sort(key=lambda n: harm_rank(by_name[workloads[n]["role"]]))
    instances = data.get("instances", [])
    plain_servers = [i for i in instances if i.get("role") in harm and not i.get("cluster")]
    nodes = [i for i in instances if i.get("role") in harm and i.get("cluster") and i.get("public")]
    plain_servers.sort(key=lambda i: not i.get("public"))
    servers = plain_servers + nodes
    inside = data.get("kubernetes", {})
    paths = inside.get("paths", [])
    if not (services and apps) and not any(i.get("public") for i in servers) and not paths:
        return None

    # Three short lines. Ports, roles and last use are in the list behind "See them".
    open_count = len(services)
    public = sum(bool(i.get("public")) for i in servers)
    if services:
        why = count_of(open_count, "open service or ingress", "open services and ingresses")
    elif public:
        why = f"{count_of(public, 'server')} open to the internet with a role that can do harm"
    else:
        why = f"{count_of(len({p['app'] for p in paths}), 'app')} behind a public load balancer can do harm"
    named = list(dict.fromkeys(workloads[n]["app"] for n in apps))
    more = []
    short = list(dict.fromkeys(name.rsplit("/", 1)[-1] for name in named))
    if named and services:
        more.append(f"{count_of(len(named), 'app')} with harmful access: {few(short, len(named), 2)}.")
    elif named:
        more.append(f"Also {count_of(len(named), 'app')} with a role that can do harm: {few(short, len(named), 2)}. "
                    f"This check did not see if {'it is' if len(named) == 1 else 'they are'} open.")
    elif services and servers:
        more.append(f"{count_of(len(servers), 'server')} with a harmful role, {public} of them open.")
    elif services:
        more.append("No app with harmful access seen.")
    unread = unread_words(inside)
    title = "Protect what is open to the internet"
    if paths:
        title, why, others = path_lines(paths)
        more_apps = f"{count_of(others, 'more app')} {'has' if others == 1 else 'have'} a likely path. " if others else ""
        more = [f"{more_apps}Likely, not proven: nobody tried to break in."]
    elif inside.get("not_understood"):
        more.append("Some ways pods get roles were not understood, so a path may be missing.")
    elif unread:
        pass
    elif inside.get("clusters") and not any(c["not_read"] for c in inside["clusters"]):
        more.append("No likely path to harm found in the clusters read.")
    elif services:
        more.append("AWS does not show if one reaches the other.")
    if unread:
        more.append(unread)
    removable = len(inside.get("empty", []))
    if removable:
        more.append(f"{count_of(removable, 'public load balancer')} with no pods behind "
                    f"{'it' if removable == 1 else 'them'}: check and remove.")
    found = action(
        "exposed", title, why,
        "Someone breaks into an open app and uses its role.",
        [*(f"path:{n}" for n in range(len(paths))), *(f"open:{n}" for n in services), *(f"app:{n}" for n in apps),
         *(i["id"] for i in servers)], "exposure",
        ["Close what need not be open.",
         "Cut what each app's and server's role can do.",
         "Check each likely path: can that app be broken into, and does it need that role?" if paths
         else "Ask your Kubernetes team which app each open service reaches.",
         "Make a server's role keys harder to steal. Test one server first: aws ec2 modify-instance-metadata-options "
         "--instance-id ID --http-tokens required --http-put-response-hop-limit 1"])
    listed_names = [*(open_[n]["service"] or open_[n]["name"] for n in services), *named,
                    *(i["name"] or i["id"] for i in servers)]
    return {**found, "more": more, "names": listed_names, "open": services, "apps": apps,
            "servers": [i["id"] for i in servers]}


def keys_action(data):
    keys = data.get("old_keys", [])
    if not data.get("users_read", True) or not keys:
        return None
    admins = {p["user"] for p in data.get("admin_users", []) + data.get("limited_admin_users", [])}
    of_admins = sum(k["user"] in admins for k in keys)
    ages = [k["age_days"] for k in keys]
    # A young key of an ordinary user, with no sign of theft, is not worth a place on the first screen.
    if not (stolen(data) or of_admins or max(ages) > 365):
        return None
    console = [k["console_password"] for k in keys]
    login = sum(c is True for c in console)
    unknown = sum(c is None for c in console)
    logins = f"{login} with a sign-in password" if login else "none with a sign-in password"
    if unknown:
        logins = f"{logins if login else 'sign-in password'} not checked for {unknown}"
    oldest = max(ages)
    why = (f"{len(keys)} over 90 days, {sum(a > 365 for a in ages)} over 1 year, oldest "
           f"{f'{oldest / 365:.1f} years' if oldest > 365 else f'{oldest} days'}, {logins}")
    if of_admins:
        why += f". {of_admins} belong to admins"
    attack = "A leaked key works until you switch it off."
    if stolen(data):
        attack += f" Stolen keys were tried here, last on {stolen(data)}."
    return action(
        "keys", "Replace old access keys", why, attack, [k["key_ends"] for k in keys], "keys",
        ["Ask each owner what still uses the key.",
         "Make a new key, or use a role instead.",
         "Switch the old key off: aws iam update-access-key --user-name USER --access-key-id KEY_ID "
         "--status Inactive. Delete it later if nothing breaks."])


def web_action(roles):
    found = [r for r in roles if has(r, "web")]
    return found and action(
        "web", "Limit who can use web sign-in roles", f"{count_of(len(found), 'role')} with no condition on who",
        "Anyone with an account at that sign-in service takes the role.", [r["name"] for r in found], "roles",
        ["In each role's trust rule (who may use it), name the app and user allowed."])


def outside_action(roles):
    found = [r for r in roles if has(r, "outside") and harmful(r)]
    if not found:
        return None
    accounts = {n for r in found for part in ("can", "limited")
                for n in re.findall(r"\b\d{12}\b", r[part].get("outside", ""))}
    why = f"{count_of(len(found), 'role')} that can do harm"
    if accounts:
        why += f", used by {count_of(len(accounts), 'other account')}"
    full = sum("admin" in r["can"] for r in found)
    maybe = sum("admin" in r["limited"] for r in found)
    if full:
        why += f". {full} with full control"
    if maybe:
        why += f". {maybe} may have full control"
    limited = sum("outside" in r["limited"] for r in found)
    if limited:
        why += f". For {limited}, a condition may limit who can use it"
    return action(
        "outside", "Check access from other accounts", why,
        "Someone breaks into that other account and walks into yours.", [r["name"] for r in found], "roles",
        ["Check you know each account and still need it.",
         "Remove the rest from the role's trust rule (who may use it). Ask vendors to use an external ID, "
         "a shared code."])


def state_action(data):
    state = data.get("state_bucket", {})
    found = [r["role"] for r in state.get("roles", []) if r["app"]]
    maybe = sum(r["app"] and r["conditional"] for r in state.get("roles", []))
    why = f"{count_of(len(found), 'app role')} can read the Terraform state file"
    return found and action(
        "state", "Stop apps reading Terraform state", why + (f" ({maybe} may be limited)" if maybe else ""),
        "Someone breaks into the app, reads the file and takes the passwords in it.", found, "names",
        ["Remove these roles' access to the bucket. Let only Terraform and a few people read it."])


def guard_action(data):
    """Only regions where something runs, or where someone was already trying things."""
    guard = data.get("guardduty", {})
    in_use = {x.get("region") for x in data.get("instances", []) + data.get("public_services", [])}
    behind = {s.get("who") for s in data.get("signs", []) if s.get("kind") == 0} - {"", None}
    tried = {e.get("region") for e in data.get("events", [])
             if e.get("error") and (e["event"] in AI_CALLS or e["who"] in behind)}
    off = {r for r, e in guard.items() if e["status"] == "off"}
    matter = sorted(off & (in_use | tried))
    findings = {r: len(e["findings"]) for r, e in guard.items() if e["findings"]}
    if not matter and not findings:
        return None
    seen = []
    if matter:
        reasons = [(len(off & in_use), "with your servers"), (len(off & tried - in_use), "where calls were refused")]
        reasons = [(n, words) for n, words in reasons if n]
        head = f"Off in {count_of(len(matter), 'region')}"
        seen.append(f"{head} {reasons[0][1]}" if len(reasons) == 1
                    else f"{head}: " + ", ".join(f"{n} {words}" for n, words in reasons))
    if findings:
        seen.append(count_of(sum(findings.values()), "open alert"))
    return action(
        "guardduty", "Turn on threat alarms (GuardDuty)" if matter else "Read the open threat alerts",
        ". ".join(seen), "Someone uses a stolen key or server there and nobody is told.",
        matter or sorted(findings), "regions",
        ["GuardDuty warns you about stolen keys and attacks. It costs money.",
         "Turn it on in these regions: aws guardduty create-detector --enable --region REGION",
         "Read each open alert. Check if your team caused it."])


def metadata_action(data, roles):
    by_name = {r["name"]: r for r in roles}
    found = [i["id"] for i in data.get("instances", []) if i["metadata_on"] and i["profile"]
             and (i["tokens"] != "required" or (i["cluster"] and (i["hops"] or 2) > 1))
             and (i.get("public") or i["cluster"])
             and i.get("role") in by_name and harmful(by_name[i["role"]])]
    return found and action(
        "metadata", "Protect the role keys on servers",
        f"{count_of(len(found), 'server')} open to the internet or shared by pods, with a role that can do harm",
        "A hole in one app lets someone copy the server's role keys and use them.", found, "servers",
        ["A server gets its role keys from a local address, the metadata service.",
         "Test one server first, apps can break: aws ec2 modify-instance-metadata-options --instance-id ID "
         "--http-tokens required --http-put-response-hop-limit 1",
         "Set the same in the launch template, so new servers keep it."])


def shared_action(roles):
    found = [r for r in roles if has(r, "shared") and harmful(r) and way_in(r)]
    return found and action(
        "shared", "Give each app its own role",
        f"{count_of(len(found), 'role')} that can do harm, shared by several apps",
        "Someone breaks into one app and gets what all of them can do.", [r["name"] for r in found], "roles",
        ["Split the role, one app at a time."])


def actions(data, roles):
    found = [
        logging_action(data),
        full_action(roles, data["account"]),
        nodes_action(roles),
        people_action(data),
        web_action(roles),
        exposed_action(data, roles),
        state_action(data),
        keys_action(data),
        outside_action(roles),
        guard_action(data),
        metadata_action(data, roles),
        shared_action(roles),
    ]
    found = [a for a in found if a]
    # A likely path from the internet to harm comes before everything else.
    if data.get("kubernetes", {}).get("paths"):
        found.sort(key=lambda a: a["id"] != "exposed")
    return found


def key_states(data):
    """For each identity behind a sign: 'off' (every key inactive or deleted), 'active' or 'unknown'."""
    found = {}
    for a in data.get("activity", []):
        keys = a.get("keys") or {}
        states = [str(s) for k, s in keys.items() if k != "note"]
        if any(s.startswith("active") for s in states):
            found[a["who"]] = "active"
        elif keys.get("note") == "the user no longer exists" \
                or states and all(s.startswith(("inactive", "deleted")) for s in states):
            found[a["who"]] = "off"
        else:
            found[a["who"]] = "unknown"
    return found


# The break-in line looks this far back from the first sign, because an attacker is often in before it shows.
EARLY_DAYS = 7
CHANGE_VERBS = ("Create", "Put", "Update", "Attach", "Add", "Set", "Modify", "Authorize")


def is_address(text):
    """An IP address, not the name of an AWS service that made the call."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def counted_from(signs):
    """The day changes are counted from: worked out from the signs on every run. '' if no sign has a date."""
    first = min((day(s["first"]) for s in signs if s.get("first")), default="")
    return first and str(datetime.date.fromisoformat(first) - datetime.timedelta(days=EARLY_DAYS))


def made_events(data):
    """(what was made or changed that counts, how many older changes do not).

    Counted: anything by a flagged identity or from a flagged address at any time, and anything from
    EARLY_DAYS before the first sign onward.
    """
    signs = data.get("signs", [])
    since = counted_from(signs)
    flagged = {s["who"] for s in signs if s.get("who")}
    addresses = {a for s in signs for a in s.get("from", []) if is_address(a)}
    found = data.get("events", []) + [e for a in data.get("activity", []) for e in a["events"]]
    found = list({(e["time"], e["event"], e["who"], str(e["target"])): e for e in found
                  if not e["error"] and (e["event"] in IAM_EVENTS or e["event"] == "RunInstances"
                                         or e["event"].startswith(CHANGE_VERBS))}.values())
    counted = [e for e in found if e["who"] in flagged or e.get("from") in addresses or day(e["time"]) >= since]
    return counted, len(found) - len(counted)


MADE_WORDS = {"CreateUser": "new user", "CreateAccessKey": "new access key", "CreateRole": "new role",
              "CreateLoginProfile": "new sign-in password", "UpdateLoginProfile": "changed sign-in password",
              "RunInstances": "server start"}


def made_words(made):
    """'1 new user, 2 permission changes'. Each event is on the Activity tab."""
    counts = {}
    for e in made:
        other = "permission change" if e["event"] in IAM_EVENTS else "other change"
        words = MADE_WORDS.get(e["event"], other)
        counts[words] = counts.get(words, 0) + 1
    return ", ".join(count_of(n, words) for words, n in counts.items())


def search_cut_short(data):
    searches = {f"cloudtrail lookup-events {name}" for name in [*IAM_EVENTS, "for a flagged identity"]}
    return any(m["what"] in searches or m["what"].endswith("more flagged identities")
               for m in data.get("not_checked", []))


def breakin(data, age):
    """One line about signs of a break-in. Quiet only when every key behind every sign is off, nothing
    counted was made or changed, and the search for it finished."""
    signs = data.get("signs", [])
    if not signs:
        return {"state": "none", "text": "No sign of a break-in was seen. One can happen without a sign.", "how": []}
    states = key_states(data)
    behind = [states.get(s["who"], "unknown") for s in signs]
    head = f"{count_of(len(signs), 'sign')}, newest {count_of(age, 'day')} old"
    how = ["Ask the owner if they did this.",
           "If not, switch off the key: aws iam update-access-key --user-name USER --access-key-id KEY_ID "
           "--status Inactive. Then block that user or role.",
           "Keep the evidence. Do not delete anything yet.",
           "Close the way in, remove what was added, and change passwords and keys."]
    off = all(s == "off" for s in behind)
    (made, older), cut = made_events(data), search_cut_short(data)
    since = counted_from(signs)
    window = (f"since {since} ({EARLY_DAYS} days before the first sign) or by a flagged identity or address"
              if since else "at any time")
    rest = f" {count_of(older, 'older change')} {'is' if older == 1 else 'are'} in Activity." if older else ""
    earlier = " The attacker may have been in earlier than the first sign."
    if off and not made and not cut:
        return {"state": "quiet", "how": how,
                "text": f"Break-in: {head}. The keys are off or deleted. No new or changed users, keys, sign-in "
                        f"passwords, roles or policies were seen {window}, in {LOOKBACK_DAYS} days of the activity "
                        f"log (CloudTrail).{rest}{earlier} Confirm who did it."}
    why = ["A key is still active." if "active" in behind
           else "The keys are off or deleted." if off else "It is not known if access was stopped."]
    if made:
        ordered = sorted(made, key=lambda e: e["time"])
        why.append(f"Changed {window}: {made_words(ordered)}.")
    elif not cut:
        why.append(f"No change was seen {window}.")
    if cut:
        why.append("The log search did not finish, so something new may be missing.")
    return {"state": "red", "how": how, "text": f"Possible break-in: {head}. {' '.join(why)}{rest}{earlier}"}


def sign_age(data):
    """Days between the newest sign and the check."""
    newest = max((s["last"] for s in data.get("signs", [])), default="")
    if not newest:
        return 0
    return max((datetime.date.fromisoformat(day(data["time"])) - datetime.date.fromisoformat(day(newest))).days, 0)


def page_data(data, guide, assessment=""):
    roles = role_rows(data)
    signs = data.get("signs", [])
    gaps = []
    if data.get("roles_read", "all") != "all":
        gaps.append("Some roles could not be read, so role counts are not complete.")
    if not data.get("users_read", True):
        gaps.append("Users and their keys could not be read.")
    missed = not_checked(data)
    listed = actions(data, roles)
    unread = unread_words(data.get("kubernetes", {}))
    # Without the "open to the internet" row to say it, unread clusters are named above the list.
    if unread and not any(a["id"] == "exposed" for a in listed):
        gaps.append(unread)
    return {
        "account": data["account"], "identity": data["identity"], "time": data["time"],
        "regions": data["regions"], "guide": guide, "assessment": assessment,
        "scope": [plain(line) for line in data.get("scope", [])],
        "others": data.get("other_accounts", []),
        "gaps": gaps,
        "breakin": breakin(data, sign_age(data)),
        "actions": [{**a, "why": plain(a["why"]), "more": [plain(x) for x in a.get("more", [])]}
                    for a in listed],
        "signs": [{"text": plain(s["text"]), "first": day(s["first"]), "last": day(s["last"])} for s in signs],
        "identities": identity_panels(data),
        "kinds": [{"key": k, "label": label} for k, label in KINDS],
        "roles": roles,
        "roles_read": data.get("roles_read", "all"),
        "people": data.get("admin_users", []) + data.get("limited_admin_users", [])
        if data.get("users_read") and "admin_users" in data else None,
        "keys": data.get("old_keys", []) if data.get("users_read", True) else None,
        "guardduty": [{"region": region, **entry} for region, entry in data.get("guardduty", {}).items()],
        "trails": data.get("trails", []),
        "changes": change_rows(data.get("events", [])),
        "state": data.get("state_bucket", {}),
        "servers": [{**i, "images": data.get("seen", {}).get("images", {}).get(i["id"], [])}
                    for i in data.get("instances", [])],
        "open": data.get("public_services", []),
        "workloads": data.get("workloads", []),
        "kubernetes": data.get("kubernetes", {"read": False}),
        "unread": unread,
        "seen_days": data.get("seen", {}).get("days"),
        "seen_window": data.get("seen", {}).get("window", []),
        "missed": [page_words(m) for m in missed if m["what"] != "whole region" and not script_error(m)],
        "switched_off": sorted({r for m in missed if m["what"] == "whole region" for r in m["regions"]}),
        "limits": [plain(i["why"]) for i in data.get("not_checked", []) if i["what"] == "limit"],
    }


def embed(value):
    """JSON that cannot end its script element or start a new line."""
    text = json.dumps(value)
    for char in "<>&\u2028\u2029":
        text = text.replace(char, f"\\u{ord(char):04x}")
    return text


def source_hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def build(data, guide, assessment=""):
    style = (HERE / "dashboard.css").read_text()
    script = (HERE / "dashboard.js").read_text()
    policy = (f"default-src 'none'; style-src {source_hash(style)}; script-src {source_hash(script)}; "
              "base-uri 'none'; form-action 'none'")
    return "\n".join([
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="referrer" content="no-referrer">',
        "<title>AWS blast radius check (private)</title>",
        f"<style>{style}</style>",
        "</head>",
        "<body>",
        '<div id="app"><noscript>This page needs JavaScript. Read report.md instead.</noscript></div>',
        f'<script type="application/json" id="data">{embed(page_data(data, guide, assessment))}</script>',
        f"<script>{script}</script>",
        "</body>",
        "</html>",
        "",
    ])
