"""Builds report.html, one self-contained page, from the same data as report.json.

Account text is untrusted. It goes into the page only as escaped JSON, and
dashboard.js writes it with textContent. The page's security policy allows no
network at all.
"""
import base64
import datetime
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Filters on the roles table, and the words for each kind of access. Most serious first.
KINDS = [
    # (key, short label, "these roles ...")
    ("admin", "Full control", "can take full control"),
    ("web", "Any web sign-in token", "can be used with any web sign-in token"),
    ("outside", "Used from outside the account", "can be used from outside the account"),
    ("passrole", "Hand roles to services", "can hand roles to AWS services"),
    ("files", "Read any S3 file", "can read files in any S3 bucket"),
    ("secrets", "Read secrets", "can read secrets"),
    ("secret_named", "Read named secrets only", "can read named secrets"),
    ("backups", "Copy or restore backups", "can copy or restore backups"),
    ("except", "Everything except a list", "allow everything except a list"),
    ("wildcard", "All actions of some services", "have all actions of some services"),
    ("shared", "Shared by apps", "are shared by several apps"),
    ("any_resource", "Change any resource of some kinds", "can change any resource of some kinds"),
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


def script_error(item):
    """A request this script got wrong that only loses a label. It stays in report.json and report.md."""
    return item["what"].endswith("describe-tags") and "ParamValidation" in item["why"]


def role_rows(data):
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
            "boundary": r.get("boundary", False),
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
            next_steps.append(f"If you cannot explain these events, deactivate the access key ending "
                              f"{', '.join(live)} now.")
        next_steps.append("Ask the owner of this identity whether they expected each event below.")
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
# The first screen is a list of actions, each with its own numbers, rows and fix steps.
# Their order is fixed here, most urgent first. An action with no rows is left out.


def count_of(n, one, many=None):
    return f"{n} {one if n == 1 else many or one + 's'}"


def action(key, title, why, rows, kind, how):
    return {"id": key, "title": title, "why": why, "count": len(rows), "kind": kind, "rows": rows, "how": how}


def has(role, kind):
    return kind in role["can"] or kind in role["limited"]


def logging_action(data):
    off = [t["name"] for t in data.get("trails", []) if t["logging"] is False]
    return off and action(
        "logging", "Turn CloudTrail logging back on", f"{count_of(len(off), 'trail')} not recording", off, "names",
        ["Ask your team who stopped it and why. An attacker may do this to hide.",
         "Turn it on: aws cloudtrail start-logging --name TRAIL"])


def full_action(roles):
    sure = [r for r in roles if "admin" in r["can"]]
    maybe = [r for r in roles if "admin" in r["limited"]]
    main = sure or maybe
    if not main:
        return None
    parts = [f"{sum(r['used'] for r in main)} used by a server or pod",
             f"{sum(has(r, 'outside') for r in main)} open to outside accounts",
             f"{sum(not r['used'] for r in main)} with no server or pod seen"]
    why = f"{count_of(len(main), 'role')}: {', '.join(parts)}"
    if sure and maybe:
        why += f". {len(maybe)} more may be limited"
    elif maybe:
        why += ". All may be limited by a Deny rule, a condition or a boundary"
    return action(
        "full", "Take full control away from roles" if sure else "Check roles that may have full control", why,
        [r["name"] for r in sure + maybe], "roles",
        ["Start with roles on servers that can be reached from the internet. Change one role at a time.",
         "See what a role has really used: aws iam generate-service-last-accessed-details --arn ROLE_ARN, "
         "then aws iam get-service-last-accessed-details --job-id JOB_ID",
         "No server or pod seen does not prove a role is unused: Lambda and ECS were not read. "
         "Check its last use before you remove it.",
         "Write a smaller policy (IAM Access Analyzer can draft one from CloudTrail) and ask the team "
         "that owns the app.",
         "Test in staging, then change production while the team watches. Keep the old policy to restore."])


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
           else f"{through} only through a group" if through else "through their own policies")
    why = f"{count_of(len(found), 'person', 'people')}, {how}"
    if limited:
        reasons = " and ".join(sorted({r for p in limited for r in p["reasons"]}))
        some = "" if len(limited) == len(found) else f"{len(limited)} of them "
        why += f" ({some}may be limited by {reasons})"
    return action(
        "people", "Check who needs to be an admin", why, [p["user"] for p in found], "people",
        ["Ask each person whether they need full control for daily work.",
         "Take the others out of the admin group, or remove their admin policy, and give them a smaller one.",
         "Where a Deny rule has a condition, read it and test whether it really stops full control."])


def exposed_action(data, roles):
    servers = data.get("instances", [])
    public = [i for i in servers if i.get("public")]
    if not public:
        return None
    by_name = {r["name"]: r for r in roles}
    used = [by_name[n] for n in sorted({i.get("role", "") for i in public}) if n in by_name]
    found = []
    for kind, one, many in [("admin", "has full control", "have full control"),
                            ("secrets", "reads secrets or parameters", "read secrets or parameters"),
                            ("secret_named", "reads only named secrets", "read only named secrets")]:
        sure = sum(kind in r["can"] for r in used)
        maybe = sum(kind in r["limited"] for r in used)
        if sure:
            found.append(f"{sure} of their roles {one if sure == 1 else many}")
        if maybe:
            found.append(f"{maybe} of their roles may {many} (may be limited)")
    why = (f"{len(public)} of {count_of(len(servers), 'server')} reachable from the internet. "
           f"{'. '.join(found) or 'None of their roles was flagged for full control or secrets'}. "
           "Ports not checked")
    return action(
        "exposed", "Protect servers open to the internet", why, [i["id"] for i in public], "servers",
        ["Check that each one needs to be reachable. Read its security group rules: this check did not.",
         "Cut what its role can do: an attacker who gets into the app gets the role.",
         "Require version 2 of the metadata service with hop limit 1. Test on one server first, apps can "
         "break: aws ec2 modify-instance-metadata-options --instance-id ID --http-tokens required "
         "--http-put-response-hop-limit 1"])


def keys_action(data):
    keys = data.get("old_keys", [])
    if not data.get("users_read", True) or not keys:
        return None
    ages = [k["age_days"] for k in keys]
    console = [k["console_password"] for k in keys]
    login = sum(c is True for c in console)
    unknown = sum(c is None for c in console)
    logins = f"{login} with console login" if login else "none with console login"
    if unknown:
        logins = f"{logins if login else 'console login'} not checked for {unknown}"
    oldest = max(ages)
    why = (f"{len(keys)} over 90 days, {sum(a > 365 for a in ages)} over 1 year, oldest "
           f"{f'{oldest / 365:.1f} years' if oldest > 365 else f'{oldest} days'}, {logins}")
    return action(
        "keys", "Replace old access keys", why, [k["key_ends"] for k in keys], "keys",
        ["Ask the owner of each key what still uses it. The IAM credential report shows when it was last used.",
         "Make a new key, or better use a role, and move the app to it.",
         "Switch the old key off first: aws iam update-access-key --user-name USER --access-key-id KEY_ID "
         "--status Inactive. Delete it after nothing has failed."])


def roles_action(roles, key, kind, title, why, how):
    found = [r for r in roles if has(r, kind)]
    return found and action(key, title, why(found), [r["name"] for r in found], "roles", how)


def outside_why(found):
    why = count_of(len(found), "role")
    full = sum("admin" in r["can"] for r in found)
    maybe = sum("admin" in r["limited"] for r in found)
    if full:
        why += f", {full} with full control"
    if maybe:
        why += f", {maybe} that may have full control"
    limited = sum("outside" in r["limited"] for r in found)
    return why + (f". For {limited}, a condition may limit who can use it" if limited else "")


def state_action(data):
    state = data.get("state_bucket", {})
    found = [r["role"] for r in state.get("roles", []) if r["app"]]
    maybe = sum(r["app"] and r["conditional"] for r in state.get("roles", []))
    why = f"{count_of(len(found), 'app role')} can read the Terraform state bucket"
    return found and action(
        "state", "Stop apps reading Terraform state", why + (f" ({maybe} may be limited)" if maybe else ""),
        found, "names",
        ["State can hold passwords and keys in plain text.",
         "Remove the bucket from these roles. Let only the Terraform pipeline and a few named people read it."])


def guard_action(data):
    guard = data.get("guardduty", {})
    off = [r for r, e in guard.items() if e["status"] == "off"]
    findings = {r: len(e["findings"]) for r, e in guard.items() if e["findings"]}
    on = sum(e["status"] == "on" for e in guard.values())
    unknown = sum(e["status"] == "not checked" for e in guard.values())
    unread = sum(e.get("findings_checked") is False for e in guard.values())
    if not off and not findings:
        return None
    why = f"On in {on} of {count_of(len(guard), 'region')}, {count_of(sum(findings.values()), 'open finding')} there"
    why += f". {unknown} not checked" if unknown else ""
    why += f". Findings not read in {unread}" if unread else ""
    return action(
        "guardduty", "Turn on threat detection (GuardDuty)" if off else "Read the open GuardDuty findings", why,
        off or list(findings), "regions",
        ["GuardDuty is the AWS service that looks for stolen credentials. It costs money and works one region "
         "at a time.",
         "Turn it on in each region, including ones you do not use: aws guardduty create-detector --enable "
         "--region REGION",
         "Read each open finding and confirm whether your team caused it."])


def metadata_action(data):
    found = [i["id"] for i in data.get("instances", []) if i["metadata_on"] and i["profile"]
             and (i["tokens"] != "required" or (i["cluster"] and (i["hops"] or 2) > 1))]
    return found and action(
        "metadata", "Make server roles harder to steal",
        f"{count_of(len(found), 'server')} allow version 1 of the metadata service or a hop limit above 1", found,
        "servers",
        ["The metadata service hands a server its role. Old software may still use version 1.",
         "Test on one server first, apps can break: aws ec2 modify-instance-metadata-options --instance-id ID "
         "--http-tokens required --http-put-response-hop-limit 1",
         "Set the same in the launch template, so new servers keep it."])


def actions(data, roles):
    found = [
        logging_action(data),
        full_action(roles),
        people_action(data),
        roles_action(roles, "web", "web", "Limit who can sign in to web roles",
                     lambda f: f"{count_of(len(f), 'role')} can be used with any web sign-in token",
                     ["Add a condition to each trust rule that names the audience and the subject allowed."]),
        exposed_action(data, roles),
        state_action(data),
        keys_action(data),
        roles_action(roles, "outside", "outside", "Confirm outside access", outside_why,
                     ["Confirm you know each outside account and still need it.",
                      "Remove the others from the role's trust rules. For a vendor, require an external ID."]),
        guard_action(data),
        metadata_action(data),
        roles_action(roles, "shared", "shared", "Give each app its own role",
                     lambda f: f"{count_of(len(f), 'role')} shared by several apps",
                     ["A shared role has the access of every app that uses it. Split it, one app at a time."]),
    ]
    return [a for a in found if a]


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


def breakin(data, age):
    """One line about signs of a break-in. Quiet only when every key behind every sign is off."""
    signs = data.get("signs", [])
    if not signs:
        return {"state": "none", "text": "The checks that ran saw no sign of a break-in. One can happen without "
                                         "a sign.", "how": []}
    states = key_states(data)
    behind = [states.get(s["who"], "unknown") for s in signs]
    head = f"{count_of(len(signs), 'sign')}, newest {count_of(age, 'day')} old at this check"
    how = ["Ask the owner of each identity whether they expected these events.",
           "If nobody did, stop the access first: aws iam update-access-key --user-name USER --access-key-id "
           "KEY_ID --status Inactive, then add a policy that denies everything to that user or role.",
           "Keep the evidence. Do not delete servers or users yet.",
           "Then fix the way in, remove what was created and make new credentials."]
    if all(s == "off" for s in behind):
        return {"state": "quiet", "how": how,
                "text": f"Break-in: {head}. The keys are inactive or deleted. Confirm who did it."}
    why = "A key behind them is still active." if "active" in behind else \
        "It is not known whether the access behind them has been stopped."
    return {"state": "red", "how": how, "text": f"Possible break-in: {head}. {why}"}


def page_data(data, guide):
    roles = role_rows(data)
    signs = data.get("signs", [])
    newest = max((s["last"] for s in signs), default="")
    age = max((datetime.date.fromisoformat(day(data["time"])) - datetime.date.fromisoformat(day(newest))).days,
              0) if newest else 0
    gaps = []
    if data.get("roles_read", "all") != "all":
        gaps.append("Not every role or policy could be read, so role counts are not complete.")
    if not data.get("users_read", True):
        gaps.append("IAM users and their access keys could not be read.")
    missed = not_checked(data)
    return {
        "account": data["account"], "identity": data["identity"], "time": data["time"],
        "regions": data["regions"], "guide": guide,
        "scope": [plain(line) for line in data.get("scope", [])],
        "others": data.get("other_accounts", []),
        "gaps": gaps,
        "breakin": breakin(data, age),
        "actions": actions(data, roles),
        "signs": [{"text": plain(s["text"]), "first": day(s["first"]), "last": day(s["last"])} for s in signs],
        "identities": identity_panels(data),
        "kinds": [{"key": k, "label": label, "these": these} for k, label, these in KINDS],
        "roles": roles,
        "roles_read": data.get("roles_read", "all"),
        "people": data.get("admin_users", []) + data.get("limited_admin_users", [])
        if data.get("users_read") and "admin_users" in data else None,
        "keys": data.get("old_keys", []) if data.get("users_read", True) else None,
        "guardduty": [{"region": region, **entry} for region, entry in data.get("guardduty", {}).items()],
        "trails": data.get("trails", []),
        "changes": change_rows(data.get("events", [])),
        "state": data.get("state_bucket", {}),
        "servers": data.get("instances", []),
        "workloads": data.get("workloads", []),
        "seen_days": data.get("seen", {}).get("days"),
        "seen_window": data.get("seen", {}).get("window", []),
        "missed": [m for m in missed if m["what"] != "whole region" and not script_error(m)],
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


def build(data, guide):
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
        f'<script type="application/json" id="data">{embed(page_data(data, guide))}</script>',
        f"<script>{script}</script>",
        "</body>",
        "</html>",
        "",
    ])
