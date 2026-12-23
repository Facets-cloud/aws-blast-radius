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
            "grants": r.get("grants", []),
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


def verdict(data, full, people, missed):
    signs = data.get("signs", [])
    if signs:
        first, last = day(min(s["first"] for s in signs)), day(max(s["last"] for s in signs))
        when = first if first == last else f"{first} to {last}"
        return f"Check for a break-in first. There are {len(signs)} signs, dated {when}."
    if full or people:
        who = [f"{full} role{'s' if full != 1 else ''}"] if full else []
        who += [f"{people} {'people' if people != 1 else 'person'}"] if people else []
        return f"No sign of a break-in was seen. {' and '.join(who)} can take full control of the account."
    return (f"The checks that ran saw no sign of a break-in and nothing with full control. "
            f"{missed} thing{'s were' if missed != 1 else ' was'} not checked.")


def tiles(data, roles, missed):
    def tile(key, n, label, note="", tab="roles", only="", alarm=False):
        return {"id": key, "n": n, "label": label, "note": note, "tab": tab, "filter": only,
                "alarm": bool(alarm and n and n != "?")}

    def count(kind, field="can"):
        return sum(kind in r[field] for r in roles) if data.get("roles") is not None else "?"

    full, maybe = count("admin"), count("admin", "limited")
    users_known = data.get("users_read", False) and "admin_users" in data
    people = len(data["admin_users"]) if users_known else "?"
    more_people = len(data.get("limited_admin_users", []))
    guard = data.get("guardduty", {})
    off = sum(e["status"] == "off" for e in guard.values())
    unknown = sum(e["status"] == "not checked" for e in guard.values())
    signs = len(data.get("signs", []))
    return [
        tile("signs", signs, "Signs of a break-in", "" if signs else "in the checks that ran", "signs",
             alarm=True),
        tile("full", full, "Roles with full control",
             f"{maybe} more may be limited" if maybe and maybe != "?" else "", only="full", alarm=True),
        tile("people", people, "People with full control",
             "not checked" if people == "?" else f"{more_people} more may be limited" if more_people else "",
             "people", alarm=True),
        tile("outside", count("outside"), "Roles outside accounts can use", only="outside"),
        tile("keys", len(data.get("old_keys", [])) if data.get("users_read", True) else "?",
             "Access keys over 90 days old", "", "keys"),
        tile("guardduty", off, "Regions with GuardDuty off",
             f"{len(guard) - off - unknown} of {len(guard)} on"
             + (f", {unknown} not checked" if unknown else ""), "guardduty"),
        tile("missed", len(missed), "Things not checked", "", "missed"),
    ]


def page_data(data, guide):
    roles = role_rows(data)
    missed = not_checked(data)
    full = sum("admin" in r["can"] for r in roles)
    people = len(data.get("admin_users", []))
    signs = data.get("signs", [])
    newest = max((s["last"] for s in signs), default="")
    return {
        "account": data["account"], "identity": data["identity"], "time": data["time"],
        "regions": data["regions"], "guide": guide,
        "scope": [plain(line) for line in data.get("scope", [])],
        "others": data.get("other_accounts", []),
        "verdict": verdict(data, full, people, len(missed)),
        "age": (datetime.date.fromisoformat(day(data["time"])) - datetime.date.fromisoformat(day(newest))).days
        if newest else None,
        "tiles": tiles(data, roles, missed),
        "top": [{**t, "title": plain(t["title"]), "why": plain(t["why"])} for t in data.get("top", [])],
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
        "missed": missed,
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
