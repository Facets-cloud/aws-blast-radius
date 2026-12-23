"""report.html is opened in a real headless browser. Account text is untrusted."""
import datetime
import http.server
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

from test_scan import made_up_role, run, variant
import dashboard

CHROME = next((p for p in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                           shutil.which("chromium") or "", shutil.which("google-chrome") or "")
               if p and Path(p).exists()), None)
browser = pytest.mark.skipif(CHROME is None, reason="needs Chrome or Chromium")


def dom(page, profile, view=""):
    """The page after its script has run. Nothing outside this machine can be reached."""
    done = subprocess.run(
        [CHROME, "--headless", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}",
         "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--virtual-time-budget=3000",
         "--dump-dom", Path(page).as_uri() + view],
        capture_output=True, text=True, timeout=60)
    return done.stdout


def count(html, name):
    """How many rows the action says it has; 0 if the action is not on the page."""
    found = re.search(rf'data-action="{name}" data-count="(\d+)"', html)
    return int(found.group(1)) if found else 0


def listed(html):
    """Rows in the list opened under an action."""
    return len(re.findall(r'<tr class="listed', html))


@browser
def test_hostile_names_stay_text_and_nothing_is_requested(tmp_path):
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    hostile = f'</script><script>fetch("{url}/a")</script><img src="{url}/b" onerror=alert(1)>\u2028'
    r = run(tmp_path, variant(tmp_path, "risky", {
        "iam get-account-authorization-details Role": {"RoleDetailList": [made_up_role(hostile, ["iam:*"], outside=True)]}}))
    page = tmp_path / "out" / "report.html"
    assert page.stat().st_mode & 0o777 == 0o600
    text = page.read_text()
    assert "default-src 'none'" in text and "unsafe" not in text.split("<style>")[0]
    assert hostile[:20] not in text and "\u2028" not in text
    shown = dom(page, tmp_path / "profile")
    server.shutdown()
    assert r.returncode == 0 and count(shown, "full") == 1
    assert "&lt;img" in shown, "the name is shown as text"
    assert not re.search(r"<img\b", shown) and hits == []


@browser
@pytest.mark.parametrize("fixture", ["risky", "breakin"])
def test_see_them_opens_a_tab_with_as_many_rows_and_a_way_back(tmp_path, fixture):
    r = run(tmp_path, fixture)
    page = tmp_path / "out" / "report.html"
    exposed = next(a for a in dashboard.page_data(r.json, "guide")["actions"] if a["id"] == "exposed")
    expected = {"full": sum("admin" in x["risks"] for x in r.json["roles"]), "exposed": len(exposed["rows"]),
                "keys": len(r.json["old_keys"])}
    for name, rows in expected.items():
        shown = dom(page, tmp_path / name, f"#fix={name}")
        assert rows and count(shown, name) == rows == listed(shown), name
        assert 'id="panel-fix" tabindex="-1" role="tabpanel" aria-label="Fix first" hidden' in shown, name
        assert "Back to Fix first" in shown, name


@browser
def test_300_roles_stay_quick_and_all_listed(tmp_path):
    roles = [made_up_role(f"role-{n:03d}", ["iam:*"] if n % 3 else ["s3:GetObject"], outside=True)
             for n in range(300)]
    run(tmp_path, variant(tmp_path, "tidy", {
        "iam get-account-authorization-details Role": {"RoleDetailList": roles}}))
    started = time.time()
    shown = dom(tmp_path / "out" / "report.html", tmp_path / "profile", "#fix=full")
    assert time.time() - started < 15 and count(shown, "full") == 200
    assert listed(shown) == 200 and 'class="pager"' not in shown, "the whole list, no pages"


def made_up_report(tmp_path, **changes):
    """report.json of the break-in account, with parts replaced."""
    return {**run(tmp_path, "breakin").json, **changes}


def test_threat_alarms_are_suggested_only_for_regions_in_use_or_tried(tmp_path):
    data = made_up_report(tmp_path)
    off = {"status": "off", "findings": []}
    data["guardduty"] = {"us-east-1": off, "ap-south-1": off, "eu-north-1": off}
    data["public_services"] = []
    for server in data["instances"]:
        server["region"] = "us-east-1"
    data["events"] = [{**data["events"][0], "event": "Converse", "error": "AccessDenied", "region": "ap-south-1"}]
    actions = {a["id"]: a for a in dashboard.page_data(data, "guide")["actions"]}
    assert actions["guardduty"]["rows"] == ["ap-south-1", "us-east-1"]
    data["instances"], data["events"] = [], []
    assert "guardduty" not in [a["id"] for a in dashboard.page_data(data, "guide")["actions"]]


def test_an_action_needs_a_way_in_and_states_the_attack(tmp_path):
    data = made_up_report(tmp_path)
    full = next(r for r in data["roles"] if "admin" in r["risks"])
    full.update(used_by_app=False, internet_facing=False,
                trusted_by=[{"who": "arn:aws:iam::111122223333:user/sam", "conditions": []}])
    for role in data["roles"]:
        if role["internet_facing"]:
            role["risks"] = {"any_resource": "x"}
    data["public_services"] = []
    page = dashboard.page_data(data, "guide")
    ids = [a["id"] for a in page["actions"]]
    assert "full" not in ids and "exposed" not in ids
    assert all(a["why"] and a["attack"] for a in page["actions"])
    full["trusted_by"] = [{"who": "codebuild.amazonaws.com", "conditions": []}]
    actions = {a["id"]: a for a in dashboard.page_data(data, "guide")["actions"]}
    assert actions["full"]["rows"] == [full["role"]]


def test_group_admins_old_keys_and_exposed_servers_are_actions(tmp_path):
    people = [{"user": f"person-{n}", "how": ["*"], "groups": ["admin"], "own_policy": False,
               "policies": ["AdministratorAccess"], "limited": "x", "reasons": ["a Deny rule with a condition"]}
              for n in range(9)]
    page = dashboard.page_data(made_up_report(tmp_path, admin_users=[], limited_admin_users=people), "guide")
    actions = {a["id"]: a for a in page["actions"]}
    assert actions["people"]["count"] == 9
    assert actions["people"]["why"].startswith("9 people, all through 1 group")
    assert "may be limited" in actions["people"]["why"]
    order = [a["id"] for a in page["actions"]]
    wanted = ["full", "people", "exposed", "keys"]
    assert [i for i in order if i in wanted] == wanted
    assert all(a["how"] for a in page["actions"])


@pytest.mark.parametrize("keys, state", [
    ({"E001": "inactive, used in these events", "E002": "deleted, used in these events"}, "quiet"),
    ({"note": "the user no longer exists"}, "quiet"),
    ({"E001": "inactive, used in these events", "E002": "active, not seen in these events"}, "red"),
    ({"note": "could not be checked"}, "red"),
    (None, "red"),
    ({}, "red"),
])
def test_break_in_is_quiet_only_when_every_key_is_off(tmp_path, keys, state):
    data = made_up_report(tmp_path)
    for activity in data["activity"]:
        activity["keys"] = keys
        activity["events"] = [e for e in activity["events"] if e["event"] == "InvokeModel"]
    data["events"] = [e for e in data["events"] if e["event"] == "InvokeModel"]
    # A sign on a server role has no key to switch off, so it always stays red.
    assert dashboard.page_data(data, "guide")["breakin"]["state"] == "red"
    data["signs"] = [s for s in data["signs"] if s["who"]]
    assert dashboard.page_data(data, "guide")["breakin"]["state"] == state


def test_break_in_stays_loud_if_anything_was_made_even_with_keys_off(tmp_path):
    data = made_up_report(tmp_path)
    data["signs"] = [s for s in data["signs"] if s["who"]]
    for activity in data["activity"]:
        activity["keys"] = {"E001": "inactive, used in these events"}
        activity["events"] = []
    first = min(s["first"] for s in data["signs"])[:10]
    start = str(datetime.date.fromisoformat(first) - datetime.timedelta(days=7))
    made = next(e for e in data["events"] if e["event"] == "CreateRole")  # by someone else, not the flagged user
    old = {**made, "time": "2026-10-01T09:00:00Z", "from": "198.51.100.200"}
    recent = {**old, "time": f"{start}T00:00:01Z"}
    flagged_user = data["signs"][0]["who"]
    bad_address = next(a for s in data["signs"] for a in s["from"])
    quiet = {**recent, "event": "InvokeModel"}
    for events, flagged, state in (
            ([recent], [], "red"),                                   # from 7 days before the first sign
            ([old], [], "quiet"),                                    # older, and nobody flagged
            ([{**old, "who": flagged_user}], [], "red"),             # a flagged identity, any time
            ([{**old, "from": bad_address}], [], "red"),             # a flagged address, any time
            ([quiet], [{**recent, "event": "RunInstances"}], "red"),
            ([quiet], [{**old, "who": flagged_user, "event": "PutBucketPolicy"}], "red"),
            ([{**recent, "error": "AccessDenied"}], [], "quiet")):
        data["events"], data["activity"][0]["events"] = events, flagged
        line = dashboard.page_data(data, "guide")["breakin"]
        assert line["state"] == state, (events, flagged, line["text"])
        assert start in line["text"] and "earlier than the first sign" in line["text"], line["text"]
    data["events"] = [old, {**old, "event": "CreateUser"}]
    data["activity"][0]["events"] = []
    line = dashboard.page_data(data, "guide")["breakin"]
    assert "2 older changes are in Activity" in line["text"], line["text"]
    assert "90 days" in line["text"] and "users, keys" in line["text"], "quiet says what was searched"
    # A log search that did not finish cannot show that nothing was made.
    data["not_checked"] = [{"what": "cloudtrail lookup-events CreateUser", "region": "us-east-1", "why": "refused"}]
    assert dashboard.page_data(data, "guide")["breakin"]["state"] == "red"


def test_full_control_anyone_inside_could_take_is_suggested_and_says_so(tmp_path):
    data = made_up_report(tmp_path)
    full = next(r for r in data["roles"] if "admin" in r["risks"])
    full.update(used_by_app=False, internet_facing=False)

    def found(who, conditions=()):
        full["trusted_by"] = [{"who": who, "conditions": list(conditions)}]
        return {a["id"]: a for a in dashboard.page_data(data, "guide")["actions"]}.get("full")

    action = found("arn:aws:iam::111122223333:root")
    assert action["rows"] == [full["role"]]
    assert "sts:AssumeRole" in action["why"] and "stolen key" in action["why"]
    assert found("111122223333")
    # A condition (such as MFA), or one named person, is not "anyone".
    assert not found("arn:aws:iam::111122223333:root", ["needs MFA"])
    assert not found("arn:aws:iam::111122223333:user/sam")


def test_first_screen_reads_plainly_when_one_role_and_no_service(tmp_path):
    r = run(tmp_path, "risky")
    actions = {a["id"]: a for a in dashboard.page_data(r.json, "guide")["actions"]}
    assert actions["full"]["why"] == "1 role with full control is used by an AWS service (codebuild)"
    # With no open service, the line says what is open, not what is missing.
    exposed = actions["exposed"]
    assert exposed["why"] == "1 server open to the internet with a role that can do harm"
    assert exposed["more"] == ["Also 2 apps with a role that can do harm: cart, worker. "
                               "This check did not see if they are open."]


def test_preflight_shows_account_before_reading_iam(tmp_path):
    r = run(tmp_path, "risky", "--preflight", confirm=False)
    assert r.returncode == 0 and "111122223333" in r.stdout and "us-east-1" in r.stdout
    assert {c[1] for c in r.calls} == {"get-caller-identity", "describe-regions", "list-clusters"}
