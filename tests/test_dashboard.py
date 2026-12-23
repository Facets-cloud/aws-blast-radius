"""report.html is opened in a real headless browser. Account text is untrusted."""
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
        "iam get-account-authorization-details Role": {"RoleDetailList": [made_up_role(hostile, ["iam:*"])]}}))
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
def test_see_them_lists_as_many_rows_as_the_action_says(tmp_path, fixture):
    r = run(tmp_path, fixture)
    page = tmp_path / "out" / "report.html"
    public = sum(i["public"] for i in r.json["instances"])
    expected = {"full": sum("admin" in x["risks"] or "admin" in x["limited"] for x in r.json["roles"]),
                "exposed": public, "keys": len(r.json["old_keys"])}
    for name, rows in expected.items():
        shown = dom(page, tmp_path / name, f"#fix={name}")
        assert rows and count(shown, name) == rows == listed(shown), name


@browser
def test_300_roles_stay_quick_and_paged(tmp_path):
    roles = [made_up_role(f"role-{n:03d}", ["iam:*"] if n % 3 else ["s3:GetObject"], outside=n % 2 == 0)
             for n in range(300)]
    run(tmp_path, variant(tmp_path, "tidy", {
        "iam get-account-authorization-details Role": {"RoleDetailList": roles}}))
    started = time.time()
    shown = dom(tmp_path / "out" / "report.html", tmp_path / "profile", "#fix=full")
    assert time.time() - started < 15 and count(shown, "full") == 200
    assert listed(shown) == 25, "one page, not 200 rows at once"


def made_up_report(tmp_path, **changes):
    """report.json of the break-in account, with parts replaced."""
    return {**run(tmp_path, "breakin").json, **changes}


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
    # A sign on a server role has no key to switch off, so it always stays red.
    assert dashboard.page_data(data, "guide")["breakin"]["state"] == "red"
    data["signs"] = [s for s in data["signs"] if s["who"]]
    assert dashboard.page_data(data, "guide")["breakin"]["state"] == state


def test_preflight_shows_account_before_reading_iam(tmp_path):
    r = run(tmp_path, "risky", "--preflight", confirm=False)
    assert r.returncode == 0 and "111122223333" in r.stdout and "us-east-1" in r.stdout
    assert {c[1] for c in r.calls} == {"get-caller-identity", "describe-regions"}
