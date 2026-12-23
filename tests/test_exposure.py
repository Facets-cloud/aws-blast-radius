"""The exposure action leads with what is open, and "What is reachable" is split by question."""
import json
import re

from test_dashboard import browser, count, dom, listed
from test_scan import run, section
from test_workloads import account, trail
import dashboard

ACCOUNT = "111122223333"
LINE = "AWS does not show whether these services reach these apps."


def used(tmp_path):
    """The made-up account of test_workloads, with its app role used and seen taking the role."""
    data = json.loads(account(tmp_path).read_text())
    worker = data["iam get-account-authorization-details Role"]["RoleDetailList"][1]
    worker["RoleLastUsed"] = {"LastUsedDate": "2026-12-01T10:00:00+00:00", "Region": "eu-west-1"}
    data["cloudtrail lookup-events us-east-1 AssumeRoleWithWebIdentity"] = {"Events": [trail(
        "AssumeRoleWithWebIdentity", "2026-12-20T09:00:00Z", {"userName": "system:serviceaccount:pay:worker"},
        {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/pay-worker"})]}
    path = tmp_path / "used.json"
    path.write_text(json.dumps(data))
    return path


def exposed(report):
    return {a["id"]: a for a in dashboard.page_data(report, "guide")["actions"]}["exposed"]


def test_the_exposure_action_leads_with_services_then_apps_then_servers(tmp_path):
    r = run(tmp_path, used(tmp_path))
    assert r.returncode == 0, r.stderr
    found = exposed(r.json)
    assert found["why"].startswith("2 Kubernetes services and ingresses are open to the internet")
    assert "shop/web (port 443)" in found["why"] and "shop/checkout (port 8443)" in found["why"]
    apps, servers, line = found["more"]
    assert "1 app has a role that can do harm" in apps and "pay/worker (hand roles to services" in apps
    assert "seen using the role 2026-12-20" in apps
    assert "1 server outside Kubernetes has a harmful role, 1 of them open to the internet" in servers
    assert line == LINE
    assert found["count"] == len(found["rows"]) == 4  # 2 services, 1 app, 1 server
    top = section(r.md, "Five things to fix first")
    assert "pay/worker" in top and LINE in top


def test_the_role_last_use_comes_from_the_iam_read_and_is_never_guessed(tmp_path):
    r = run(tmp_path, used(tmp_path))
    worker = next(x for x in r.json["roles"] if x["role"] == "pay-worker")
    assert worker["last_used"] == {"date": "2026-12-01", "region": "eu-west-1"}
    app = next(w for w in r.json["workloads"] if w["app"] == "pay/worker")
    assert app["role_last_used"] == worker["last_used"]
    assert not [c for c in r.calls if c[1] in ("get-role", "generate-service-last-accessed-details")]
    # Not seen in CloudTrail: the role's own last use is given, and called the role's.
    app["seen"] = ""
    assert "role last used 2026-12-01" in exposed(r.json)["more"][0]
    # One app name with two harmful roles is one app, and the count of rows is explained.
    two = {**r.json, "workloads": r.json["workloads"] + [{**app, "role": "legacy-web"}]}
    assert "1 app has a role that can do harm (2 app and role pairs)" in exposed(two)["more"][0]
    # A report from an older scan has neither.
    del app["role_last_used"]
    assert "last used" not in exposed(r.json)["more"][0]


@browser
def test_reachable_is_split_and_loses_nothing(tmp_path):
    r = run(tmp_path, used(tmp_path))
    page = tmp_path / "out" / "report.html"
    shown = dom(page, tmp_path / "profile", "#fix=exposed")
    assert count(shown, "exposed") == listed(shown) == 4
    assert "[object" not in shown and shown.count(LINE) >= 2, "the lines are text on the list and its own view"
    # A long image list is counted in the row and listed when the row is opened.
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    data["seen"]["images"] = {"i-0aaa": [f"made/up:v{n}" for n in range(9)]}
    many = tmp_path / "many.html"
    many.write_text(dashboard.build(data, "guide"))
    row = re.search(r'<tr class="server-row">.*?</tr>', dom(many, tmp_path / "many")).group()
    assert "9 images" in row and "made/up:v8" not in row
    reach = shown[shown.index('id="panel-reach"'):shown.index('id="panel-activity"')]
    assert reach.index('data-view="open"') < reach.index('data-view="apps"') < reach.index('data-view="servers"')
    assert [reach.count(f'class="{kind}-row"') for kind in ("open", "app", "server")] == [2, 1, 1]
    assert "Not known" not in reach and "8443" in reach and "k8s-shop" in reach and "i-0aaa" in reach
    assert "Role last used" in reach and "2026-12-01" in reach and "2026-12-20" in reach
    # An older report has no last-used dates: no empty column, and it says why.
    data = r.json
    for row in data["roles"] + data["workloads"]:
        row.pop("last_used", None), row.pop("role_last_used", None)
    page.write_text(dashboard.build(data, "guide"))
    old = dom(page, tmp_path / "old")
    assert "Role last used</th>" not in old and "did not keep when roles were last used" in old
