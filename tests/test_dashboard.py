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

CHROME = next((p for p in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                           shutil.which("chromium") or "", shutil.which("google-chrome") or "")
               if p and Path(p).exists()), None)
browser = pytest.mark.skipif(CHROME is None, reason="needs Chrome or Chromium")


def dom(page, profile):
    """The page after its script has run. Nothing outside this machine can be reached."""
    done = subprocess.run(
        [CHROME, "--headless", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}",
         "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--virtual-time-budget=3000",
         "--dump-dom", Path(page).as_uri()],
        capture_output=True, text=True, timeout=60)
    return done.stdout


def tile(html, name):
    return int(re.search(rf'data-tile="{name}".*?class="n">(\d+)<', html, re.S).group(1))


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
    assert r.returncode == 0 and tile(shown, "full") == 1
    assert "&lt;img" in shown, "the name is shown as text"
    assert not re.search(r"<img\b", shown) and hits == []


@browser
@pytest.mark.parametrize("fixture", ["risky", "breakin"])
def test_tile_counts_match_report_json(tmp_path, fixture):
    r = run(tmp_path, fixture)
    shown = dom(tmp_path / "out" / "report.html", tmp_path / "profile")
    roles = r.json["roles"]
    assert tile(shown, "signs") == len(r.json["signs"])
    assert tile(shown, "full") == sum("admin" in x["risks"] for x in roles)
    assert tile(shown, "outside") == sum("outside" in x["risks"] for x in roles)
    assert tile(shown, "keys") == len(r.json["old_keys"])
    assert tile(shown, "guardduty") == sum(e["status"] == "off" for e in r.json["guardduty"].values())
    missed = {(i["what"], i["why"]) for i in r.json["not_checked"] if i["what"] != "limit"}
    assert tile(shown, "missed") == len(missed)


@browser
def test_300_roles_stay_quick_and_grouped(tmp_path):
    roles = [made_up_role(f"role-{n:03d}", ["iam:*"] if n % 3 else ["s3:GetObject"], outside=n % 2 == 0)
             for n in range(300)]
    run(tmp_path, variant(tmp_path, "tidy", {
        "iam get-account-authorization-details Role": {"RoleDetailList": roles}}))
    started = time.time()
    shown = dom(tmp_path / "out" / "report.html", tmp_path / "profile")
    assert time.time() - started < 15 and tile(shown, "full") == 200
    assert shown.count('class="role-row"') < 60, "grouped, not 300 rows at once"


def test_preflight_shows_account_before_reading_iam(tmp_path):
    r = run(tmp_path, "risky", "--preflight", confirm=False)
    assert r.returncode == 0 and "111122223333" in r.stdout and "us-east-1" in r.stdout
    assert {c[1] for c in r.calls} == {"get-caller-identity", "describe-regions"}
