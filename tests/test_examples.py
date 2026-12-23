"""The examples are what the script writes from the made-up accounts, never edited by hand."""
import os
import re
import subprocess
import sys

from test_scan import ROOT


def test_examples_are_up_to_date(tmp_path):
    subprocess.run([sys.executable, "-B", str(ROOT / "examples" / "build.py"), str(tmp_path)], check=True,
                   capture_output=True, env=dict(os.environ, PYTHONHASHSEED="1"), timeout=180)
    for name in ("tidy", "risky", "breakin"):
        for file in ("report.html", "report.md", "report.json"):
            committed = (ROOT / "examples" / name / file).read_bytes()
            assert (tmp_path / name / file).read_bytes() == committed, \
                f"examples/{name}/{file} is stale. Run: python3 examples/build.py"


def test_links_to_facets_carry_only_the_fixed_tag():
    """The tag is the same for everyone. Nothing about the account may ever be added to a link."""
    tag = "?utm_source=aws-blast-radius&utm_medium=report"
    allowed = {"https://facets.cloud/blog/reduce-aws-blast-radius" + tag,
               "https://facets.cloud/blog/reduce-aws-blast-radius" + tag + "#if-you-find-something",
               "https://facets.cloud/assessment/cloud-security-blueprint" + tag}
    found = set()
    for name in ("tidy", "risky", "breakin"):
        for file in ("report.html", "report.md"):
            text = (ROOT / "examples" / name / file).read_text().replace("\\u0026", "&")
            found |= set(re.findall(r"https://(?:www\.)?facets\.cloud[^\s\")<]*", text))
    assert found == allowed
