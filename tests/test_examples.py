"""The examples are what the script writes from the made-up accounts, never edited by hand."""
import os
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
