#!/usr/bin/env python3
"""Rebuild the example reports with the real script, from made-up accounts. No AWS calls.

    python3 examples/build.py [folder]

The clock is fixed, so the same code always writes the same files.
"""
import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = "111122223333"
NOW = (2026, 12, 22, 12, 0)


def scan_with_fixed_clock(out, *more):
    sys.path.insert(0, str(ROOT / "skills" / "aws-blast-radius" / "scripts"))
    import scan

    class Clock(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(*NOW, tzinfo=tz)

    scan.datetime = types.SimpleNamespace(datetime=Clock, date=datetime.date, timedelta=datetime.timedelta,
                                          timezone=datetime.timezone)
    return scan.main(["--confirm-account", ACCOUNT, "--state-bucket", "acme-terraform-state", "--out", out, *more])


def build(target):
    for name in ("tidy", "risky", "breakin"):
        with tempfile.TemporaryDirectory() as temporary:
            # Only the fake AWS CLI, and no real credentials.
            env = {"PATH": f"{ROOT / 'tests' / 'fake_bin'}{os.pathsep}{os.environ['PATH']}", "HOME": temporary,
                   "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
                   "FAKE_AWS_FIXTURE": str(ROOT / "tests" / "fixtures" / f"{name}.json")}
            more = []
            kubeconfig = ROOT / "tests" / "fixtures" / f"{name}-kube.json"
            if kubeconfig.exists():  # a made-up cluster list for the fake kubectl, which logs next to it
                shutil.copyfile(kubeconfig, Path(temporary) / "kubeconfig")
                more = ["--kubeconfig", str(Path(temporary) / "kubeconfig")]
            subprocess.run([sys.executable, "-B", __file__, "--scan", temporary, *more], env=env, check=True,
                           capture_output=True)
            (target / name).mkdir(parents=True, exist_ok=True)
            for file in ("report.html", "report.md", "report.json"):
                shutil.copyfile(Path(temporary) / file, target / name / file)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    if sys.argv[1:2] == ["--scan"]:
        sys.exit(scan_with_fixed_clock(*sys.argv[2:]))
    build(Path(sys.argv[1]) if sys.argv[1:] else ROOT / "examples")
