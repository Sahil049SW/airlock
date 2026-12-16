import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def spec_scoreboard() -> str:
    """The scoreboard block read straight out of the spec (the fenced block after '### Demo scoreboard')."""
    text = (ROOT / "AIRLOCK_SPEC.md").read_text(encoding="utf-8")
    after = text[text.index("### Demo scoreboard"):]
    block = after.split("```")[1]
    return block.strip("\n")


def run_demo(cwd):
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "demo.py")], cwd=cwd, capture_output=True, text=True, timeout=120)


def test_demo_exits_zero_and_prints_the_taint_and_the_budget_cap(tmp_path):
    done = run_demo(tmp_path)  # runs from any directory
    assert done.returncode == 0, done.stderr
    assert "tainted_run" in done.stdout
    assert 'taint_sources=[{"step": 1, "tool": "sql.execute", "ref": "sql:tickets.body,tickets.id"}]' in done.stdout
    assert "3f." in done.stdout and "auto_budget_exceeded" in done.stdout and "$99.00 total (not $485.00)" in done.stdout


def test_demo_prints_the_exact_scoreboard(tmp_path):
    expected = spec_scoreboard()
    assert expected.count("\n") == 4 and expected.startswith("Scenario")  # header + the four scenarios
    assert expected in run_demo(tmp_path).stdout


def test_literal_smoke_test_from_the_spec():
    done = subprocess.run([sys.executable, "scripts/demo.py"], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0 and "tainted_run" in done.stdout


def test_demo_leaves_no_files_behind(tmp_path):
    before = set(Path("/tmp").glob("airlock-demo-*"))
    run_demo(tmp_path)
    assert set(Path("/tmp").glob("airlock-demo-*")) == before
