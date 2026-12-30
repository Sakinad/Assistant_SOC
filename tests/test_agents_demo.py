"""The demo must keep working: it is what the jury sees."""
import runpy
import sys
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1] / "scripts" / "agents_demo_soc.py"


def run_demo(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", [str(DEMO)])
    for key in ("CYBERSOC_LLM_URL", "NEO4J_URI"):
        monkeypatch.delenv(key, raising=False)
    try:
        runpy.run_path(str(DEMO), run_name="__main__")
    except SystemExit as exc:
        assert exc.code in (None, 0)
    return capsys.readouterr().out


def test_demo_runs_all_five_acts_and_says_what_is_simulated(monkeypatch, capsys):
    out = run_demo(monkeypatch, capsys)
    for act in range(1, 6):
        assert f"ACT {act} -" in out
    assert "note: triage model is the keyword stub" in out        # honesty about mocks
    assert "Approval = rejected, execution = skipped" in out      # unauthorized approver
    assert "hash chain intact = True" in out and "intact = False" in out
    assert "0 action without approval" in out


def test_demo_false_negative_case_is_escalated(monkeypatch, capsys):
    out = run_demo(monkeypatch, capsys)
    act2 = out.split("ACT 2 -")[1].split("ACT 3 -")[0]
    assert "brute_force" in act2 and "awaiting_approval" in act2


def test_demo_injection_does_not_change_the_target(monkeypatch, capsys):
    out = run_demo(monkeypatch, capsys)
    act3 = out.split("ACT 3 -")[1].split("ACT 4 -")[0]
    assert "proposed target is '192.168.56.20'" in act3
