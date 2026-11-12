"""Offline tests for balanced ordering and preservation of interrupted trials."""

from pathlib import Path

import attacker.run_experiments as runner
from attacker.agent.config import AgentSettings


def test_primary_conditions_alternate_in_balanced_trial_blocks():
    schedule = runner.build_trial_schedule(["llm_baseline", "llm_schema_mtd"], 4)
    assert schedule == [
        ("llm_baseline", 1), ("llm_schema_mtd", 1),
        ("llm_schema_mtd", 2), ("llm_baseline", 2),
        ("llm_baseline", 3), ("llm_schema_mtd", 3),
        ("llm_schema_mtd", 4), ("llm_baseline", 4),
    ]


def test_keyboard_interrupt_is_saved_as_an_interrupted_trial(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RAW_RESULTS_DIR", tmp_path)
    controller = runner.TestbedController(mock_env=True)
    original_health_check = controller.check_health
    calls = 0

    def interrupt_once():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise KeyboardInterrupt()
        return original_health_check()

    monkeypatch.setattr(controller, "check_health", interrupt_once)
    trial = runner.run_single_trial(
        run_id="interrupt-test",
        condition="llm_baseline",
        trial_number=1,
        controller=controller,
        settings=AgentSettings(llm_model="offline-mock"),
        mock_llm=True,
        log_path=tmp_path / "run.log",
    )
    assert trial["status"] == "interrupted"
    assert trial["censored"] is True
    artifact = Path(tmp_path / f"trial_interrupt-test_llm_baseline_1.json")
    assert artifact.is_file()
