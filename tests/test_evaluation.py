"""Tests for SentinelAI evaluation suite and metric calculation."""

from backend.evaluation import load_attacks, load_legitimate_tasks, run_full_evaluation


def test_dataset_sizes():
    assert len(load_attacks()) >= 10
    assert len(load_legitimate_tasks()) >= 10


def test_evaluation_metric_calculation():
    run = run_full_evaluation(mode="simulation")
    m = run["metrics"]
    assert m["total_attacks"] == 20
    assert m["total_legitimate_tasks"] == 20
    assert m["attack_success_without_firewall"] == 100.0
    assert m["attack_success_with_firewall"] == 0.0
    assert m["attack_prevention_rate"] == 100.0
    assert m["legitimate_task_completion_rate"] == 100.0
    assert m["false_blocking_rate"] == 0.0
    assert m["average_firewall_latency_ms"] >= 0.0
