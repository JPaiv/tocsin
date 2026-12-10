from datetime import datetime, timedelta, timezone

from tocsin import health

START = datetime(2026, 11, 2, 6, 0, tzinfo=timezone.utc)


def test_failure_is_reported_one_time_after_the_limit() -> None:
    state: health.State = {}
    assert health.update(state, [], ["A"], START, 24) == ([], [])
    assert health.update(state, [], ["A"], START + timedelta(hours=23), 24) == ([], [])
    assert health.update(state, [], ["A"], START + timedelta(hours=24), 24) == (["A"], [])
    assert health.update(state, [], ["A"], START + timedelta(hours=25), 24) == ([], [])


def test_recovery_is_reported_only_after_a_reported_failure() -> None:
    state: health.State = {}
    health.update(state, [], ["A", "B"], START, 24)
    health.update(state, ["B"], ["A"], START + timedelta(hours=24), 24)
    assert health.update(state, ["A", "B"], [], START + timedelta(hours=25), 24) == ([], ["A"])
    assert state == {}


def test_failure_after_a_recovery_starts_a_new_period() -> None:
    state: health.State = {}
    health.update(state, [], ["A"], START, 24)
    health.update(state, ["A"], [], START + timedelta(hours=23), 24)
    assert health.update(state, [], ["A"], START + timedelta(hours=24), 24) == ([], [])
