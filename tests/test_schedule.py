from datetime import datetime, timezone

from tocsin.schedule import ALL_WEEKDAYS, digest_is_due, last_digest_time

TIMES = ["06:00", "14:00"]
WORKDAYS = [1, 2, 3, 4, 5]


def _utc(day: int, hour: int, minute: int = 0) -> datetime:
    """Return a time in November 2026. The 2nd is a Monday."""
    return datetime(2026, 11, day, hour, minute, tzinfo=timezone.utc)


def test_last_digest_time_is_the_newest_time_of_the_day() -> None:
    assert last_digest_time(_utc(3, 15), TIMES, ALL_WEEKDAYS) == _utc(3, 14)


def test_last_digest_time_before_the_first_time_is_on_the_day_before() -> None:
    assert last_digest_time(_utc(3, 5), TIMES, ALL_WEEKDAYS) == _utc(2, 14)


def test_last_digest_time_skips_days_that_are_not_digest_days() -> None:
    # The 8th is a Sunday. The newest workday time is Friday the 6th.
    assert last_digest_time(_utc(8, 12), TIMES, WORKDAYS) == _utc(6, 14)


def test_no_digest_days_gives_no_digest_time() -> None:
    assert last_digest_time(_utc(3, 15), TIMES, []) is None
    assert not digest_is_due(_utc(3, 15), None, TIMES, [])


def test_digest_is_due_when_a_digest_time_passed_after_the_last_digest() -> None:
    assert digest_is_due(_utc(3, 6, 5), _utc(2, 14, 1), TIMES, ALL_WEEKDAYS)


def test_digest_is_not_due_between_two_digest_times() -> None:
    assert not digest_is_due(_utc(3, 9), _utc(3, 6, 5), TIMES, ALL_WEEKDAYS)


def test_first_run_with_no_last_digest_is_due() -> None:
    assert digest_is_due(_utc(3, 9), None, TIMES, ALL_WEEKDAYS)


def test_config_with_no_times_makes_each_run_a_digest() -> None:
    assert digest_is_due(_utc(3, 9), _utc(3, 8, 59), [], ALL_WEEKDAYS)
