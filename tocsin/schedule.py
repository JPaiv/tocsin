"""Decide if a digest is due. The bot can run more often than it posts the digest."""

from datetime import date, datetime, time, timedelta, timezone
from itertools import chain

ALL_WEEKDAYS = [1, 2, 3, 4, 5, 6, 7]
# The search for the last digest time looks back this many days. It includes one full week.
DAYS_BACK = 8


def _times_of_day(day: date, times: list[str]) -> list[datetime]:
    return [datetime.combine(day, time.fromisoformat(text), timezone.utc) for text in times]


def last_digest_time(now: datetime, times: list[str], weekdays: list[int]) -> datetime | None:
    """Return the newest digest time that is not after `now`, or None if the config permits no day.

    `times` are "HH:MM" in UTC. `weekdays` are ISO numbers: 1 is Monday, 7 is Sunday.
    """
    days = [now.date() - timedelta(days=back) for back in range(DAYS_BACK)]
    digest_days = [day for day in days if day.isoweekday() in weekdays]
    digest_times = chain.from_iterable(_times_of_day(day, times) for day in digest_days)
    return max((moment for moment in digest_times if moment <= now), default=None)


def digest_is_due(now: datetime, last_digest_at: datetime | None, times: list[str], weekdays: list[int]) -> bool:
    """Return True if a digest time passed after the last digest.

    A config with no digest times makes each run a digest.
    """
    if not times:
        return True
    newest = last_digest_time(now, times, weekdays)
    if newest is None:
        return False
    return last_digest_at is None or last_digest_at < newest
