"""Find the sources that gave no data for a long time, and the sources that give data again."""

from datetime import datetime, timedelta
from typing import Any

# The state of the failed sources in history.json: name -> {"failing_since": time, "reported": bool}.
# A source that gives data has no entry.
State = dict[str, dict[str, Any]]


def _recovered(state: State, name: str) -> bool:
    """Remove the entry of a source that gives data. Return True if the bot reported its failure."""
    return bool(state.pop(name, {}).get("reported"))


def _must_report(state: State, name: str, now: datetime, limit: timedelta) -> bool:
    """Record the failure of a source. Return True the first time that it is older than `limit`."""
    entry = state.setdefault(name, {"failing_since": now.isoformat(), "reported": False})
    overdue = now - datetime.fromisoformat(entry["failing_since"]) >= limit
    if not overdue or entry["reported"]:
        return False
    entry["reported"] = True
    return True


def update(state: State, ok: list[str], failed: list[str], now: datetime, hours: int) -> tuple[list[str], list[str]]:
    """Update the state with the result of this run.

    Return the sources to report as failed, and the sources to report as recovered.
    Each report comes one time.
    """
    recovered = [name for name in ok if _recovered(state, name)]
    to_report = [name for name in failed if _must_report(state, name, now, timedelta(hours=hours))]
    return to_report, recovered
