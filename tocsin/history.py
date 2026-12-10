"""Record of the items that the bot already posted."""

import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path


def _today() -> date:
    return datetime.now(timezone.utc).date()


class History:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.entries: list[dict[str, str]] = []
        if path.exists():
            self.entries = json.loads(path.read_text(encoding="utf-8")).get("sent_items", [])

    def ids(self) -> set[str]:
        return {entry["id"] for entry in self.entries if entry.get("id")}

    def add(self, ids: list[str], today: date | None = None) -> None:
        sent_at = (today or _today()).isoformat()
        new_ids = set(ids) - self.ids()
        self.entries += [{"id": item_id, "sent_at": sent_at} for item_id in sorted(new_ids)]

    def prune(self, keep_days: int, today: date | None = None) -> None:
        """Remove the entries older than `keep_days` days."""
        cutoff = ((today or _today()) - timedelta(days=keep_days)).isoformat()
        # "9999" keeps an entry that has no date.
        self.entries = [entry for entry in self.entries if entry.get("sent_at", "9999") >= cutoff]

    def save(self) -> None:
        data = {"sent_items": self.entries}
        self.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
