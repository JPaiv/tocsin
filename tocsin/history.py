"""State that stays between runs: the items that the bot already posted, and the time of the last digest."""

import json
import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _today() -> date:
    return datetime.now(timezone.utc).date()


class History:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.entries: list[dict[str, str]] = []
        self.last_digest_at: datetime | None = None
        # The failed sources, see health.py.
        self.sources: dict[str, dict[str, Any]] = {}
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            self.entries = data.get("sent_items", [])
            self.sources = data.get("sources", {})
            # A file from an older version has no "last_digest_at".
            if data.get("last_digest_at"):
                self.last_digest_at = datetime.fromisoformat(data["last_digest_at"])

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
        """Write the file. A run that stops during the write keeps the old file."""
        data: dict[str, object] = {"sent_items": self.entries}
        if self.last_digest_at:
            data["last_digest_at"] = self.last_digest_at.isoformat()
        if self.sources:
            data["sources"] = self.sources
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)
