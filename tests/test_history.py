import json
from datetime import date
from pathlib import Path

from tocsin.history import History


def test_add_records_each_id_one_time(tmp_path: Path) -> None:
    history = History(tmp_path / "history.json")
    history.add(["a", "a", "b"], today=date(2026, 11, 28))
    history.add(["b"], today=date(2026, 11, 29))
    assert [entry["id"] for entry in history.entries] == ["a", "b"]


def test_prune_removes_old_entries_and_keeps_entries_with_no_date(tmp_path: Path) -> None:
    path = tmp_path / "history.json"
    entries = [{"id": "old", "sent_at": "2026-10-01"}, {"id": "new", "sent_at": "2026-11-20"}, {"id": "no-date"}]
    path.write_text(json.dumps({"sent_items": entries}))
    history = History(path)
    history.prune(30, today=date(2026, 11, 28))
    assert history.ids() == {"new", "no-date"}


def test_save_writes_a_file_that_a_new_history_reads(tmp_path: Path) -> None:
    path = tmp_path / "history.json"
    history = History(path)
    history.add(["a"])
    history.save()
    assert History(path).ids() == {"a"}
