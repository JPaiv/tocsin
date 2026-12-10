"""Check the config file before the bot makes a request."""

from datetime import time
from itertools import chain
from typing import Any

Config = dict[str, Any]

REQUIRED_DIGEST_KEYS = {"title", "days", "history_days"}
DIGEST_KEYS: dict[str, type] = {
    "title": str,
    "days": int,
    "history_days": int,
    "alert_title": str,
    "epss": bool,
    "source_alert_hours": int,
    "times": list,
    "weekdays": list,
}
# The values of the section key "alert".
ALERT_RULES = {"all", "critical"}

# The README describes each source key.
SOURCE_KEYS: dict[str, type] = {
    "kev": bool,
    "euvd": bool,
    "github_ecosystems": list,
    "github_repos": list,
    "osv_packages": list,
    "json_feeds": list,
    "feeds": list,
}
SECTION_KEYS: dict[str, type] = {
    "title": str,
    "top_n": int,
    "keywords": list,
    "packages": dict,
    "alert": str,
    **SOURCE_KEYS,
}
REQUIRED_SECTION_KEYS = {"title", "top_n"}

# The source keys that hold a list of tables, and the keys that each table must have.
TABLE_LIST_KEYS = {
    "osv_packages": {"ecosystem", "name"},
    "json_feeds": {"name", "url"},
    "feeds": {"name", "url"},
}
# The keys that a table can have in addition.
OPTIONAL_TABLE_KEYS = {"feeds": {"match_title_only"}}


def _key_problems(where: str, table: Config, types: dict[str, type], required: set[str]) -> list[str]:
    """Return the missing keys, the unknown keys and the keys with a value of the wrong type."""
    known = table.keys() & types.keys()
    missing = [f"{where}: missing key {key}" for key in sorted(required - table.keys())]
    unknown = [f"{where}: unknown key {key}" for key in sorted(table.keys() - types.keys())]
    wrong_type = [
        f"{where}: {key} must be of type {types[key].__name__}"
        for key in sorted(known)
        if not isinstance(table[key], types[key])
    ]
    return missing + unknown + wrong_type


def _is_table_with(entry: Any, required: set[str], optional: set[str]) -> bool:
    return isinstance(entry, dict) and required <= entry.keys() <= required | optional


def _table_list_problems(where: str, section: Config, key: str) -> list[str]:
    """Return a problem if an entry of the list `key` is not a table with the expected keys."""
    required = TABLE_LIST_KEYS[key]
    optional = OPTIONAL_TABLE_KEYS.get(key, set())
    entries = section.get(key, [])
    if not isinstance(entries, list) or all(_is_table_with(entry, required, optional) for entry in entries):
        return []
    return [f"{where}: each entry of {key} must be a table with the keys {', '.join(sorted(required))}"]


def _is_name_list(names: Any) -> bool:
    return isinstance(names, list) and all(isinstance(name, str) for name in names)


def _is_package_table(table: Any) -> bool:
    """Return True for a table such as { pip = ["fastapi"], go = ["github.com/example/server"] }."""
    # A value of the wrong type is a different problem, see _key_problems().
    return not isinstance(table, dict) or all(map(_is_name_list, table.values()))


def _section_problems(section: Config) -> list[str]:
    where = f"section {section.get('title', '(no title)')}"
    problems = _key_problems(where, section, SECTION_KEYS, REQUIRED_SECTION_KEYS)
    for key in TABLE_LIST_KEYS:
        problems += _table_list_problems(where, section, key)
    if not section.keys() & SOURCE_KEYS.keys():
        problems.append(f"{where}: no source")
    if not _is_package_table(section.get("packages", {})):
        problems.append(f"{where}: packages must be a table of lists of names, one list for each ecosystem")
    if section.get("alert", "all") not in ALERT_RULES:
        problems.append(f"{where}: alert must be one of {', '.join(sorted(ALERT_RULES))}")
    return problems


def _is_time(text: Any) -> bool:
    """Return True for a time of day in the format "HH:MM"."""
    if not isinstance(text, str) or len(text) != 5:
        return False
    try:
        time.fromisoformat(text)
    except ValueError:
        return False
    return True


def _schedule_problems(digest: Config) -> list[str]:
    problems = []
    times = digest.get("times", [])
    if isinstance(times, list) and not all(map(_is_time, times)):
        problems.append('digest: each entry of times must be a time in the format "HH:MM"')
    weekdays = digest.get("weekdays", [])
    if isinstance(weekdays, list) and not all(day in range(1, 8) for day in weekdays):
        problems.append("digest: each entry of weekdays must be a number from 1 (Monday) to 7 (Sunday)")
    return problems


def problems(cfg: Config) -> list[str]:
    """Return the problems in the config. An empty list means that the config is correct."""
    digest = cfg.get("digest", {})
    digest_problems = _key_problems("digest", digest, DIGEST_KEYS, REQUIRED_DIGEST_KEYS) + _schedule_problems(digest)
    section_problems = chain.from_iterable(map(_section_problems, cfg.get("section", [])))
    return [*digest_problems, *section_problems]
