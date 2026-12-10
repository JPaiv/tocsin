import tomllib
from pathlib import Path

from tocsin import config

GOOD = """
[digest]
title = "T"
days = 3
history_days = 30
[[section]]
title = "Stack"
top_n = 5
kev = true
osv_packages = [{ ecosystem = "Go", name = "stdlib" }]
feeds = [{ name = "A", url = "https://a.example/feed" }]
keywords = ["nats"]
"""


def _problems(toml_text: str) -> list[str]:
    return config.problems(tomllib.loads(toml_text))


def test_correct_config_has_no_problems() -> None:
    assert _problems(GOOD) == []


def test_config_of_the_repository_has_no_problems() -> None:
    repository_config = Path(__file__).parent.parent / "config.toml"
    assert _problems(repository_config.read_text(encoding="utf-8")) == []


def test_missing_digest_key_is_a_problem() -> None:
    assert _problems(GOOD.replace("days = 3\n", "")) == ["digest: missing key days"]


def test_missing_section_key_is_a_problem() -> None:
    assert _problems(GOOD.replace("top_n = 5\n", "")) == ["section Stack: missing key top_n"]


def test_unknown_section_key_is_a_problem() -> None:
    assert _problems(GOOD.replace("keywords =", "keyword =")) == ["section Stack: unknown key keyword"]


def test_value_of_the_wrong_type_is_a_problem() -> None:
    assert _problems(GOOD.replace("top_n = 5", 'top_n = "5"')) == ["section Stack: top_n must be of type int"]


def test_feed_that_is_not_a_table_with_name_and_url_is_a_problem() -> None:
    only_url = GOOD.replace('{ name = "A", url = "https://a.example/feed" }', '"https://a.example/feed"')
    assert _problems(only_url) == ["section Stack: each entry of feeds must be a table with the keys name, url"]


def test_feed_can_have_the_key_match_title_only() -> None:
    feed_end = 'url = "https://a.example/feed" }'
    title_only = GOOD.replace(feed_end, 'url = "https://a.example/feed", match_title_only = true }')
    assert _problems(title_only) == []


def test_feed_with_an_unknown_key_is_a_problem() -> None:
    unknown = GOOD.replace('url = "https://a.example/feed" }', 'url = "https://a.example/feed", colour = "red" }')
    assert _problems(unknown) == ["section Stack: each entry of feeds must be a table with the keys name, url"]


def test_section_with_no_source_is_a_problem() -> None:
    no_source = "\n".join(line for line in GOOD.splitlines() if not line.startswith(("kev", "osv", "feeds")))
    assert _problems(no_source) == ["section Stack: no source"]


def test_schedule_and_alert_keys_are_correct() -> None:
    schedule = 'history_days = 30\ntimes = ["06:00", "14:00"]\nweekdays = [1, 5]\nalert_title = "A"\n'
    with_alert = GOOD.replace("history_days = 30\n", schedule).replace("kev = true\n", 'kev = true\nalert = "critical"\n')
    assert _problems(with_alert) == []


def test_time_in_a_wrong_format_is_a_problem() -> None:
    wrong = GOOD.replace("history_days = 30\n", 'history_days = 30\ntimes = ["6", "25:00"]\n')
    assert _problems(wrong) == ['digest: each entry of times must be a time in the format "HH:MM"']


def test_weekday_out_of_range_is_a_problem() -> None:
    wrong = GOOD.replace("history_days = 30\n", "history_days = 30\nweekdays = [0]\n")
    assert _problems(wrong) == ["digest: each entry of weekdays must be a number from 1 (Monday) to 7 (Sunday)"]


def test_unknown_alert_rule_is_a_problem() -> None:
    wrong = GOOD.replace("kev = true\n", 'kev = true\nalert = "high"\n')
    assert _problems(wrong) == ["section Stack: alert must be one of all, critical"]


def test_package_lists_are_correct() -> None:
    assert _problems(GOOD.replace("kev = true\n", 'kev = true\npackages = { pip = ["fastapi"], go = [] }\n')) == []


def test_package_list_that_is_not_a_list_of_names_is_a_problem() -> None:
    wrong = GOOD.replace("kev = true\n", 'kev = true\npackages = { pip = "fastapi" }\n')
    assert _problems(wrong) == ["section Stack: packages must be a table of lists of names, one list for each ecosystem"]
