import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from conftest import make_item

from tocsin import __main__ as main
from tocsin import cve, epss, kev, rss, slack
from tocsin.model import NO_SCORE, Item

CONFIG = """
[digest]
title = "T"
days = 3
history_days = 30
[[section]]
title = "Exploited"
top_n = 5
kev = true
[[section]]
title = "Stack"
top_n = 1
feeds = [{ name = "A", url = "https://a.example/feed" }, { name = "B", url = "https://b.example/feed" }]
keywords = ["nats"]
"""

NOW = datetime.now(timezone.utc)


def _days_ago(days: int) -> datetime:
    return NOW - timedelta(days=days)


@dataclass
class Run:
    """The files of one run of the bot and the result of the run."""

    config: Path
    history: Path

    def start(self, kev_items: Any, feed_results: Any, *extra_args: str) -> tuple[int, mock.MagicMock]:
        """Run main() with these source results. Return the exit code and the mock of slack.post."""
        args = ["--config", str(self.config), "--history", str(self.history), *extra_args]
        with (
            mock.patch.object(kev, "fetch", side_effect=[kev_items]),
            mock.patch.object(rss, "fetch", side_effect=feed_results),
            mock.patch.object(slack, "post") as post,
        ):
            return main.main(args), post

    def posted_ids(self) -> set[str]:
        return {entry["id"] for entry in json.loads(self.history.read_text())["sent_items"]}


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/x")
    config_file = tmp_path / "config.toml"
    config_file.write_text(CONFIG)
    return Run(config_file, tmp_path / "history.json")


def _block_texts(post: mock.MagicMock) -> list[str]:
    """Return the text of each section block that the bot posted."""
    blocks = post.call_args.args[1]["blocks"]
    return [block["text"]["text"] for block in blocks if block["type"] == "section"]


def test_new_item_is_posted_with_its_source_and_saved(run: Run) -> None:
    exit_code, post = run.start([make_item("new")], [[], []])
    assert exit_code == 0
    assert _block_texts(post) == ["*Exploited*\n• <https://x.example/new|new> · CISA KEV"]
    assert run.posted_ids() == {"new"}


def test_item_in_the_history_is_not_posted_again(run: Run) -> None:
    run.history.write_text(json.dumps({"sent_items": [{"id": "sent", "sent_at": NOW.date().isoformat()}]}))
    exit_code, post = run.start([make_item("sent")], [[], []])
    assert exit_code == 0
    post.assert_not_called()


def test_item_older_than_the_window_is_not_posted(run: Run) -> None:
    _, post = run.start([make_item("old", published=_days_ago(10))], [[], []])
    post.assert_not_called()


def test_section_with_keywords_keeps_only_matching_items_and_shows_the_keyword(run: Run) -> None:
    feed = [make_item("other", match_text="redis"), make_item("match", match_text="A NATS bug")]
    _, post = run.start([], [feed, []])
    assert _block_texts(post) == ["*Stack*\n• <https://x.example/match|match> · A · nats"]


def test_feed_with_match_title_only_ignores_a_keyword_in_the_summary(run: Run) -> None:
    feed_a = 'url = "https://a.example/feed" }'
    run.config.write_text(CONFIG.replace(feed_a, 'url = "https://a.example/feed", match_title_only = true }'))
    in_summary = make_item("summary", title="Budibase Server", match_text="Budibase Server stores files in NATS")
    in_title = make_item("title", title="NATS server bug", match_text="NATS server bug and more")
    _, post = run.start([], [[in_summary, in_title], []])
    assert _block_texts(post) == ["*Stack*\n• <https://x.example/title|NATS server bug> · A · nats"]


def test_item_goes_into_the_first_section_that_has_it(run: Run) -> None:
    _, post = run.start([make_item("cve")], [[make_item("cve", match_text="nats")], []])
    assert _block_texts(post) == ["*Exploited*\n• <https://x.example/cve|cve> · CISA KEV"]


def test_most_severe_item_wins_a_place_before_a_newer_item(run: Run) -> None:
    newer_low = make_item("newer", match_text="nats", severity="low", published=_days_ago(0))
    older_critical = make_item("older", match_text="nats", severity="critical", score=9.8, published=_days_ago(2))
    _, post = run.start([], [[newer_low, older_critical], []])
    # top_n of the section is 1.
    expected_line = "• :red_circle: *critical 9.8* <https://x.example/older|older> · A · nats"
    assert _block_texts(post) == [f"*Stack*\n{expected_line}"]
    assert run.posted_ids() == {"older"}


def test_failed_source_is_named_in_the_digest(run: Run) -> None:
    exit_code, post = run.start([make_item("new")], [OSError("down"), ValueError("not a feed")])
    assert exit_code == 0
    last_block = post.call_args.args[1]["blocks"][-1]
    assert last_block["elements"][0]["text"] == ":warning: No data from: A (no response), B (unexpected data)"


def test_run_with_no_new_items_posts_nothing(run: Run) -> None:
    exit_code, post = run.start([], [[], []])
    assert exit_code == 0
    post.assert_not_called()


def test_run_where_all_sources_failed_is_an_error(run: Run) -> None:
    exit_code, post = run.start(OSError("down"), [OSError("down"), OSError("down")])
    assert exit_code == 1
    post.assert_not_called()


def test_dry_run_prints_the_payload_text_and_does_not_post_or_save(
    run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code, post = run.start([make_item("new")], [[], []], "--dry-run")
    assert exit_code == 0
    assert "<https://x.example/new|new> · CISA KEV" in capsys.readouterr().out
    post.assert_not_called()
    assert not run.history.exists()


def test_config_problem_is_an_error_before_the_first_request(run: Run) -> None:
    run.config.write_text(CONFIG.replace("feeds =", "feed ="))
    exit_code, post = run.start(AssertionError("no request expected"), [])
    assert exit_code == 1
    post.assert_not_called()


def test_missing_webhook_is_an_error(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SLACK_WEBHOOK_URL")
    exit_code, _ = run.start([], [])
    assert exit_code == 1


def test_first_copy_of_a_duplicate_wins_and_gets_the_severity_of_the_later_copy() -> None:
    from_cisa = make_item("CVE-2026-1111", title="From CISA")
    from_enisa = make_item("CVE-2026-1111", title="From ENISA", severity="critical", score=9.8)
    (merged,) = main.merge_duplicates([from_cisa, from_enisa])
    assert (merged.title, merged.severity, merged.score) == ("From CISA", "critical", 9.8)


def test_item_with_a_cve_id_gets_its_severity_from_the_cve_record() -> None:
    with mock.patch.object(cve, "score", return_value=9.8) as score:
        rated = main.with_severity(make_item("CVE-2026-1111"))
    score.assert_called_once_with("CVE-2026-1111")
    assert (rated.severity, rated.score) == ("critical", 9.8)


def test_item_with_a_cve_id_and_no_score_is_marked_as_no_score_yet() -> None:
    with mock.patch.object(cve, "score", return_value=0.0):
        assert main.with_severity(make_item("CVE-2026-1111")).severity == NO_SCORE


def test_item_with_a_source_severity_or_no_cve_id_is_not_looked_up() -> None:
    from_source = make_item("GHSA-1", title="CVE-2026-2222 in a package", severity="medium", score=5.0)
    news: Item = make_item("https://x.example/news")
    with mock.patch.object(cve, "score") as score:
        assert main.with_severity(from_source) == from_source
        assert main.with_severity(news) == news
    score.assert_not_called()


def test_items_are_sorted_by_severity_then_newest_first() -> None:
    items = [
        make_item("news"),
        make_item("medium", severity="medium"),
        make_item("no-score", severity=NO_SCORE),
        make_item("old-high", severity="high", published=_days_ago(2)),
        make_item("new-high", severity="high", published=_days_ago(1)),
        make_item("critical", severity="critical"),
    ]
    order = [item.id for item in main.most_severe_first(items)]
    assert order == ["critical", "new-high", "old-high", "no-score", "medium", "news"]


# With these lines the bot has a digest time each day at 00:00 UTC.
SCHEDULE = 'history_days = 30\ntimes = ["00:00"]\nalert_title = "Alert"\n'
ALERT_CONFIG = (
    CONFIG.replace("history_days = 30\n", SCHEDULE)
    .replace("kev = true\n", 'kev = true\nalert = "all"\n')
    .replace('keywords = ["nats"]\n', 'keywords = ["nats"]\nalert = "critical"\n')
)


@pytest.fixture
def alert_run(run: Run) -> Run:
    run.config.write_text(ALERT_CONFIG)
    return run


def _set_last_digest(run: Run, last_digest_at: datetime) -> None:
    run.history.write_text(json.dumps({"sent_items": [], "last_digest_at": last_digest_at.isoformat()}))


def _last_digest(run: Run) -> datetime:
    return datetime.fromisoformat(json.loads(run.history.read_text())["last_digest_at"])


def _header(post: mock.MagicMock) -> str:
    return str(post.call_args.args[1]["blocks"][0]["text"]["text"])


def test_between_digests_an_item_of_an_alert_section_is_posted_as_an_alert(alert_run: Run) -> None:
    _set_last_digest(alert_run, NOW)
    _, post = alert_run.start([make_item("exploited")], [[make_item("later", match_text="nats", severity="high")], []])
    assert _header(post) == ":rotating_light: Alert"
    assert _block_texts(post) == ["*Exploited*\n• <https://x.example/exploited|exploited> · CISA KEV"]
    assert alert_run.posted_ids() == {"exploited"}
    assert _last_digest(alert_run) == NOW


def test_between_digests_only_a_critical_item_of_a_critical_section_is_an_alert(alert_run: Run) -> None:
    _set_last_digest(alert_run, NOW)
    critical = make_item("critical", match_text="nats", severity="critical", score=9.8)
    _, post = alert_run.start([], [[critical], []])
    assert _header(post) == ":rotating_light: Alert"
    assert alert_run.posted_ids() == {"critical"}


def test_between_digests_an_item_that_is_not_an_alert_waits(alert_run: Run) -> None:
    _set_last_digest(alert_run, NOW)
    exit_code, post = alert_run.start([], [[make_item("high", match_text="nats", severity="high")], []])
    assert exit_code == 0
    post.assert_not_called()
    assert alert_run.posted_ids() == set()


def test_an_alert_does_not_name_the_failed_sources(alert_run: Run) -> None:
    _set_last_digest(alert_run, NOW)
    _, post = alert_run.start([make_item("exploited")], [OSError("down"), []])
    assert [block["type"] for block in post.call_args.args[1]["blocks"]] == ["header", "section"]


def test_after_a_digest_time_the_digest_has_all_items(alert_run: Run) -> None:
    _set_last_digest(alert_run, _days_ago(2))
    _, post = alert_run.start([make_item("exploited")], [[make_item("high", match_text="nats", severity="high")], []])
    assert _header(post) == ":shield: T"
    assert alert_run.posted_ids() == {"exploited", "high"}
    assert _last_digest(alert_run) > NOW


def test_a_digest_with_no_items_records_its_time(alert_run: Run) -> None:
    _set_last_digest(alert_run, _days_ago(2))
    _, post = alert_run.start([], [[], []])
    post.assert_not_called()
    assert _last_digest(alert_run) > NOW


def test_dry_run_does_not_change_the_time_of_the_last_digest(alert_run: Run) -> None:
    _set_last_digest(alert_run, _days_ago(2))
    alert_run.start([make_item("exploited")], [[], []], "--dry-run")
    assert _last_digest(alert_run) < NOW


PACKAGE_CONFIG = CONFIG.replace('keywords = ["nats"]\n', 'keywords = ["nats", "fastapi"]\npackages = { pip = ["fastapi"] }\n')


def test_package_list_decides_for_an_item_of_its_ecosystem(run: Run) -> None:
    run.config.write_text(PACKAGE_CONFIG.replace("top_n = 1", "top_n = 5"))
    listed = make_item("listed", packages=("pip fastapi",))
    not_listed = make_item("not-listed", packages=("pip django",), match_text="django plugin for NATS")
    other_ecosystem = make_item("other", packages=("npm fastapi",), match_text="a FastAPI client")
    no_keyword = make_item("no-keyword", packages=("npm left-pad",), match_text="left-pad")
    _, post = run.start([], [[listed, not_listed, other_ecosystem, no_keyword], []])
    assert run.posted_ids() == {"listed", "other"}
    assert "· A · pip fastapi" in _block_texts(post)[0]
    assert "· A · fastapi" in _block_texts(post)[0]


EPSS_CONFIG = CONFIG.replace("history_days = 30\n", "history_days = 30\nepss = true\n")


def test_epss_value_of_a_cve_item_is_in_the_digest(run: Run) -> None:
    run.config.write_text(EPSS_CONFIG)
    with mock.patch.object(epss, "scores", return_value={"CVE-2026-1000": 0.5}) as scores:
        _, post = run.start([make_item("CVE-2026-1000", severity="high"), make_item("no-cve")], [[], []])
    scores.assert_called_once_with(["CVE-2026-1000"])
    assert _block_texts(post)[0].splitlines()[1].endswith("· CISA KEV · EPSS 50%")


def test_epss_error_does_not_stop_the_run_and_is_named(run: Run) -> None:
    run.config.write_text(EPSS_CONFIG)
    with mock.patch.object(epss, "scores", side_effect=OSError("down")):
        exit_code, post = run.start([make_item("CVE-2026-1000", severity="high")], [[], []])
    assert exit_code == 0
    assert "EPSS (no response)" in post.call_args.args[1]["blocks"][-1]["elements"][0]["text"]


def test_epss_is_not_read_without_the_config_key(run: Run) -> None:
    with mock.patch.object(epss, "scores") as scores:
        run.start([make_item("CVE-2026-1000", severity="high")], [[], []])
    scores.assert_not_called()


HEALTH_CONFIG = CONFIG.replace("history_days = 30\n", "history_days = 30\nsource_alert_hours = 24\n")


def _sources(run: Run) -> dict[str, Any]:
    return dict(json.loads(run.history.read_text()).get("sources", {}))


def test_source_failure_is_recorded_and_not_reported_before_the_limit(run: Run) -> None:
    run.config.write_text(HEALTH_CONFIG)
    _, post = run.start([], [OSError("down"), []])
    post.assert_not_called()
    assert list(_sources(run)) == ["A"]


def test_source_with_a_long_failure_is_reported_and_then_its_recovery(run: Run) -> None:
    run.config.write_text(HEALTH_CONFIG)
    failing = {"A": {"failing_since": _days_ago(2).isoformat(), "reported": False}}
    run.history.write_text(json.dumps({"sent_items": [], "sources": failing}))
    _, post = run.start([], [OSError("down"), []])
    assert post.call_args.args[1]["text"] == ":warning: No data from *A* for 24 hours."
    _, post = run.start([], [OSError("down"), []])
    post.assert_not_called()
    _, post = run.start([], [[], []])
    assert post.call_args.args[1]["text"] == ":white_check_mark: *A* gives data again."
    assert _sources(run) == {}


def test_dry_run_does_not_record_a_source_failure(run: Run) -> None:
    run.config.write_text(HEALTH_CONFIG)
    run.start([], [OSError("down"), []], "--dry-run")
    assert not run.history.exists()
