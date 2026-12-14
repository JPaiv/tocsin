"""Entry point. Read the config, collect the items, post the digest and update the history."""

import argparse
import logging
import os
import re
import sys
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from functools import partial
from itertools import chain
from pathlib import Path
from typing import Any

from . import config, cve, epss, euvd, github, health, inventory, jsonfeed, kev, osv, packages, rss, schedule, slack, text
from .config import Config
from .history import History
from .model import BAD_DATA, NO_SCORE, SEVERITY_ORDER, Item, Section, severity_of

log = logging.getLogger("tocsin")


@dataclass
class Source:
    """One feed or API of a section. The digest shows `name` after each item of the source."""

    name: str
    fetch: Callable[[], list[Item]]


@dataclass
class Fetched:
    """The result of one source. `error` is empty if the source gave data."""

    source: Source
    items: list[Item] = field(default_factory=list)
    error: str = ""


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Post a digest of security news to Slack.")
    parser.add_argument("--config", type=Path, default=Path("config.toml"))
    parser.add_argument("--history", type=Path, default=Path("history.json"))
    parser.add_argument("--dry-run", action="store_true", help="Print the digest. Do not post or save.")
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--inventory", type=Path, help="Show local version checks in the digest.")
    options.add_argument("--check-inventory", type=Path, help="Check all versions offline and exit.")
    return parser.parse_args(argv)


def _fetch_feed(feed: Config) -> list[Item]:
    """Fetch an RSS or Atom feed.

    The summaries of some feeds name many products. With `match_title_only`,
    the keyword filter reads only the title of each item.
    """
    items = rss.fetch(feed["url"])
    if not feed.get("match_title_only"):
        return items
    return [replace(item, match_text=item.title) for item in items]


def section_sources(section_cfg: Config, cutoff: datetime) -> list[Source]:
    """Return the sources that the config of one section turns on."""
    sources = []
    if section_cfg.get("kev"):
        sources.append(Source("CISA KEV", kev.fetch))
    if section_cfg.get("euvd"):
        sources.append(Source("ENISA EUVD", euvd.fetch))
    for ecosystem in section_cfg.get("github_ecosystems", []):
        sources.append(Source(f"GitHub ({ecosystem})", partial(github.fetch, ecosystem, cutoff.date())))
    for repo in section_cfg.get("github_repos", []):
        sources.append(Source(f"GitHub ({repo})", partial(github.fetch_repo, repo)))
    for package in section_cfg.get("osv_packages", []):
        name = f"OSV ({package['ecosystem']} {package['name']})"
        sources.append(Source(name, partial(osv.fetch, package["ecosystem"], package["name"])))
    for feed in section_cfg.get("json_feeds", []):
        sources.append(Source(feed["name"], partial(jsonfeed.fetch, feed["url"])))
    for feed in section_cfg.get("feeds", []):
        sources.append(Source(feed["name"], partial(_fetch_feed, feed)))
    return sources


def fetch_source(source: Source) -> Fetched:
    """Fetch the items of one source and put the source name on each item.

    An error does not stop the run. The digest names the source in its last line.
    """
    try:
        items = source.fetch()
    except OSError as error:
        log.error("source %s gave no response: %r", source.name, error)
        return Fetched(source, error="no response")
    except BAD_DATA:
        # The format of the source changed, or the parser has a bug. The log shows where.
        log.exception("source %s gave unexpected data", source.name)
        return Fetched(source, error="unexpected data")
    log.info("source %s: %d items", source.name, len(items))
    return Fetched(source, [replace(item, source=source.name) for item in items])


def _with_keyword(item: Item, keywords: re.Pattern[str] | None) -> Item | None:
    """Return the item with the keyword that it matches, or None if it matches no keyword.

    A section with no keywords keeps all items.
    """
    if keywords is None:
        return item
    match = keywords.search(item.match_text)
    if match is None:
        return None
    return replace(item, keyword=match.group(0).lower())


def _with_package(item: Item, package_lists: Config) -> Item | None:
    """Return the item with the listed package that it has, or None if it has none."""
    package = packages.listed_package(item, package_lists)
    return replace(item, keyword=package) if package else None


def _matched(item: Item, keywords: re.Pattern[str] | None, package_lists: Config) -> Item | None:
    """Return the item with the reason for its match, or None if the section does not want it."""
    if packages.decide(item, package_lists):
        return _with_package(item, package_lists)
    return _with_keyword(item, keywords)


def _candidates(items: list[Item], section_cfg: Config, cutoff: datetime, seen: set[str]) -> list[Item]:
    """Return the items in the time window that the digest did not show before and that the section wants."""
    keyword_list = section_cfg.get("keywords", [])
    keywords = text.keyword_pattern(keyword_list) if keyword_list else None
    package_lists = section_cfg.get("packages", {})
    new_items = [item for item in items if item.published >= cutoff and item.id not in seen]
    matched = [_matched(item, keywords, package_lists) for item in new_items]
    return [item for item in matched if item]


def _merged(first: Item, later: Item) -> Item:
    """Return the first copy of an item. If only the later copy has a severity, add it to the first."""
    if first.severity or not later.severity:
        return first
    return replace(first, severity=later.severity, score=later.score)


def merge_duplicates(items: list[Item]) -> list[Item]:
    """Keep one item for each id. The copy from the first source wins.

    CISA and ENISA can list the same CVE. Only ENISA gives a severity.
    """
    by_id: dict[str, Item] = {}
    for item in items:
        by_id[item.id] = _merged(by_id[item.id], item) if item.id in by_id else item
    return list(by_id.values())


def _cve_id(item: Item) -> str:
    """Return the CVE id in the id or the title of the item, or an empty string."""
    return cve.find_id(f"{item.id} {item.title}")


def _section_with_epss(section: Section, scores: dict[str, float]) -> Section:
    items = [replace(item, epss=scores.get(_cve_id(item), 0.0)) for item in section.items]
    return replace(section, items=items)


def _epss_scores(cve_ids: list[str]) -> dict[str, float] | str:
    """Return the EPSS value of each CVE, or the text of the error."""
    try:
        return epss.scores(cve_ids)
    except OSError as error:
        log.error("EPSS gave no response: %r", error)
        return "no response"
    except BAD_DATA:
        log.exception("EPSS gave unexpected data")
        return "unexpected data"


def with_epss(sections: list[Section]) -> list[Section]:
    """Add the EPSS value to each item with a CVE id. One request gets the values of all items.

    An error does not stop the run. The digest names EPSS with the failed sources.
    """
    items = chain.from_iterable(section.items for section in sections)
    cve_ids = sorted(set(filter(None, map(_cve_id, items))))
    if not cve_ids:
        return sections
    scores = _epss_scores(cve_ids)
    if isinstance(scores, str):
        first = sections[0]
        return [replace(first, failed_sources=[*first.failed_sources, f"EPSS ({scores})"]), *sections[1:]]
    return [_section_with_epss(section, scores) for section in sections]


def with_severity(item: Item) -> Item:
    """Return the item with a severity. If the source gave none, look up the CVE id in the id or the title."""
    cve_id = _cve_id(item)
    if item.severity or not cve_id:
        return item
    score = cve.score(cve_id)
    return replace(item, severity=severity_of(score) or NO_SCORE, score=score)


def most_severe_first(items: list[Item]) -> list[Item]:
    """Sort the items in SEVERITY_ORDER. Items of one severity have the newest first."""
    newest_first = sorted(items, key=lambda item: item.published, reverse=True)
    # sorted() keeps the date order of items that have the same severity.
    return sorted(newest_first, key=lambda item: SEVERITY_ORDER.index(item.severity))


def collect_section(section_cfg: Config, cutoff: datetime, seen: set[str]) -> Section:
    """Collect the items of one section and keep the `top_n` most severe."""
    title = section_cfg["title"]
    fetched = [fetch_source(source) for source in section_sources(section_cfg, cutoff)]
    failed = [f"{result.source.name} ({result.error})" for result in fetched if result.error]
    all_items = list(chain.from_iterable(result.items for result in fetched))

    candidates = merge_duplicates(_candidates(all_items, section_cfg, cutoff, seen))
    ranked = most_severe_first([with_severity(item) for item in candidates])
    shown = ranked[: section_cfg["top_n"]]
    waiting = len(ranked) - len(shown)
    log.info("section %s: %d new items, %d do not fit and wait for the next run", title, len(ranked), waiting)
    return Section(
        title,
        shown,
        failed,
        all_sources_failed=len(failed) == len(fetched),
        ok_names=[result.source.name for result in fetched if not result.error],
        failed_names=[result.source.name for result in fetched if result.error],
    )


def collect_sections(cfg: Config, seen: set[str], now: datetime) -> list[Section]:
    """Collect the items of each section. An item goes into the first section that has it.

    `seen` starts as the ids that the bot posted before. This adds the ids that it selects.
    """
    cutoff = now - timedelta(days=cfg["digest"]["days"])
    sections = []
    for section_cfg in cfg.get("section", []):
        section = collect_section(section_cfg, cutoff, seen)
        seen.update(item.id for item in section.items)
        sections.append(section)
    return sections


def _alert_items(section_cfg: Config, section: Section) -> list[Item]:
    """Return the items of the section that cannot wait for the digest."""
    rule = section_cfg.get("alert")
    if rule == "all":
        return section.items
    if rule == "critical":
        return [item for item in section.items if item.severity == "critical"]
    return []


def alert_sections(cfg: Config, sections: list[Section]) -> list[Section]:
    """Return the sections with only their alert items. The other items wait for the digest.

    An alert does not name the failed sources. The digest does.
    """
    section_cfgs = cfg.get("section", [])
    items = map(_alert_items, section_cfgs, sections)
    return [replace(section, items=section_items, failed_sources=[]) for section, section_items in zip(sections, items)]


def source_health_payload(
    history: History, sections: list[Section], now: datetime, hours: int
) -> dict[str, Any] | None:
    """Update the record of the failed sources. Return a message if there is a change to report."""
    ok = list(chain.from_iterable(section.ok_names for section in sections))
    failed = list(chain.from_iterable(section.failed_names for section in sections))
    to_report, recovered = health.update(history.sources, ok, failed, now, hours)
    if not to_report and not recovered:
        return None
    return slack.health_payload(to_report, recovered, hours)


def report_source_health(history: History, payload: dict[str, Any] | None, webhook: str, dry_run: bool) -> None:
    """Post the message about the sources and save the record. A dry run prints the message."""
    if dry_run:
        print(slack.as_text(payload) if payload else "", end="")
        return
    if payload:
        slack.post(webhook, payload)
    history.save()


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = parse_args(sys.argv[1:] if argv is None else argv)
    path = args.inventory or args.check_inventory
    try:
        findings = inventory.load(path) if path else []
    except (OSError, ValueError) as error:
        log.error("%s: %s", path, error)
        return 1
    if args.check_inventory:
        for finding in findings:
            print(finding)
        return 0 if all(f.fixed for f in findings) else 2

    cfg = tomllib.loads(args.config.read_text(encoding="utf-8"))
    config_problems = config.problems(cfg)
    if config_problems:
        log.error("%s: %s", args.config, "; ".join(config_problems))
        return 1
    digest_cfg = cfg["digest"]

    webhook = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not webhook and not args.dry_run:
        log.error("SLACK_WEBHOOK_URL is not set")
        return 1

    history = History(args.history)
    history.prune(digest_cfg["history_days"])

    now = datetime.now(timezone.utc)
    weekdays = digest_cfg.get("weekdays", schedule.ALL_WEEKDAYS)
    digest_due = schedule.digest_is_due(now, history.last_digest_at, digest_cfg.get("times", []), weekdays)

    sections = collect_sections(cfg, history.ids(), now)
    alert_hours = digest_cfg.get("source_alert_hours", 0)
    if alert_hours:
        health_payload = source_health_payload(history, sections, now, alert_hours)
        report_source_health(history, health_payload, webhook, args.dry_run)
    if all(section.all_sources_failed for section in sections):
        log.error("all sources failed")
        return 1
    if digest_cfg.get("epss"):
        sections = with_epss(sections)

    if digest_due:
        # Also for a digest with no items. If not, the next run posts the digest late.
        history.last_digest_at = now
        payload_title, mark = digest_cfg["title"], ":shield:"
    else:
        sections = alert_sections(cfg, sections)
        payload_title, mark = digest_cfg.get("alert_title", "Security alert"), ":rotating_light:"

    chosen = list(chain.from_iterable(section.items for section in sections))
    if not chosen:
        log.info("no new items for %s, nothing to post", "the digest" if digest_due else "an alert")
        if digest_due and not args.dry_run:
            history.save()
        return 0

    if findings:
        for section in sections:
            section.items = [inventory.annotate(item, findings) for item in section.items]
    payload = slack.build_payload(payload_title, sections, mark)
    if args.dry_run:
        print(slack.as_text(payload))
        return 0

    slack.post(webhook, payload)
    history.add([item.id for item in chosen])
    history.save()
    log.info("saved %d ids to %s", len(chosen), args.history)
    return 0


if __name__ == "__main__":
    sys.exit(main())
