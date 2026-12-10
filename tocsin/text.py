"""Helpers for titles, links, dates and the keyword match."""

import html
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

TITLE_LENGTH = 160
# A longer link does not fit into one Slack block together with its title.
LINK_LENGTH = 1000
HTML_TAG = re.compile(r"<[^>]+>")


def clean(raw: str | None) -> str:
    """Decode HTML entities, remove HTML tags and put all whitespace on one line."""
    # Some feeds encode a title two times, for example "&amp;#x26;" for "&".
    decoded = html.unescape(html.unescape(raw or ""))
    without_tags = HTML_TAG.sub(" ", decoded)
    return " ".join(without_tags.split())


def title(raw: str | None) -> str:
    """Return a title of one line, cut to TITLE_LENGTH."""
    cleaned = clean(raw) or "Untitled"
    if len(cleaned) <= TITLE_LENGTH:
        return cleaned
    return cleaned[: TITLE_LENGTH - 1] + "…"


def is_web_link(link: str) -> bool:
    return link.startswith(("https://", "http://")) and len(link) <= LINK_LENGTH


def _in_utc(moment: datetime) -> datetime:
    """Give a time with no time zone the zone UTC."""
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def iso_date(raw: str) -> datetime:
    """Parse an ISO 8601 date or time, for example 2026-11-27 or 2026-11-27T10:00:00Z."""
    return _in_utc(datetime.fromisoformat(raw.strip()))


def mail_date(raw: str) -> datetime:
    """Parse the date format of RSS, for example Fri, 27 Nov 2026 14:26:04 -0500."""
    return _in_utc(parsedate_to_datetime(raw.strip()))


def keyword_pattern(keywords: list[str]) -> re.Pattern[str]:
    """Return a pattern that finds one of the keywords.

    The match ignores case and uses whole words: "nats" matches
    "nats-server" and does not match "senators".
    """
    alternatives = "|".join(map(re.escape, keywords))
    return re.compile(rf"(?<!\w)(?:{alternatives})(?!\w)", re.IGNORECASE)
