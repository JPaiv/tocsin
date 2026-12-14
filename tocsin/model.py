"""The records that all sources make."""

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

log = logging.getLogger(__name__)

# Source data with an unexpected shape raises one of these.
BAD_DATA = (LookupError, ValueError, TypeError, AttributeError)

# The CVSS severity names, most severe first.
SEVERITIES = ["critical", "high", "medium", "low"]
# The severity of an item that has a CVE id but no CVSS score yet.
NO_SCORE = "no score yet"
# The order of the items in a section. An item with no score can be severe, so it comes
# before medium. An item with no CVE id, such as a news article, comes last.
SEVERITY_ORDER = ["critical", "high", NO_SCORE, "medium", "low", ""]


def severity_of(score: float) -> str:
    """Return the CVSS severity name of the score. A score of 0 means "not known" and has no name."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return ""


@dataclass(frozen=True)
class Item:
    """One news item or advisory."""

    # The key in history.json: a CVE id, an advisory id or a link.
    id: str
    title: str
    link: str
    published: datetime
    # Only the keyword filter reads this text. The digest does not show it.
    match_text: str = ""
    # The packages that the advisory is about, each as "<ecosystem> <name>" in lower case.
    packages: tuple[str, ...] = ()
    severity: str = ""
    score: float = 0.0
    # The EPSS probability, from 0 to 1. 0 means "not known".
    epss: float = 0.0
    # The digest shows these two after the title, so that the reader sees why the item is there.
    source: str = ""
    keyword: str = ""
    inventory: tuple[str, ...] = ()


@dataclass
class Section:
    """One part of the digest."""

    title: str
    items: list[Item]
    # The digest shows these texts: the name of each failed source and its error.
    failed_sources: list[str] = field(default_factory=list)
    all_sources_failed: bool = False
    # The names of the sources that gave data, and of the sources that gave an error.
    ok_names: list[str] = field(default_factory=list)
    failed_names: list[str] = field(default_factory=list)


def _item_or_error(to_item: Callable[[Any], Item | None], entry: Any) -> Item | Exception | None:
    try:
        return to_item(entry)
    except BAD_DATA as error:
        return error


def parse_entries(entries: Iterable[Any], to_item: Callable[[Any], Item | None]) -> list[Item]:
    """Make an item from each entry of a source.

    `to_item` returns None for an entry that the digest cannot show. An entry
    with an unexpected shape is skipped. If all entries have an unexpected
    shape, the format of the source changed, and this raises ValueError.
    """
    results = [_item_or_error(to_item, entry) for entry in entries]
    errors = [result for result in results if isinstance(result, Exception)]
    if errors:
        log.warning("skipped %d of %d entries, first error: %r", len(errors), len(results), errors[0])
    if errors and len(errors) == len(results):
        raise ValueError(f"all {len(results)} entries have an unexpected shape")
    return [result for result in results if isinstance(result, Item)]
