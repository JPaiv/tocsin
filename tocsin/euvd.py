"""Source: the ENISA EU Vulnerability Database, the list of exploited vulnerabilities."""

from datetime import datetime, timezone
from typing import Any

from . import text, web
from .model import Item, parse_entries, severity_of

URL = "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"
DATE_FORMAT = "%b %d, %Y, %I:%M:%S %p"


def _date(raw: str) -> datetime:
    """Parse the date format of the API, for example Nov 27, 2026, 12:00:00 AM."""
    # The API can put a narrow no-break space before AM or PM. split() treats it as whitespace.
    with_plain_spaces = " ".join(raw.split())
    return datetime.strptime(with_plain_spaces, DATE_FORMAT).replace(tzinfo=timezone.utc)


def _item_id(entry: dict[str, Any]) -> str:
    """Return the CVE id of the entry, so that the same CVE from CISA has the same id.

    An entry with no CVE id keeps its EUVD id.
    """
    aliases: list[str] = (entry.get("aliases") or "").split()
    cve_ids = [alias for alias in aliases if alias.startswith("CVE-")]
    return cve_ids[0] if cve_ids else str(entry["id"])


def _item(entry: dict[str, Any]) -> Item:
    item_id = _item_id(entry)
    description = entry.get("description") or ""
    score = max(float(entry.get("baseScore") or 0), 0.0)
    return Item(
        id=item_id,
        title=text.title(f"{item_id}: {description}"),
        link=f"https://euvd.enisa.europa.eu/vulnerability/{entry['id']}",
        published=_date(entry.get("exploitedSince") or entry["datePublished"]),
        match_text=text.clean(description),
        severity=severity_of(score),
        score=score,
    )


def fetch() -> list[Item]:
    return parse_entries(web.get_json(URL), _item)
