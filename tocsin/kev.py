"""Source: the CISA Known Exploited Vulnerabilities catalogue."""

from typing import Any

from . import text, web
from .model import Item, parse_entries

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _item(entry: dict[str, Any]) -> Item:
    cve_id = entry["cveID"]
    name = entry.get("vulnerabilityName") or ""
    return Item(
        id=cve_id,
        title=text.title(f"{cve_id}: {name}"),
        link=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published=text.iso_date(entry["dateAdded"]),
        match_text=text.clean(f"{entry.get('vendorProject') or ''} {entry.get('product') or ''} {name}"),
    )


def fetch() -> list[Item]:
    """Return the full catalogue. It has no API for the newest entries only."""
    return parse_entries(web.get_json(URL)["vulnerabilities"], _item)
