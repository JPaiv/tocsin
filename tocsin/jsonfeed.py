"""Source: a feed in the JSON Feed format. The Kubernetes CVE feed has this format."""

from typing import Any

from . import text, web
from .model import Item, parse_entries


def _item(entry: dict[str, Any]) -> Item | None:
    """Return the item, or None if the link is not a web link. An entry with no date raises ValueError."""
    link = entry.get("url") or entry.get("external_url") or ""
    if not text.is_web_link(link):
        return None
    name = entry.get("title") or entry.get("summary") or ""
    content = entry.get("content_text") or ""
    return Item(
        id=link,
        title=text.title(name),
        link=link,
        published=text.iso_date(entry.get("date_published") or ""),
        match_text=text.clean(f"{name} {content}"),
    )


def fetch(url: str) -> list[Item]:
    return parse_entries(web.get_json(url)["items"], _item)
