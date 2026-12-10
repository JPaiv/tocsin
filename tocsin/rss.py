"""Source: an RSS 2.0 or Atom feed."""

import xml.etree.ElementTree as ET
from datetime import datetime

from . import text, web
from .model import Item, parse_entries

ATOM = "{http://www.w3.org/2005/Atom}"


def _make_item(link: str, title: str | None, summary: str | None, published: datetime) -> Item | None:
    """Return the item, or None if the link is not a web link."""
    if not text.is_web_link(link):
        return None
    return Item(
        id=link,
        title=text.title(title),
        link=link,
        published=published,
        match_text=text.clean(f"{title or ''} {summary or ''}"),
    )


def _rss_item(element: ET.Element) -> Item | None:
    """Make an item from an RSS <item>. An item with no valid date raises ValueError."""
    link = (element.findtext("link") or "").strip()
    published = text.mail_date(element.findtext("pubDate") or "")
    return _make_item(link, element.findtext("title"), element.findtext("description"), published)


def _atom_link(entry: ET.Element) -> str:
    """Return the link to the web page of the entry. An entry can also have links to itself and to files."""
    links = entry.findall(f"{ATOM}link")
    page_links = [link for link in links if link.get("rel", "alternate") == "alternate"]
    candidates = page_links or links
    if not candidates:
        return ""
    return candidates[0].get("href", "").strip()


def _atom_item(entry: ET.Element) -> Item | None:
    """Make an item from an Atom <entry>. An entry with no valid date raises ValueError."""
    raw_date = entry.findtext(f"{ATOM}published") or entry.findtext(f"{ATOM}updated") or ""
    published = text.iso_date(raw_date)
    return _make_item(_atom_link(entry), entry.findtext(f"{ATOM}title"), entry.findtext(f"{ATOM}summary"), published)


def parse(xml_data: bytes) -> list[Item]:
    """Return the items of the feed. Raise ValueError if the data is not XML or if it declares entities."""
    # A feed has no use for entity declarations, and they can make the parser use much memory.
    if b"<!ENTITY" in xml_data:
        raise ValueError("the feed declares XML entities")
    try:
        # The parser gets bytes, so that it reads the encoding from the XML declaration.
        root = ET.fromstring(xml_data)
    except ET.ParseError as error:
        raise ValueError(f"not a feed: {error}") from error
    rss_items = parse_entries(root.iterfind("./channel/item"), _rss_item)
    atom_items = parse_entries(root.iterfind(f"./{ATOM}entry"), _atom_item)
    return rss_items + atom_items


def fetch(url: str) -> list[Item]:
    return parse(web.get_bytes(url))
