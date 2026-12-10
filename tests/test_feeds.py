from datetime import datetime, timezone
from unittest import mock

import pytest

from tocsin import jsonfeed, rss, web

RSS = b"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>News</title>
<item><title>First &lt;b&gt;story&lt;/b&gt;</title><link>https://news.example/1</link>
<pubDate>Fri, 27 Nov 2026 14:26:04 -0500</pubDate><description>&lt;p&gt;About NATS&lt;/p&gt;</description></item>
<item><title>No description</title><link>https://news.example/2</link>
<pubDate>Fri, 27 Nov 26 12:00:00 +0000</pubDate></item>
<item><title>No date</title><link>https://news.example/3</link></item>
<item><title>Bad link</title><link>javascript:alert(1)</link>
<pubDate>Fri, 27 Nov 2026 12:00:00 +0000</pubDate></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>Advisories</title>
<entry><title>RUSTSEC-1: tokio</title><link rel="self" href="https://a.example/self"/>
<link rel="alternate" href="https://a.example/1"/><updated>2026-11-27T12:00:00Z</updated>
<summary>Data race</summary></entry>
</feed>"""


def test_rss_item_has_the_link_as_id_a_clean_title_and_its_date() -> None:
    first = rss.parse(RSS)[0]
    assert first.id == first.link == "https://news.example/1"
    assert first.title == "First story"
    assert first.published == datetime.fromisoformat("2026-11-27T14:26:04-05:00")
    assert first.match_text == "First story About NATS"


def test_rss_item_with_no_description_has_only_the_title_in_the_match_text() -> None:
    no_description = rss.parse(RSS)[1]
    assert no_description.match_text == "No description"
    assert no_description.published == datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)


def test_rss_items_with_no_date_or_a_bad_link_are_not_in_the_result() -> None:
    assert [item.title for item in rss.parse(RSS)] == ["First story", "No description"]


def test_atom_entry_uses_the_link_to_the_web_page() -> None:
    (item,) = rss.parse(ATOM)
    assert item.link == "https://a.example/1"
    assert item.published == datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
    assert item.match_text == "RUSTSEC-1: tokio Data race"


def test_data_that_is_not_xml_raises_value_error() -> None:
    with pytest.raises(ValueError, match="not a feed"):
        rss.parse(b"<html><body>blocked")


def test_feed_with_entity_declarations_raises_value_error() -> None:
    bomb = b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY a "aaaa">]><rss><channel/></rss>'
    with pytest.raises(ValueError, match="entities"):
        rss.parse(bomb)


def test_feed_uses_the_encoding_of_the_xml_declaration() -> None:
    feed = '<?xml version="1.0" encoding="iso-8859-1"?><rss><channel><item><title>Päivitys</title>'
    feed += "<link>https://f.example/1</link><pubDate>Fri, 27 Nov 2026 12:00:00 +0000</pubDate></item></channel></rss>"
    (item,) = rss.parse(feed.encode("iso-8859-1"))
    assert item.title == "Päivitys"


def test_json_feed_entry_has_the_content_in_the_match_text() -> None:
    entry = {
        "url": "https://k.example/1",
        "summary": "CVE-1: kubelet bug",
        "content_text": "Kubernetes clusters",
        "date_published": "2026-11-05T17:21:19Z",
    }
    bad_link = {"url": "mailto:x", "summary": "Bad link", "date_published": "2026-11-05T17:21:19Z"}
    no_date = {"url": "https://k.example/2", "summary": "No date"}
    with mock.patch.object(web, "get_json", return_value={"items": [entry, bad_link, no_date]}):
        (item,) = jsonfeed.fetch("https://k.example/feed.json")
    assert item.title == "CVE-1: kubelet bug"
    assert item.match_text == "CVE-1: kubelet bug Kubernetes clusters"
    assert item.published == datetime(2026, 11, 5, 17, 21, 19, tzinfo=timezone.utc)
