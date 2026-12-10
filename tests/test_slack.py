from conftest import make_item

from tocsin import slack
from tocsin.model import NO_SCORE, Section


def _lines(section: Section) -> list[str]:
    """Return the item lines of a digest that has this section only."""
    payload = slack.build_payload("T", [section])
    section_text: str = payload["blocks"][1]["text"]["text"]
    return section_text.splitlines()[1:]


def test_payload_has_a_header_and_one_block_for_each_section_with_items() -> None:
    sections = [Section("KEV", [make_item("1")]), Section("Empty", []), Section("News", [make_item("2")])]
    payload = slack.build_payload("Security news", sections)
    assert [block["type"] for block in payload["blocks"]] == ["header", "section", "section"]
    assert payload["blocks"][1]["text"]["text"] == "*KEV*\n• <https://x.example/1|1>"


def test_payload_turns_off_link_previews() -> None:
    payload = slack.build_payload("T", [Section("S", [make_item("1")])])
    assert payload["unfurl_links"] is False
    assert payload["unfurl_media"] is False


def test_notification_text_counts_the_items() -> None:
    one = slack.build_payload("T", [Section("S", [make_item("1")])])
    two = slack.build_payload("T", [Section("S", [make_item("1"), make_item("2")])])
    assert one["text"] == "T: 1 new item"
    assert two["text"] == "T: 2 new items"


def test_long_section_goes_into_more_than_one_block() -> None:
    items = [make_item(str(number), title="T" * 150) for number in range(30)]
    payload = slack.build_payload("T", [Section("News", items)])
    texts = [block["text"]["text"] for block in payload["blocks"][1:]]
    assert len(texts) > 1
    assert all(len(block_text) <= 3000 for block_text in texts)
    assert sum(block_text.count("•") for block_text in texts) == 30


def test_title_and_link_cannot_break_the_slack_link() -> None:
    item = make_item("1", title="<!channel> a & b", link="https://x.example/a|b>c")
    assert _lines(Section("S", [item])) == ["• <https://x.example/a%7Cb%3Ec|&lt;!channel&gt; a &amp; b>"]


def test_line_shows_the_severity_before_the_title() -> None:
    items = [
        make_item("1", severity="critical", score=9.8),
        make_item("2", severity="medium"),
        make_item("3", severity=NO_SCORE),
        make_item("4"),
    ]
    assert _lines(Section("S", items)) == [
        "• :red_circle: *critical 9.8* <https://x.example/1|1>",
        "• *medium* <https://x.example/2|2>",
        "• *no score yet* <https://x.example/3|3>",
        "• <https://x.example/4|4>",
    ]


def test_line_shows_the_source_and_the_keyword_after_the_title() -> None:
    items = [make_item("1", source="NCSC-FI", keyword="kubernetes"), make_item("2", source="CISA KEV")]
    assert _lines(Section("S", items)) == [
        "• <https://x.example/1|1> · NCSC-FI · kubernetes",
        "• <https://x.example/2|2> · CISA KEV",
    ]


def test_last_block_names_the_sources_with_an_error() -> None:
    sections = [Section("A", [make_item("1")], ["CISA KEV (no response)"]), Section("B", [], ["AWS (unexpected data)"])]
    payload = slack.build_payload("T", sections)
    last = payload["blocks"][-1]
    assert last["type"] == "context"
    assert last["elements"][0]["text"] == ":warning: No data from: CISA KEV (no response), AWS (unexpected data)"


def test_as_text_shows_all_blocks_of_the_payload() -> None:
    payload = slack.build_payload("T", [Section("S", [make_item("1")], ["AWS (no response)"])])
    assert slack.as_text(payload) == (
        ":shield: T\n\n*S*\n• <https://x.example/1|1>\n\n:warning: No data from: AWS (no response)\n"
    )


def test_line_shows_only_a_high_epss_value() -> None:
    items = [make_item("1", source="CISA KEV", epss=0.424), make_item("2", source="CISA KEV", epss=0.09)]
    payload = slack.build_payload("T", [Section("S", items)])
    assert payload["blocks"][1]["text"]["text"].splitlines()[1:] == [
        "• <https://x.example/1|1> · CISA KEV · EPSS 42%",
        "• <https://x.example/2|2> · CISA KEV",
    ]
