from tocsin import text


def test_keyword_match_uses_whole_words_and_ignores_case() -> None:
    pattern = text.keyword_pattern(["nats", "opc ua"])
    assert pattern.search("github.com/nats-io/nats-server/v2")
    assert pattern.search("An OPC UA server")
    assert not pattern.search("Two senators")


def test_clean_removes_html_tags_and_line_breaks() -> None:
    assert text.clean("<p>About\n <b>NATS</b></p>") == "About NATS"


def test_clean_decodes_html_entities_that_a_feed_encoded_two_times() -> None:
    assert text.clean("&#x26;#xa;YARA-X 1.24.0 &#x26; YARA-X 1.25.0") == "YARA-X 1.24.0 & YARA-X 1.25.0"
    assert text.clean("Tom &amp;amp; Jerry &lt;b&gt;bold&lt;/b&gt;") == "Tom & Jerry bold"


def test_long_title_is_cut() -> None:
    assert len(text.title("x" * 500)) == text.TITLE_LENGTH


def test_empty_title_gets_a_placeholder() -> None:
    assert text.title(None) == "Untitled"


def test_web_link_is_http_or_https_and_not_too_long() -> None:
    assert text.is_web_link("https://x.example/1")
    assert not text.is_web_link("https://x.example/" + "a" * text.LINK_LENGTH)
    assert not text.is_web_link("javascript:alert(1)")
