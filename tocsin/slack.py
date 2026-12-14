"""Format the digest and post it to a Slack incoming webhook."""

import logging
from itertools import chain
from typing import Any

from . import web
from .model import Item, Section

log = logging.getLogger(__name__)

# Slack refuses a block with more than 3000 characters of text. This leaves a margin.
BLOCK_LENGTH = 2900

# The digest shows an EPSS probability from this value up.
EPSS_SHOWN = 0.1

# Only the two severities that can need a fast response get a mark.
SEVERITY_MARK = {"critical": ":red_circle: ", "high": ":large_orange_circle: "}


def _escape(raw: str) -> str:
    """Escape the three characters that have a function in Slack text."""
    return raw.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _link_target(link: str) -> str:
    """Encode the characters that end the URL part of a Slack link."""
    return link.replace("|", "%7C").replace("<", "%3C").replace(">", "%3E")


def _severity(item: Item) -> str:
    """Return the severity text before the title, for example "*high 8.2* ". No severity gives no text."""
    if not item.severity:
        return ""
    score = f" {item.score:.1f}" if item.score else ""
    mark = SEVERITY_MARK.get(item.severity, "")
    return f"{mark}*{item.severity}{score}* "


def _origin(item: Item) -> str:
    """Return the source, the matched keyword and a high EPSS value after the title.

    An example is " · NCSC-FI · kubernetes · EPSS 42%".
    """
    epss = f"EPSS {item.epss:.0%}" if item.epss >= EPSS_SHOWN else ""
    parts = [part for part in (item.source, item.keyword, epss) if part]
    return "".join(f" · {_escape(part)}" for part in parts)


def _item_line(item: Item) -> str:
    return f"• {_severity(item)}<{_link_target(item.link)}|{_escape(item.title)}>{_origin(item)}"


def _section_lines(section: Section) -> list[str]:
    lines = [f"*{_escape(section.title)}*"]
    for item in section.items:
        lines.append(_item_line(item))
        lines.extend(f"    {_escape(note)}" for note in item.inventory)
    return lines


def _block_texts(lines: list[str]) -> list[str]:
    """Join the lines into texts that each fit into one Slack block."""
    texts = [lines[0]]
    for line in lines[1:]:
        if len(texts[-1]) + len(line) < BLOCK_LENGTH:
            texts[-1] += "\n" + line
        else:
            texts.append(line)
    return texts


def _section_block(block_text: str) -> dict[str, Any]:
    return {"type": "section", "text": {"type": "mrkdwn", "text": block_text}}


def _failed_sources_blocks(sections: list[Section]) -> list[dict[str, Any]]:
    """Return a block that names the sources with an error, or no block."""
    failed = list(chain.from_iterable(section.failed_sources for section in sections))
    if not failed:
        return []
    line = f":warning: No data from: {_escape(', '.join(failed))}"
    return [{"type": "context", "elements": [{"type": "mrkdwn", "text": line}]}]


def build_payload(title: str, sections: list[Section], mark: str = ":shield:") -> dict[str, Any]:
    """Return the webhook payload. `text` is the notification text. `mark` is the emoji before the title."""
    header = {"type": "header", "text": {"type": "plain_text", "text": f"{mark} {title}", "emoji": True}}
    sections_with_items = [section for section in sections if section.items]
    block_texts = chain.from_iterable(_block_texts(_section_lines(section)) for section in sections_with_items)
    count = sum(len(section.items) for section in sections_with_items)
    return {
        "text": f"{title}: {count} new {'item' if count == 1 else 'items'}",
        "blocks": [header, *map(_section_block, block_texts), *_failed_sources_blocks(sections)],
        # Without these, Slack adds a preview for some of the links.
        "unfurl_links": False,
        "unfurl_media": False,
    }


def health_payload(failed: list[str], recovered: list[str], hours: int) -> dict[str, Any]:
    """Return the payload that names the sources with a long failure and the sources that give data again."""
    failed_lines = [f":warning: No data from *{_escape(name)}* for {hours} hours." for name in failed]
    recovered_lines = [f":white_check_mark: *{_escape(name)}* gives data again." for name in recovered]
    lines = "\n".join(failed_lines + recovered_lines)
    return {"text": lines, "blocks": [_section_block(lines)]}


def _block_text(block: dict[str, Any]) -> str:
    if block["type"] == "context":
        return str(block["elements"][0]["text"])
    return str(block["text"]["text"])


def as_text(payload: dict[str, Any]) -> str:
    """Return the text of the payload blocks. The dry run prints it, so it shows the blocks that Slack gets."""
    return "\n\n".join(map(_block_text, payload["blocks"])) + "\n"


def post(webhook_url: str, payload: dict[str, Any]) -> None:
    """Post the payload. An HTTP error status raises OSError."""
    web.post_json(webhook_url, payload)
    log.info("posted to Slack")
