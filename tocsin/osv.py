"""Source: OSV, the advisories of one package. The bot uses it for the Go standard library."""

import json
from functools import partial
from typing import Any

from . import text, web
from .model import Item, parse_entries

URL = "https://api.osv.dev/v1/query"
# The query changes nothing in OSV, so a second attempt is safe.
ATTEMPTS = 3


def _item(vuln: dict[str, Any], package: str) -> Item:
    vuln_id = vuln["id"]
    # An OSV summary does not name the package. With the package in the title, the
    # reader sees what the advisory is about, and a keyword such as "go stdlib" matches.
    name = f"{package}: {vuln.get('summary') or vuln_id}"
    return Item(
        id=vuln_id,
        title=text.title(name),
        link=f"https://osv.dev/vulnerability/{vuln_id}",
        published=text.iso_date(vuln["published"]),
        match_text=text.clean(name),
    )


def fetch(ecosystem: str, name: str) -> list[Item]:
    """Return all advisories of the package `name` in `ecosystem`."""
    body = web.post_json(URL, {"package": {"ecosystem": ecosystem, "name": name}}, ATTEMPTS)
    vulns = json.loads(body).get("vulns", [])
    return parse_entries(vulns, partial(_item, package=f"{ecosystem} {name}"))
