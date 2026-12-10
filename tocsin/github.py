"""Source: GitHub security advisories, of one package ecosystem or of one repository."""

import logging
import os
import urllib.parse
from dataclasses import replace
from datetime import date
from typing import Any

from . import text, web
from .model import SEVERITIES, Item, parse_entries

log = logging.getLogger(__name__)

API = "https://api.github.com"
PAGE_SIZE = 100


def _headers() -> dict[str, str]:
    """Return the token header. Without a token, GitHub permits 60 requests each hour from one address."""
    token = os.environ.get("GITHUB_TOKEN", "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def _package_names(advisory: dict[str, Any]) -> str:
    vulnerabilities = advisory.get("vulnerabilities") or []
    packages = [vulnerability.get("package") or {} for vulnerability in vulnerabilities]
    return " ".join(package.get("name") or "" for package in packages)


def _package(vulnerability: dict[str, Any]) -> str:
    """Return the package as "<ecosystem> <name>" in lower case, or an empty text if a part is missing."""
    package = vulnerability.get("package") or {}
    ecosystem, name = package.get("ecosystem") or "", package.get("name") or ""
    return f"{ecosystem} {name}".lower() if ecosystem and name else ""


def _packages(advisory: dict[str, Any]) -> tuple[str, ...]:
    """Return the packages of the advisory, each one time."""
    names = map(_package, advisory.get("vulnerabilities") or [])
    return tuple(dict.fromkeys(name for name in names if name))


def _item(advisory: dict[str, Any]) -> Item:
    summary = advisory.get("summary") or ""
    severity = advisory.get("severity") or ""
    link = advisory["html_url"]
    # GitHub can review an advisory some days after its publication. The review date is
    # the date when the advisory comes into the database that this source reads.
    listed_at = advisory.get("github_reviewed_at") or advisory["published_at"]
    return Item(
        id=advisory["ghsa_id"],
        title=text.title(summary),
        link=link,
        published=text.iso_date(listed_at),
        # The link of a repository advisory has the repository name. With the link in this
        # text, a keyword such as "clickhouse" matches all advisories of that repository.
        match_text=text.clean(f"{summary} {_package_names(advisory)} {link}"),
        severity=severity if severity in SEVERITIES else "",
        score=float((advisory.get("cvss") or {}).get("score") or 0),
    )


def _item_with_packages(advisory: dict[str, Any]) -> Item:
    return replace(_item(advisory), packages=_packages(advisory))


def fetch(ecosystem: str, since: date) -> list[Item]:
    """Return the reviewed advisories of `ecosystem` that GitHub published or changed on or after `since`.

    This reads one page of 100 advisories, the newest first. If there are more,
    the older ones are not read, and the log has a warning.
    """
    query = urllib.parse.urlencode(
        {"type": "reviewed", "ecosystem": ecosystem, "modified": f">={since.isoformat()}", "per_page": PAGE_SIZE}
    )
    advisories = web.get_json(f"{API}/advisories?{query}", _headers())
    if len(advisories) >= PAGE_SIZE:
        log.warning("GitHub has more than %d advisories for %s, the older ones are not read", PAGE_SIZE, ecosystem)
    return parse_entries(advisories, _item_with_packages)


def fetch_repo(repo: str) -> list[Item]:
    """Return the newest published advisories of the repository `owner/name`.

    The items have no packages. The config names the repository, so the keywords decide.
    """
    url = f"{API}/repos/{repo}/security-advisories?state=published"
    return parse_entries(web.get_json(url, _headers()), _item)
