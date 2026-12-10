"""Find the CVSS score of a CVE in its CVE record."""

import logging
import re
import urllib.error
from functools import cache
from itertools import chain
from typing import Any

from . import web
from .model import BAD_DATA

log = logging.getLogger(__name__)

CVE_RECORD_URL = "https://cveawg.mitre.org/api/cve/"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def find_id(text: str) -> str:
    """Return the first CVE id in the text, or an empty string."""
    match = CVE_ID.search(text)
    return match.group(0).upper() if match else ""


def _metric_scores(metric: dict[str, Any]) -> list[float]:
    """Return the base scores of one metric entry. An entry has one CVSS object for each CVSS version."""
    cvss_objects = [value for value in metric.values() if isinstance(value, dict)]
    return [float(cvss["baseScore"]) for cvss in cvss_objects if "baseScore" in cvss]


def highest_score(record: dict[str, Any]) -> float:
    """Return the highest CVSS base score in a CVE record, or 0 if the record has no score.

    The publisher of the CVE and other parties, such as CISA, can each add a score.
    """
    containers = record.get("containers", {})
    parts = [containers.get("cna", {}), *containers.get("adp", [])]
    metrics = chain.from_iterable(part.get("metrics", []) for part in parts)
    scores = chain.from_iterable(map(_metric_scores, metrics))
    return max(scores, default=0.0)


@cache
def score(cve_id: str) -> float:
    """Return the CVSS score of the CVE, or 0 if the score is not known."""
    try:
        return highest_score(web.get_json(CVE_RECORD_URL + cve_id))
    except urllib.error.HTTPError as error:
        # A new CVE can have no record yet. Then the API gives 404.
        level = logging.INFO if error.code == 404 else logging.WARNING
        log.log(level, "CVE record of %s: HTTP %d", cve_id, error.code)
    except (OSError, *BAD_DATA) as error:
        log.warning("CVE record of %s: the request failed: %r", cve_id, error)
    return 0.0
