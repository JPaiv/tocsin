"""Find the CVSS score of a CVE in its CVE record, or in the NVD if the record has none."""

import logging
import re
import urllib.error
from collections.abc import Callable
from functools import cache
from itertools import chain
from typing import Any

from . import web
from .model import BAD_DATA

log = logging.getLogger(__name__)

CVE_RECORD_URL = "https://cveawg.mitre.org/api/cve/"
# NIST adds its own score to many CVEs that have none in the CVE record.
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
# Without an API key, the NVD permits 5 requests in 30 seconds. A second attempt
# uses the limit of the next CVE, so there is none.
NVD_ATTEMPTS = 1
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


def _nvd_metrics(vulnerability: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the metric entries of one NVD result. The metrics have one list for each CVSS version."""
    metric_lists = vulnerability["cve"].get("metrics", {}).values()
    return list(chain.from_iterable(metric_lists))


def nvd_highest_score(response: dict[str, Any]) -> float:
    """Return the highest CVSS base score in an NVD response, or 0 if it has no score."""
    metrics = chain.from_iterable(map(_nvd_metrics, response.get("vulnerabilities", [])))
    # An entry that is not a CVSS metric has no "cvssData".
    scores = [float(metric["cvssData"]["baseScore"]) for metric in metrics if "cvssData" in metric]
    return max(scores, default=0.0)


def _score_from(name: str, cve_id: str, read: Callable[[], float]) -> float:
    """Return the score that `read` gives, or 0 if the request fails. `name` is for the log."""
    try:
        return read()
    except urllib.error.HTTPError as error:
        # A new CVE can have no record yet. Then the API gives 404.
        level = logging.INFO if error.code == 404 else logging.WARNING
        log.log(level, "%s of %s: HTTP %d", name, cve_id, error.code)
    except (OSError, *BAD_DATA) as error:
        log.warning("%s of %s: the request failed: %r", name, cve_id, error)
    return 0.0


def _record_score(cve_id: str) -> float:
    return highest_score(web.get_json(CVE_RECORD_URL + cve_id))


def _nvd_score(cve_id: str) -> float:
    return nvd_highest_score(web.get_json(NVD_URL + cve_id, attempts=NVD_ATTEMPTS))


@cache
def score(cve_id: str) -> float:
    """Return the CVSS score of the CVE, or 0 if the score is not known.

    The CVE record comes first. If it has no score, the NVD is the second source.
    """
    from_record = _score_from("CVE record", cve_id, lambda: _record_score(cve_id))
    return from_record or _score_from("NVD entry", cve_id, lambda: _nvd_score(cve_id))
