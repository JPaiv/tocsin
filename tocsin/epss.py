"""Source: EPSS, the probability that attackers use a CVE in the next 30 days."""

from itertools import chain
from typing import Any

from . import web

URL = "https://api.first.org/data/v1/epss"
# The API gives a maximum of 100 entries for each request.
BATCH_SIZE = 100


def _batch_scores(cve_ids: list[str]) -> list[tuple[str, float]]:
    entries: list[dict[str, Any]] = web.get_json(f"{URL}?cve={','.join(cve_ids)}")["data"]
    return [(entry["cve"].upper(), float(entry["epss"])) for entry in entries]


def scores(cve_ids: list[str]) -> dict[str, float]:
    """Return the EPSS probability, from 0 to 1, of each CVE that EPSS knows."""
    batches = [cve_ids[start : start + BATCH_SIZE] for start in range(0, len(cve_ids), BATCH_SIZE)]
    return dict(chain.from_iterable(map(_batch_scores, batches)))
