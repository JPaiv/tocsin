import urllib.error
from datetime import date, datetime, timezone
from http.client import HTTPMessage
from typing import Any
from unittest import mock

import pytest

from tocsin import cve, epss, euvd, github, kev, osv, web


def _advisory(**fields: Any) -> dict[str, Any]:
    """Return a GitHub advisory as the API gives it, with `fields` changed."""
    advisory = {
        "ghsa_id": "GHSA-1",
        "summary": "Server crash",
        "severity": "high",
        "cvss": {"score": 8.2},
        "html_url": "https://github.com/advisories/GHSA-1",
        "published_at": "2026-11-20T10:00:00Z",
        "github_reviewed_at": "2026-11-27T10:00:00Z",
        "vulnerabilities": [{"package": {"ecosystem": "go", "name": "github.com/nats-io/nats-server/v2"}}],
    }
    return {**advisory, **fields}


def test_kev_entry_becomes_an_item() -> None:
    entry = {
        "cveID": "CVE-2026-1",
        "vendorProject": "Drupal",
        "product": "Core",
        "vulnerabilityName": "Drupal Core Bug",
        "dateAdded": "2026-11-27",
    }
    with mock.patch.object(web, "get_json", return_value={"vulnerabilities": [entry]}):
        (item,) = kev.fetch()
    assert item.id == "CVE-2026-1"
    assert item.title == "CVE-2026-1: Drupal Core Bug"
    assert item.link == "https://nvd.nist.gov/vuln/detail/CVE-2026-1"
    assert item.published == datetime(2026, 11, 27, tzinfo=timezone.utc)


def test_entry_with_an_unexpected_shape_is_skipped() -> None:
    good = {"cveID": "CVE-2026-1", "dateAdded": "2026-11-27"}
    bad_entries = [{"dateAdded": "2026-11-27"}, {"cveID": "CVE-2026-2", "dateAdded": None}, "text", None]
    with mock.patch.object(web, "get_json", return_value={"vulnerabilities": [good, *bad_entries]}):
        (item,) = kev.fetch()
    assert item.id == "CVE-2026-1"


def test_source_with_only_unexpected_entries_raises_value_error() -> None:
    with mock.patch.object(web, "get_json", return_value={"vulnerabilities": [{"x": 1}, {"y": 2}]}):
        with pytest.raises(ValueError, match="all 2 entries"):
            kev.fetch()


def test_euvd_entry_uses_the_cve_id_the_exploited_date_and_the_score() -> None:
    entry = {
        "id": "EUVD-2026-1",
        "description": "Drupal core bug",
        "datePublished": "Nov 26, 2026, 12:44:43 AM",
        "exploitedSince": "Nov 27, 2026, 12:00:00 AM",
        "baseScore": 9.8,
        "aliases": "GHSA-1\nCVE-2026-1\n",
    }
    with mock.patch.object(web, "get_json", return_value=[entry]):
        (item,) = euvd.fetch()
    assert item.id == "CVE-2026-1"
    assert item.title == "CVE-2026-1: Drupal core bug"
    assert item.link == "https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-1"
    assert item.published == datetime(2026, 11, 27, tzinfo=timezone.utc)
    assert (item.severity, item.score) == ("critical", 9.8)


def test_euvd_entry_with_no_cve_id_keeps_its_euvd_id_and_has_no_severity() -> None:
    entry = {"id": "EUVD-2026-2", "datePublished": "Nov 26, 2026, 1:00:00 PM", "aliases": None, "baseScore": -1}
    with mock.patch.object(web, "get_json", return_value=[entry]):
        (item,) = euvd.fetch()
    assert item.id == "EUVD-2026-2"
    assert item.published == datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
    assert (item.severity, item.score) == ("", 0.0)


def test_github_advisory_has_a_severity_and_the_package_names_in_the_match_text() -> None:
    with mock.patch.object(web, "get_json", return_value=[_advisory()]):
        (item,) = github.fetch("go", date(2026, 11, 25))
    assert item.title == "Server crash"
    assert (item.severity, item.score) == ("high", 8.2)
    assert "nats-server" in item.match_text


def test_github_advisory_has_the_review_date_as_its_date() -> None:
    reviewed_late, not_reviewed = _advisory(), _advisory(ghsa_id="GHSA-2", github_reviewed_at=None)
    with mock.patch.object(web, "get_json", return_value=[reviewed_late, not_reviewed]):
        first, second = github.fetch("go", date(2026, 11, 25))
    assert first.published == datetime(2026, 11, 27, 10, 0, tzinfo=timezone.utc)
    assert second.published == datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)


def test_github_request_asks_for_one_ecosystem_and_the_changes_since_a_date() -> None:
    with mock.patch.object(web, "get_json", return_value=[]) as get_json:
        github.fetch("go", date(2026, 11, 25))
    url = get_json.call_args.args[0]
    assert "ecosystem=go" in url
    assert "modified=%3E%3D2026-11-25" in url


def test_github_token_goes_into_the_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    with mock.patch.object(web, "get_json", return_value=[]) as get_json:
        github.fetch("go", date(2026, 11, 25))
    assert get_json.call_args.args[1] == {"Authorization": "Bearer t"}


def test_github_advisory_with_null_fields_is_an_item() -> None:
    nulls = _advisory(summary=None, severity=None, cvss=None, vulnerabilities=[{"package": None}])
    with mock.patch.object(web, "get_json", return_value=[nulls]):
        (item,) = github.fetch("go", date(2026, 11, 25))
    assert (item.title, item.severity, item.score) == ("Untitled", "", 0.0)


def test_github_repository_advisory_has_the_repository_in_the_match_text() -> None:
    link = "https://github.com/ClickHouse/ClickHouse/security/advisories/GHSA-2"
    with mock.patch.object(web, "get_json", return_value=[_advisory(html_url=link)]) as get_json:
        (item,) = github.fetch_repo("ClickHouse/ClickHouse")
    assert "ClickHouse/ClickHouse" in item.match_text
    assert "/repos/ClickHouse/ClickHouse/security-advisories" in get_json.call_args.args[0]


def test_osv_title_starts_with_the_package() -> None:
    body = b'{"vulns": [{"id": "GO-2026-1", "summary": "HTTP/2 crash", "published": "2026-11-11T02:51:11Z"}]}'
    with mock.patch.object(web, "post_json", return_value=body) as post_json:
        (item,) = osv.fetch("Go", "stdlib")
    assert item.title == "Go stdlib: HTTP/2 crash"
    assert item.link == "https://osv.dev/vulnerability/GO-2026-1"
    assert post_json.call_args.args[1] == {"package": {"ecosystem": "Go", "name": "stdlib"}}


def test_osv_query_gets_more_than_one_attempt() -> None:
    with mock.patch.object(web, "post_json", return_value=b"{}") as post_json:
        osv.fetch("Go", "stdlib")
    assert post_json.call_args.args[2] > 1


def test_cve_score_is_the_highest_score_of_the_record() -> None:
    record = {
        "containers": {
            "cna": {"metrics": [{"format": "CVSS", "cvssV3_1": {"baseScore": 6.5}}, {"other": {"type": "x"}}]},
            "adp": [{"metrics": [{"cvssV4_0": {"baseScore": 8.3}}]}, {}],
        }
    }
    with mock.patch.object(web, "get_json", return_value=record) as get_json:
        assert cve.score("CVE-2026-1111") == 8.3
    assert get_json.call_args.args[0].endswith("/CVE-2026-1111")


def test_cve_with_no_record_has_the_score_zero() -> None:
    not_found = urllib.error.HTTPError("https://c.example", 404, "Not Found", HTTPMessage(), None)
    with mock.patch.object(web, "get_json", side_effect=not_found):
        assert cve.score("CVE-2026-1111") == 0.0


def test_cve_record_with_no_score_or_an_unexpected_shape_has_the_score_zero() -> None:
    with mock.patch.object(web, "get_json", return_value={"containers": {"cna": {}}}):
        assert cve.score("CVE-2026-1111") == 0.0
    with mock.patch.object(web, "get_json", return_value=["not a record"]):
        assert cve.score("CVE-2026-2222") == 0.0


def test_cve_score_is_read_one_time_for_each_cve() -> None:
    with mock.patch.object(web, "get_json", return_value={}) as get_json:
        cve.score("CVE-2026-1111")
        cve.score("CVE-2026-1111")
    # One request for the CVE record and one for the NVD.
    assert get_json.call_count == 2


def test_find_id_gives_the_first_cve_id() -> None:
    assert cve.find_id("Fix for cve-2026-12345 and CVE-2026-2222") == "CVE-2026-12345"
    assert cve.find_id("https://news.example/1") == ""


def test_github_ecosystem_advisory_has_its_packages_one_time_each() -> None:
    other = {"package": {"ecosystem": "pip", "name": "FastAPI"}}
    no_name = {"package": {"ecosystem": "pip", "name": None}}
    vulnerabilities = [*_advisory()["vulnerabilities"], other, other, no_name]
    with mock.patch.object(web, "get_json", return_value=[_advisory(vulnerabilities=vulnerabilities)]):
        (item,) = github.fetch("go", date(2026, 11, 25))
    assert item.packages == ("go github.com/nats-io/nats-server/v2", "pip fastapi")


def test_github_repository_advisory_has_no_packages() -> None:
    with mock.patch.object(web, "get_json", return_value=[_advisory()]):
        (item,) = github.fetch_repo("example/server")
    assert item.packages == ()


def test_epss_scores_come_from_one_request_for_all_ids() -> None:
    data = {"data": [{"cve": "cve-2026-1", "epss": "0.42"}, {"cve": "CVE-2026-2", "epss": "0.001"}]}
    with mock.patch.object(web, "get_json", return_value=data) as get_json:
        assert epss.scores(["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]) == {"CVE-2026-1": 0.42, "CVE-2026-2": 0.001}
    get_json.assert_called_once_with(f"{epss.URL}?cve=CVE-2026-1,CVE-2026-2,CVE-2026-3")


def test_epss_asks_in_batches() -> None:
    ids = [f"CVE-2026-{number}" for number in range(epss.BATCH_SIZE + 1)]
    with mock.patch.object(web, "get_json", return_value={"data": []}) as get_json:
        epss.scores(ids)
    assert get_json.call_count == 2


def _nvd_response(*metric_lists: tuple[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return {"vulnerabilities": [{"cve": {"id": "CVE-2026-1111", "metrics": dict(metric_lists)}}]}


def test_cve_with_no_score_in_the_record_gets_the_highest_nvd_score() -> None:
    nvd = _nvd_response(
        ("cvssMetricV31", [{"cvssData": {"baseScore": 7.5}}, {"cvssData": {"baseScore": 9.1}}]),
        ("cvssMetricV2", [{"cvssData": {"baseScore": 5.0}}]),
        ("ssvcV203", [{"ssvcData": {}}]),
    )
    with mock.patch.object(web, "get_json", side_effect=[{"containers": {"cna": {}}}, nvd]) as get_json:
        assert cve.score("CVE-2026-1111") == 9.1
    assert get_json.call_args.args[0] == f"{cve.NVD_URL}CVE-2026-1111"
    assert get_json.call_args.kwargs == {"attempts": 1}


def test_cve_with_a_score_in_the_record_does_not_ask_the_nvd() -> None:
    record = {"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 6.5}}]}}}
    with mock.patch.object(web, "get_json", return_value=record) as get_json:
        assert cve.score("CVE-2026-1111") == 6.5
    assert get_json.call_count == 1


def test_nvd_error_or_an_entry_with_no_score_gives_the_score_zero() -> None:
    limit = urllib.error.HTTPError("https://n.example", 403, "Forbidden", HTTPMessage(), None)
    with mock.patch.object(web, "get_json", side_effect=[{}, limit]):
        assert cve.score("CVE-2026-1111") == 0.0
    with mock.patch.object(web, "get_json", side_effect=[{}, _nvd_response()]):
        assert cve.score("CVE-2026-2222") == 0.0
    with mock.patch.object(web, "get_json", side_effect=[{}, {"vulnerabilities": ["not an entry"]}]):
        assert cve.score("CVE-2026-3333") == 0.0
