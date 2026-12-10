import time
import urllib.error
import urllib.request
from http.client import HTTPMessage
from io import BytesIO
from unittest import mock

import pytest

from tocsin import web


def _response(body: bytes) -> mock.MagicMock:
    response = mock.MagicMock()
    response.__enter__.return_value.read.return_value = body
    return response


@pytest.mark.parametrize("url", ["file:///etc/passwd", "http://x.example/feed", "ftp://x.example/feed"])
def test_url_that_is_not_https_is_refused(url: str) -> None:
    with pytest.raises(ValueError, match="not an HTTPS URL"):
        web.get_bytes(url)


def test_redirect_to_a_url_that_is_not_https_is_refused() -> None:
    handler = web._HttpsOnlyRedirects()
    request = urllib.request.Request("https://x.example/feed")
    with pytest.raises(urllib.error.HTTPError, match="not HTTPS"):
        handler.redirect_request(request, BytesIO(), 302, "Found", HTTPMessage(), "http://x.example/feed")


def test_redirect_to_an_https_url_is_followed() -> None:
    handler = web._HttpsOnlyRedirects()
    request = urllib.request.Request("https://x.example/feed")
    redirected = handler.redirect_request(request, BytesIO(), 302, "Found", HTTPMessage(), "https://y.example/feed")
    assert redirected is not None
    assert redirected.full_url == "https://y.example/feed"


def test_body_that_is_too_large_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web, "MAX_BYTES", 10)
    with mock.patch.object(web._OPENER, "open", return_value=_response(b"x" * 11)):
        with pytest.raises(ValueError, match="larger than 10 bytes"):
            web.get_bytes("https://x.example/feed")


def test_extra_headers_do_not_go_to_the_target_of_a_redirect() -> None:
    with mock.patch.object(web._OPENER, "open", return_value=_response(b"[]")) as opened:
        web.get_json("https://api.example/x", {"Authorization": "Bearer t"})
    request = opened.call_args.args[0]
    assert request.unredirected_hdrs == {"Authorization": "Bearer t"}
    assert "Authorization" not in request.headers


def test_get_tries_again_after_a_temporary_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    results = [urllib.error.URLError("timeout"), _response(b"ok")]
    with mock.patch.object(web._OPENER, "open", side_effect=results) as opened:
        assert web.get_bytes("https://x.example/feed") == b"ok"
    assert opened.call_count == 2


def test_get_does_not_try_again_after_404() -> None:
    not_found = urllib.error.HTTPError("https://x.example/feed", 404, "Not Found", HTTPMessage(), None)
    with mock.patch.object(web._OPENER, "open", side_effect=not_found) as opened:
        with pytest.raises(urllib.error.HTTPError):
            web.get_bytes("https://x.example/feed")
    assert opened.call_count == 1


def test_post_has_one_attempt_by_default() -> None:
    with mock.patch.object(web._OPENER, "open", side_effect=urllib.error.URLError("timeout")) as opened:
        with pytest.raises(urllib.error.URLError):
            web.post_json("https://hooks.example/x", {"text": "t"})
    assert opened.call_count == 1
