"""HTTP requests with the standard library. The bot opens HTTPS URLs only."""

import json
import logging
import time
import urllib.error
import urllib.request
from http.client import HTTPMessage
from typing import IO, Any

log = logging.getLogger(__name__)

USER_AGENT = "tocsin/0.1"
TIMEOUT = 30
MAX_BYTES = 32 * 1024 * 1024
GET_ATTEMPTS = 3
# Seconds before the second attempt. Each later attempt waits this much longer.
RETRY_WAIT = 5
RETRY_STATUS = {429, 500, 502, 503, 504}


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect to a URL that is not HTTPS. urllib alone follows redirects to http: and ftp:."""

    def redirect_request(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str, headers: HTTPMessage, newurl: str
    ) -> urllib.request.Request | None:
        if not newurl.startswith("https://"):
            raise urllib.error.HTTPError(newurl, code, "redirect to a URL that is not HTTPS", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirects)


def _read(request: urllib.request.Request) -> bytes:
    if not request.full_url.startswith("https://"):
        raise ValueError(f"not an HTTPS URL: {request.full_url}")
    with _OPENER.open(request, timeout=TIMEOUT) as response:
        body: bytes = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"response is larger than {MAX_BYTES} bytes: {request.full_url}")
    return body


def _is_temporary(error: OSError) -> bool:
    if isinstance(error, urllib.error.HTTPError):
        return error.code in RETRY_STATUS
    return True


def _read_with_retry(request: urllib.request.Request, attempts: int) -> bytes:
    """Read the response. After a temporary error, wait and try again, to a maximum of `attempts`."""
    for attempt in range(1, attempts):
        try:
            return _read(request)
        except OSError as error:
            if not _is_temporary(error):
                raise
            log.warning("%s failed (%s), attempt %d of %d", request.full_url, error, attempt, attempts)
            time.sleep(RETRY_WAIT * attempt)
    return _read(request)


def get_bytes(url: str, headers: dict[str, str] | None = None, attempts: int = GET_ATTEMPTS) -> bytes:
    """Do a GET request. `headers` do not go to the target of a redirect, so a token stays with its host."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for name, value in (headers or {}).items():
        request.add_unredirected_header(name, value)
    return _read_with_retry(request, attempts)


def get_json(url: str, headers: dict[str, str] | None = None, attempts: int = GET_ATTEMPTS) -> Any:
    return json.loads(get_bytes(url, headers, attempts))


def post_json(url: str, payload: dict[str, Any], attempts: int = 1) -> bytes:
    """Do a POST request with a JSON body.

    The default is one attempt, because a second attempt can post a Slack
    message two times. A query that changes nothing can ask for more attempts.
    """
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
    )
    return _read_with_retry(request, attempts)
