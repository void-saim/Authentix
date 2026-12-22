"""Tests for HttpsFetcher. No real network: a scripted HTTPS handler stands in
for the socket layer, while the real opener and redirect handler run."""

from __future__ import annotations

import email.message
import http.client
import http.server
import io
import socket
import ssl
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from backend.exceptions import UpdateError
from backend.updater import fetcher as fetcher_module
from backend.updater.fetcher import (
    CHUNK_SIZE,
    MAX_BYTES,
    MAX_REDIRECTS,
    TIMEOUT_SECONDS,
    USER_AGENT,
    HttpsFetcher,
)
from backend.tests.netguard import block_network  # noqa: F401  (autouse fixture)

FEED = "https://openphish.com/feed.txt"
GOOD_HOSTS = ("raw.githubusercontent.com", "openphish.com")
RealHTTPS = urllib.request.HTTPSHandler


class FakeResponse:
    """Minimal urllib response object."""

    def __init__(self, url, code=200, headers=None, fp=None):
        self.url = url
        self.code = code
        self.status = code
        self.msg = "Fake"
        self.headers = email.message.Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value
        self.fp = fp if fp is not None else io.BytesIO(b"")

    def info(self):
        return self.headers

    def geturl(self):
        return self.url

    def read(self, *args):
        return self.fp.read(*args)

    def close(self):
        self.fp.close()


class Stream:
    """Body stream that records read sizes and refuses unbounded reads."""

    def __init__(self, total=None):
        self.total = total  # None = endless
        self.served = 0
        self.read_sizes: list[int] = []
        self.closed = False

    def read(self, size=-1):
        self.read_sizes.append(size)
        if size is None or size < 0:
            raise AssertionError("unbounded read")
        if self.total is not None:
            size = min(size, self.total - self.served)
        self.served += size
        return b"x" * size

    def close(self):
        self.closed = True


class Network:
    """Scripted replacement for the HTTPS socket layer."""

    def __init__(self):
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[object] = []
        self.contexts: list[object] = []
        self.script: list[object] = []


@pytest.fixture
def net(monkeypatch):
    network = Network()

    class ScriptedHTTPS(RealHTTPS):
        def __init__(self, debuglevel=None, context=None, check_hostname=None):
            super().__init__(context=context)
            network.contexts.append(context)

        def https_open(self, req):
            network.requests.append(req)
            network.timeouts.append(req.timeout)
            item = network.script.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item(req) if callable(item) else item

    monkeypatch.setattr(urllib.request, "HTTPSHandler", ScriptedHTTPS)
    return network


def redirect(target, code=302):
    return lambda req: FakeResponse(req.full_url, code, {"Location": target}, io.BytesIO(b"r"))


def ok(body=b"", headers=None, stream=None):
    return lambda req: FakeResponse(
        req.full_url, 200, headers, stream if stream is not None else io.BytesIO(body)
    )


def status(code):
    return lambda req: FakeResponse(req.full_url, code, None, io.BytesIO(b"secret body"))


def good_target(i):
    return f"https://{GOOD_HOSTS[i % 2]}/hop{i}"


# -- TLS settings ------------------------------------------------------------
def test_ssl_context_verifies_certificates_and_hostnames():
    f = HttpsFetcher()
    assert f.ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert f.ssl_context.check_hostname is True


def test_fetch_uses_the_verifying_context_unchanged(net):
    f = HttpsFetcher()
    net.script = [ok(b"hello")]
    assert f.fetch_bytes(FEED) == b"hello"
    assert net.contexts[-1] is f.ssl_context
    assert f.ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert f.ssl_context.check_hostname is True


def test_source_never_disables_verification():
    text = Path(fetcher_module.__file__).read_text(encoding="utf-8")
    for forbidden in ("CERT_NONE", "_create_unverified_context", "check_hostname = False"):
        assert forbidden not in text


# -- refusals before any network use -----------------------------------------
class ExplodingOpener:
    def open(self, *args, **kwargs):
        raise AssertionError("network opener must not be used")


@pytest.mark.parametrize(
    "url",
    [
        "http://openphish.com/feed.txt",
        "ftp://openphish.com/feed.txt",
        "file:///etc/passwd",
        "openphish.com/feed.txt",
        "https://evil.example/feed.txt",
        "https://openphish.com@evil.example/feed.txt",
        "https://openphish.com.evil.example/",
        "https:///feed.txt",
        "",
        None,
        123,
    ],
)
def test_bad_initial_urls_refused_before_any_request(url):
    f = HttpsFetcher(opener=ExplodingOpener())
    with pytest.raises(UpdateError):
        f.fetch_bytes(url)


def test_http_refused_message_and_allowlist_message():
    f = HttpsFetcher(opener=ExplodingOpener())
    with pytest.raises(UpdateError, match="https"):
        f.fetch_bytes("http://openphish.com/feed.txt")
    with pytest.raises(UpdateError, match="trusted list"):
        f.fetch_bytes("https://evil.example/feed.txt")


def test_plain_http_to_local_server_is_refused_without_a_request():
    hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        f = HttpsFetcher(allowed_hosts=["127.0.0.1"])
        with pytest.raises(UpdateError):
            f.fetch_bytes(f"http://127.0.0.1:{port}/feed.txt")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    assert hits == []


def test_network_guard_blocks_real_hosts():
    with pytest.raises(AssertionError):
        socket.getaddrinfo("openphish.com", 443)


# -- HTTPS / allowlist at every hop (Validates 12.4) --------------------------
BAD_TARGETS = [
    "http://openphish.com/feed.txt",
    "https://evil.example/feed.txt",
    "https://openphish.com@evil.example/",
    "https://openphish.com.evil.example/",
    "https://evilopenphish.com/",
    "https://raw.githubusercontent.com.evil.example/",
    "https://evil.example:443/openphish.com",
    "https://openphish.com:443@evil.example:443/",
    "ftp://openphish.com/feed.txt",
    "//evil.example/feed.txt",
]


@pytest.mark.parametrize("bad_hop", [1, 2, 3, 4, 5])
@pytest.mark.parametrize("target", BAD_TARGETS)
def test_bad_redirect_hop_is_rejected_and_not_followed(net, bad_hop, target):
    script = [redirect(good_target(i)) for i in range(1, bad_hop)]
    script.append(redirect(target))
    script.append(ok(b"must never be fetched"))
    net.script = script
    with pytest.raises(UpdateError, match="untrusted"):
        HttpsFetcher().fetch_bytes(FEED)
    assert len(net.requests) == bad_hop
    assert len(net.script) == 1  # the trailing response was never requested
    assert all(r.host in GOOD_HOSTS for r in net.requests)


def test_good_redirect_chain_up_to_the_limit_is_followed(net):
    net.script = [redirect(good_target(i)) for i in range(1, MAX_REDIRECTS + 1)]
    net.script.append(ok(b"done"))
    assert HttpsFetcher().fetch_bytes(FEED) == b"done"
    assert len(net.requests) == MAX_REDIRECTS + 1


def test_more_than_five_redirects_rejected(net):
    net.script = [redirect(good_target(i)) for i in range(1, MAX_REDIRECTS + 2)]
    net.script.append(ok(b"too far"))
    with pytest.raises(UpdateError):
        HttpsFetcher().fetch_bytes(FEED)
    assert len(net.requests) == MAX_REDIRECTS + 1
    assert len(net.script) == 1


def test_redirect_target_host_check_is_case_insensitive(net):
    net.script = [redirect("https://RAW.GitHubUserContent.com/x"), ok(b"fine")]
    assert HttpsFetcher().fetch_bytes(FEED) == b"fine"


# -- download only (Validates 12.2) -------------------------------------------
def test_every_request_is_a_bodyless_get_with_fixed_headers(net):
    net.script = [redirect(good_target(1)), redirect(good_target(2)), ok(b"data")]
    HttpsFetcher().fetch_bytes(FEED + "?q=1")
    assert len(net.requests) == 3
    for req in net.requests:
        assert req.get_method() == "GET"
        assert req.data is None
        assert not req.has_header("Cookie")
        assert not req.has_header("Content-length")
        assert not req.has_header("Content-type")
        names = {k.lower() for k, _ in req.header_items()}
        assert names <= {"user-agent", "host"}
        assert req.get_header("User-agent") == USER_AGENT


def test_user_agent_is_generic():
    assert USER_AGENT == "Authentix-Updater/1.0"


def test_opener_has_no_cookie_handler_and_ignores_proxy_env(net, monkeypatch):
    monkeypatch.setenv("https_proxy", "http://proxy.invalid:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    opener = HttpsFetcher()._build_opener()
    assert not any(isinstance(h, urllib.request.HTTPCookieProcessor) for h in opener.handlers)
    proxies = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert all(h.proxies == {} for h in proxies)  # an empty ProxyHandler registers nothing
    assert not any(hasattr(h, "https_open") and hasattr(h, "proxies") for h in opener.handlers)
    net.script = [ok(b"x")]
    HttpsFetcher().fetch_bytes(FEED)
    assert net.requests[0].host == "openphish.com"


def test_timeout_is_ten_seconds_on_every_hop(net):
    net.script = [redirect(good_target(1)), ok(b"x")]
    HttpsFetcher().fetch_bytes(FEED)
    assert TIMEOUT_SECONDS == 10
    assert net.timeouts == [10, 10]


# -- body size ----------------------------------------------------------------
@pytest.mark.parametrize(
    "headers",
    [None, {"Content-Length": "0"}, {"Content-Length": "10"}, {"Content-Length": "99999999999"},
     {"Content-Length": "-5"}, {"Content-Length": "abc"}],
)
def test_exactly_five_mb_is_accepted_whatever_content_length_says(net, headers):
    stream = Stream(total=MAX_BYTES)
    net.script = [ok(stream=stream, headers=headers)]
    body = HttpsFetcher().fetch_bytes(FEED)
    assert len(body) == MAX_BYTES
    assert stream.closed
    assert all(0 < s <= CHUNK_SIZE for s in stream.read_sizes)


@pytest.mark.parametrize(
    "headers",
    [None, {"Content-Length": "0"}, {"Content-Length": "10"}, {"Content-Length": "-1"}],
)
def test_five_mb_plus_one_is_rejected(net, headers):
    stream = Stream(total=MAX_BYTES + 1)
    net.script = [ok(stream=stream, headers=headers)]
    with pytest.raises(UpdateError, match="too much data"):
        HttpsFetcher().fetch_bytes(FEED)
    assert stream.closed


def test_endless_body_is_never_read_past_the_limit(net):
    stream = Stream(total=None)
    net.script = [ok(stream=stream, headers={"Content-Length": "5"})]
    with pytest.raises(UpdateError):
        HttpsFetcher().fetch_bytes(FEED)
    assert stream.served == MAX_BYTES + 1
    assert all(0 < s <= CHUNK_SIZE for s in stream.read_sizes)


def test_fetch_text_decodes_utf8_with_replacement(net):
    net.script = [ok("café ".encode("utf-8") + b"\xff ok")]
    assert HttpsFetcher().fetch_text(FEED) == "café \ufffd ok"


# -- errors -------------------------------------------------------------------
SECRET_URL = FEED + "?token=SECRET"


@pytest.mark.parametrize(
    "failure",
    [
        ssl.SSLCertVerificationError(1, "CERTIFICATE_VERIFY_FAILED SECRET"),
        urllib.error.URLError(ssl.SSLError("SECRET")),
    ],
)
def test_certificate_failures_report_verification(net, failure):
    net.script = [failure]
    with pytest.raises(UpdateError) as info:
        HttpsFetcher().fetch_bytes(SECRET_URL)
    assert info.value.user_message == "The connection to openphish.com could not be verified."
    assert "SECRET" not in info.value.user_message


@pytest.mark.parametrize(
    "failure",
    [
        urllib.error.URLError(socket.gaierror("SECRET")),
        TimeoutError("SECRET"),
        ConnectionResetError("SECRET"),
        http.client.IncompleteRead(b"SECRET"),
        status(404),
        status(500),
    ],
)
def test_network_failures_report_could_not_reach(net, failure):
    net.script = [failure]
    with pytest.raises(UpdateError) as info:
        HttpsFetcher().fetch_bytes(SECRET_URL)
    assert info.value.user_message == "Could not reach openphish.com."
    assert "SECRET" not in info.value.user_message
