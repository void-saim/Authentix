"""Tests for backend.services.web_verifier.HttpTransport. No real network."""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
import traceback
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import pytest

from backend.services import web_verifier as wv
from backend.services.web_verifier import HttpTransport, TransportError
from backend.tests.netguard import block_network  # noqa: F401

KEY = "sk-TOPSECRET-123"
HOST = "secret-host.example"
URL = f"https://{HOST}/path?key={KEY}"


class FakeResponse:
    def __init__(self, body: bytes, headers: dict | None = None) -> None:
        self._body = body
        self._pos = 0
        self.headers = headers or {}
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            n = len(self._body)
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class FakeOpener:
    def __init__(self, response=None, error: BaseException | None = None) -> None:
        self.response = response
        self.error = error
        self.requests: list[urllib.request.Request] = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return self.response


def _transport(response=None, error=None) -> tuple[HttpTransport, FakeOpener]:
    opener = FakeOpener(response, error)
    return HttpTransport(opener=opener), opener


def test_ssl_context_is_default_and_verifying():
    with mock.patch.object(ssl, "create_default_context", wraps=ssl.create_default_context) as m:
        transport = HttpTransport()
    m.assert_called_once_with()
    assert transport.ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert transport.ssl_context.check_hostname is True


def test_source_never_weakens_verification():
    text = Path(wv.__file__).read_text(encoding="utf-8")
    assert "CERT_" + "NONE" not in text
    assert "check_hostname = " + "False" not in text
    assert "_create_unverified" not in text


def test_http_url_refused_before_any_io():
    transport, opener = _transport(FakeResponse(b"{}"))
    with mock.patch.object(socket, "create_connection") as conn:
        for url in ("http://example.test/x", "ftp://example.test/", "example.test", ""):
            with pytest.raises(TransportError):
                transport.get_json(url, 1.0)
            with pytest.raises(TransportError):
                transport.post_json(url, {}, 1.0)
    assert opener.requests == []
    conn.assert_not_called()


def test_redirect_is_an_error():
    handler = wv._NoRedirectHandler()
    req = urllib.request.Request("https://example.test/")
    with pytest.raises(TransportError) as info:
        handler.redirect_request(req, None, 302, "Found", {}, "https://elsewhere.test/")
    assert info.value.kind == "http"
    # A 3xx that reaches the caller as HTTPError also maps to "http".
    err = urllib.error.HTTPError(URL, 302, "Found", {}, None)
    transport, _ = _transport(error=err)
    with pytest.raises(TransportError) as info:
        transport.get_json(URL, 1.0)
    assert info.value.kind == "http"


def test_opener_has_no_cookies_and_ignores_proxy_env(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("https_proxy", "http://proxy.invalid:3128")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.invalid:3128")
    real = urllib.request.ProxyHandler
    seen: list = []

    class SpyProxyHandler(real):
        def __init__(self, proxies=None):
            seen.append(proxies)
            super().__init__(proxies)

    with mock.patch.object(urllib.request, "ProxyHandler", SpyProxyHandler):
        opener = HttpTransport()._build_opener()
    assert seen == [{}]
    # An empty ProxyHandler registers no *_open methods, and it replaces the
    # default env-driven one, so no proxy handler is left in the opener.
    assert not [h for h in opener.handlers if isinstance(h, real)]
    assert not any(isinstance(h, urllib.request.HTTPCookieProcessor) for h in opener.handlers)
    assert any(isinstance(h, wv._NoRedirectHandler) for h in opener.handlers)
    assert ("User-Agent", wv.USER_AGENT) in opener.addheaders


def test_body_over_one_mb_rejected_despite_lying_content_length():
    body = b"{" + b" " * (wv.MAX_RESPONSE_BYTES + 10) + b"}"
    response = FakeResponse(body, headers={"Content-Length": "10"})
    transport, _ = _transport(response)
    with pytest.raises(TransportError):
        transport.get_json(URL, 1.0)
    assert response.closed


def test_body_exactly_at_limit_is_accepted():
    payload = b'{"a": "' + b"x" * (wv.MAX_RESPONSE_BYTES - 20) + b'"}'
    assert len(payload) <= wv.MAX_RESPONSE_BYTES
    transport, _ = _transport(FakeResponse(payload))
    assert "a" in transport.get_json(URL, 1.0)


def test_requests_are_plain_get_and_post_with_fixed_user_agent():
    opener = FakeOpener()
    transport = HttpTransport(opener=opener)
    opener.response = FakeResponse(b'{"ok": true}')
    assert transport.get_json(URL, 1.0) == {"ok": True}
    opener.response = FakeResponse(b'{"ok": true}')
    assert transport.post_json(URL, {"a": 1}, 1.0) == {"ok": True}
    get_req, post_req = opener.requests
    assert get_req.get_method() == "GET" and get_req.data is None
    assert post_req.get_method() == "POST"
    assert json.loads(post_req.data) == {"a": 1}
    for req in opener.requests:
        names = {k.lower() for k, _ in req.header_items()}
        assert "cookie" not in names
        assert req.get_header("User-agent") == wv.USER_AGENT


@pytest.mark.parametrize("body", [b"not json", b"\xff\xfe", b"[1, 2]", b'"str"', b""])
def test_bad_json_maps_to_safe_kind(body):
    transport, _ = _transport(FakeResponse(body))
    with pytest.raises(TransportError) as info:
        transport.get_json(URL, 1.0)
    assert info.value.kind == "network"


def test_error_kind_mapping():
    cases = [
        (urllib.error.HTTPError(URL, 500, "boom", {}, None), "http"),
        (TimeoutError(), "timeout"),
        (urllib.error.URLError(TimeoutError()), "timeout"),
        (urllib.error.URLError(ssl.SSLCertVerificationError()), "cert"),
        (urllib.error.URLError(ssl.SSLError()), "cert"),
        (ssl.SSLCertVerificationError(), "cert"),
        (urllib.error.URLError(OSError("down")), "network"),
        (ConnectionResetError(), "network"),
        (http.client.RemoteDisconnected(), "network"),
    ]
    for error, kind in cases:
        transport, _ = _transport(error=error)
        with pytest.raises(TransportError) as info:
            transport.post_json(URL, {}, 1.0)
        assert info.value.kind == kind, error


def test_errors_never_contain_url_host_key_or_body():
    secrets = (KEY, HOST, "/path", "BODYSECRET")
    errors = [
        urllib.error.HTTPError(URL, 403, f"{KEY} {HOST}", {}, None),
        urllib.error.URLError(f"{HOST} {KEY}"),
        urllib.error.URLError(ssl.SSLCertVerificationError(f"{HOST} {KEY}")),
        OSError(f"{HOST} {KEY}"),
        TimeoutError(f"{HOST} {KEY}"),
        ValueError(f"{HOST} {KEY}"),
        http.client.HTTPException(f"{HOST} {KEY}"),
    ]
    attempts = [(None, e) for e in errors] + [(FakeResponse(b"BODYSECRET"), None)]
    for response, error in attempts:
        transport, _ = _transport(response, error)
        for call in (
            lambda: transport.get_json(URL, 1.0),
            lambda: transport.post_json(URL, {"u": URL}, 1.0),
        ):
            with pytest.raises(TransportError) as info:
                call()
            text = "".join(traceback.format_exception(info.value)) + repr(info.value)
            assert info.value.__cause__ is None
            for secret in secrets:
                assert secret not in text


def test_resolve_maps_errors():
    transport = HttpTransport()
    with mock.patch.object(socket, "getaddrinfo", return_value=[]):
        transport.resolve(HOST, 1.0)
    cases = [
        (socket.gaierror(socket.EAI_NONAME, "x"), "dns_nxdomain"),
        (socket.gaierror(socket.EAI_AGAIN, "x"), "network"),
        (TimeoutError(), "timeout"),
        (OSError("x"), "network"),
    ]
    for error, kind in cases:
        with mock.patch.object(socket, "getaddrinfo", side_effect=error):
            with pytest.raises(TransportError) as info:
                transport.resolve(HOST, 1.0)
        assert info.value.kind == kind
        assert HOST not in str(info.value)


def test_resolve_timeout_is_enforced():
    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait(5)
        return []

    transport = HttpTransport()
    with mock.patch.object(socket, "getaddrinfo", side_effect=slow):
        try:
            with pytest.raises(TransportError) as info:
                transport.resolve(HOST, 0.05)
        finally:
            release.set()
    assert info.value.kind == "timeout"


def _tls_transport(wrap_error: BaseException | None):
    transport = HttpTransport()
    context = mock.MagicMock()
    wrapped = mock.MagicMock()
    if wrap_error is not None:
        context.wrap_socket.side_effect = wrap_error
    else:
        context.wrap_socket.return_value = wrapped
    transport.ssl_context = context
    return transport, context


def test_check_tls_handshake_only_with_hostname():
    transport, context = _tls_transport(None)
    raw = mock.MagicMock()
    with mock.patch.object(socket, "create_connection", return_value=raw) as conn:
        transport.check_tls(HOST, 3.0)
    conn.assert_called_once_with((HOST, 443), timeout=3.0)
    context.wrap_socket.assert_called_once()
    assert context.wrap_socket.call_args.kwargs["server_hostname"] == HOST
    raw.__enter__.return_value.sendall.assert_not_called()


def test_check_tls_maps_errors():
    for wrap_error, kind in [
        (ssl.SSLCertVerificationError("bad"), "cert"),
        (ssl.SSLError("handshake"), "cert"),
        (TimeoutError(), "timeout"),
    ]:
        transport, _ = _tls_transport(wrap_error)
        with mock.patch.object(socket, "create_connection", return_value=mock.MagicMock()):
            with pytest.raises(TransportError) as info:
                transport.check_tls(HOST, 3.0)
        assert info.value.kind == kind
        assert HOST not in str(info.value)
    for conn_error, kind in [
        (ConnectionRefusedError(), "network"),
        (OSError("unreachable"), "network"),
        (TimeoutError(), "timeout"),
    ]:
        transport, _ = _tls_transport(None)
        with mock.patch.object(socket, "create_connection", side_effect=conn_error):
            with pytest.raises(TransportError) as info:
                transport.check_tls(HOST, 3.0)
        assert info.value.kind == kind
