"""Fake WebTransport for tests: records every call, returns scripted outcomes."""

from __future__ import annotations

from backend.services.web_verifier import TransportError


class FakeTransport:
    """Records calls as ``(method, target, payload)`` tuples.

    Each outcome is a dict (returned), an Exception instance (raised) or None
    (returned as ``{}`` for JSON calls, ``None`` for resolve/check_tls).
    """

    def __init__(self, post=None, get=None, resolve=None, tls=None) -> None:
        self.calls: list[tuple[str, str, object]] = []
        self._post = post
        self._get = get
        self._resolve = resolve
        self._tls = tls

    @staticmethod
    def _play(outcome, default):
        if isinstance(outcome, BaseException):
            raise outcome
        return default if outcome is None else outcome

    def post_json(self, url: str, body: dict, timeout: float) -> dict:
        self.calls.append(("post_json", url, body))
        return self._play(self._post, {})

    def get_json(self, url: str, timeout: float) -> dict:
        self.calls.append(("get_json", url, None))
        return self._play(self._get, {})

    def resolve(self, host: str, timeout: float) -> None:
        self.calls.append(("resolve", host, None))
        self._play(self._resolve, None)

    def check_tls(self, host: str, timeout: float) -> None:
        self.calls.append(("check_tls", host, None))
        self._play(self._tls, None)


def fail(kind: str = "network") -> TransportError:
    return TransportError(kind)
