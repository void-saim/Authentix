"""Autouse fixture that fails any test that tries to reach a non-local host.

Import ``block_network`` into a test module (``from backend.tests.netguard import
block_network``) to activate it for that module. Loopback connections stay
allowed so tests can use a local ``http.server``.
"""

from __future__ import annotations

import socket

import pytest

_LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost", "", None}


def _host_of(address: object) -> object:
    return address[0] if isinstance(address, tuple) and address else address


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    """Raise AssertionError on any non-loopback connect or DNS lookup."""
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_getaddrinfo = socket.getaddrinfo

    def guard(address: object) -> None:
        if _host_of(address) not in _LOCAL_HOSTS:
            raise AssertionError(f"real network access attempted: {_host_of(address)!r}")

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            guard(address)
        return real_connect(self, address)

    def connect_ex(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            guard(address)
        return real_connect_ex(self, address)

    def getaddrinfo(host, *args, **kwargs):
        guard((host,))
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    yield
