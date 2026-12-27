"""Outbound network isolation guard (NFR-4, TC-1.4, TC-4.4)."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterator
from contextlib import contextmanager

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class NetworkBlocked(RuntimeError):
    """Raised when sandboxed code attempts a forbidden network connection."""


def _is_localhost(host: object) -> bool:
    if not isinstance(host, str):
        return False
    lower = host.strip().lower()
    if lower in _LOCAL_HOSTS:
        return True
    try:
        return ipaddress.ip_address(lower).is_loopback
    except ValueError:
        return False


@contextmanager
def block_outbound_network(*, allow_localhost: bool = True) -> Iterator[None]:
    """Block socket connections to external hosts (or all hosts if allow_localhost=False)."""
    orig_connect = socket.socket.connect
    orig_create_conn = socket.create_connection

    def _guard_address(address: object) -> None:
        if isinstance(address, tuple) and len(address) >= 1:
            host = address[0]
            if allow_localhost and _is_localhost(host):
                return
            raise NetworkBlocked(f"Outbound network access blocked for address: {address!r}")
        raise NetworkBlocked(f"Outbound network access blocked for address: {address!r}")

    def _patched_connect(self: socket.socket, address: object):
        _guard_address(address)
        return orig_connect(self, address)

    def _patched_create_connection(address: object, *args, **kwargs):
        _guard_address(address)
        return orig_create_conn(address, *args, **kwargs)

    socket.socket.connect = _patched_connect  # type: ignore[method-assign]
    socket.create_connection = _patched_create_connection  # type: ignore[assignment]
    try:
        yield
    finally:
        socket.socket.connect = orig_connect  # type: ignore[method-assign]
        socket.create_connection = orig_create_conn  # type: ignore[assignment]
