"""Threaded HTTP listener that closes active sockets before joining handlers."""

from __future__ import annotations

import http.server
import os
import socket
import threading
from contextlib import contextmanager, suppress
from typing import Iterator


class ManagedHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = False

    def __init__(self, *args, **kwargs) -> None:
        self._connections: set[socket.socket] = set()
        self._connections_lock = threading.Lock()
        self._closing = False
        super().__init__(*args, **kwargs)

    def _track(self, connection: socket.socket) -> None:
        with self._connections_lock:
            if self._closing:
                raise ConnectionAbortedError("HTTP listener is closing")
            self._connections.add(connection)

    def _untrack(self, connection: socket.socket) -> None:
        with self._connections_lock:
            self._connections.discard(connection)

    @property
    def closing(self) -> bool:
        with self._connections_lock:
            return self._closing

    @contextmanager
    def track_upstream(self, connection: socket.socket) -> Iterator[None]:
        self._track(connection)
        try:
            yield
        finally:
            self._untrack(connection)

    def process_request(self, request, client_address) -> None:
        self._track(request)
        super().process_request(request, client_address)

    def shutdown_request(self, request) -> None:
        try:
            super().shutdown_request(request)
        finally:
            self._untrack(request)

    def server_close(self) -> None:
        with self._connections_lock:
            self._closing = True
            connections = tuple(self._connections)
        for connection in connections:
            with suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
        super().server_close()
