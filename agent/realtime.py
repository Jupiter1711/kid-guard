"""Receive commands in a dedicated thread. HTTP owns token rotation and ACKs."""

import json
import logging
from contextlib import contextmanager

from websockets.exceptions import ConnectionClosed, WebSocketException
from websockets.sync.client import connect

if __package__:
    from .transport import connection
else:
    from transport import connection


@contextmanager
def command_socket(server, token):
    transport = connection(server)
    try:
        # Complete TLS and verify the pin before handing the socket to the WS framer.
        transport.connect()
        transport.sock.settimeout(None)
        host = f"[{transport.host}]" if ":" in transport.host else transport.host
        authority = host if transport.port == transport.default_port else f"{host}:{transport.port}"
        with connect(
            f"ws://{authority}/api/v1/ws",
            sock=transport.sock,
            proxy=None,
            additional_headers={"Authorization": "Bearer " + token},
            open_timeout=5,
            close_timeout=1,
        ) as socket:
            yield socket
    finally:
        transport.close()


def listen(device, stop):
    delay = 1
    while not stop.is_set():
        token = device.tokens.get("access_token")
        if not token:
            return
        if not device.cached or device.rejected_token == token:
            stop.wait(1)
            continue
        try:
            with command_socket(device.server, token) as socket:
                while not stop.is_set() and not device.tokens.get("revoked"):
                    try:
                        message = socket.recv(timeout=1)
                    except TimeoutError:
                        delay = 1
                        continue
                    payload = json.loads(message)
                    if not isinstance(payload, dict):
                        raise ValueError("Expected heartbeat payload")
                    if stop.is_set() or device.tokens.get("revoked"):
                        return
                    device.receive(payload)
                    if payload.get("policy_version") != device.version:
                        device.wake.set()
                    delay = 1
        except ConnectionClosed as exc:
            if exc.rcvd and exc.rcvd.code == 4409:
                return
            if exc.rcvd and exc.rcvd.code == 4401:
                device.rejection = exc.rcvd.reason
                device.rejected_token = token
                device.wake.set()
                continue
        except (OSError, WebSocketException, ValueError, TypeError, KeyError) as exc:
            logging.warning("Command socket unavailable: %s", type(exc).__name__)
        if stop.wait(delay):
            return
        delay = min(30, delay * 2)
