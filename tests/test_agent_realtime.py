import json
import ssl
import threading
from queue import SimpleQueue
from unittest.mock import Mock

import pytest
from websockets.sync.server import serve

from agent import device, realtime, transport
from tests.test_transport import certificate


def test_pinned_socket_receives_command_with_bearer_before_heartbeat(tmp_path, monkeypatch):
    pem, tls = certificate(tmp_path, 1)
    pin = tmp_path / "pin.pem"
    pin.write_bytes(pem)
    monkeypatch.setenv("SSL_CERT_FILE", str(pin))
    monkeypatch.setattr(transport, "CERTIFICATE", pin)
    requests = []
    command = {"id": "cmd_1", "type": "lock_now"}

    def handler(ws):
        requests.append((ws.request.path, ws.request.headers["Authorization"]))
        ws.send(
            json.dumps(
                {"server_time": "2026-12-28T12:00:00Z", "commands": [command], "policy_version": 2}
            )
        )
        ws.close(4409, "replaced")

    with serve(handler, "127.0.0.1", 0, ssl=tls) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        agent = device.Device.__new__(device.Device)
        agent.tokens = {"access_token": "test"}
        agent.cached = True
        agent.inbox = SimpleQueue()
        agent.wake = threading.Event()
        agent.version = 1
        agent.server = f"https://localhost:{server.socket.getsockname()[1]}"
        stop = threading.Event()
        listener = threading.Thread(target=realtime.listen, args=(agent, stop), daemon=True)
        listener.start()
        listener.join(4)
        stop.set()
        assert not listener.is_alive()
        assert agent.inbox.get_nowait()[2] == [command]
        assert agent.wake.is_set()
        pin.write_bytes(certificate(tmp_path, 2)[0])
        with pytest.raises(ssl.SSLCertVerificationError):
            with realtime.command_socket(agent.server, "secret"):
                pytest.fail("Wrong certificate accepted")
        assert requests == [("/api/v1/ws", "Bearer test")]


def test_reconnect_delay_caps_at_thirty_seconds(monkeypatch):
    agent = Mock(tokens={"access_token": "token"}, rejected_token=None, cached=True)
    monkeypatch.setattr(realtime, "command_socket", Mock(side_effect=OSError))
    stop = Mock()
    stop.is_set.return_value = False
    stop.wait.side_effect = [False] * 6 + [True]
    realtime.listen(agent, stop)
    assert [call.args[0] for call in stop.wait.call_args_list] == [1, 2, 4, 8, 16, 30, 30]


@pytest.mark.parametrize("reason", ["token_expired", "revoked", "invalid_token"])
def test_http_worker_handles_socket_auth_failure(reason):
    agent = device.Device.__new__(device.Device)
    agent.tokens = {"access_token": "token"}
    agent.cached = None
    agent.rejected_token = "token"
    agent.rejection = reason
    agent.wake = Mock()
    agent.refresh = Mock()
    agent.store = Mock()
    agent.send = Mock(side_effect=OSError)
    controller = Mock()
    controller.stop.is_set.side_effect = [False, True]
    if reason != "token_expired":
        agent.tokens["child_id"] = 1
    agent.sync(controller)
    if reason == "token_expired":
        agent.refresh.assert_called_once()
    else:
        assert agent.tokens == {"revoked": True, "child_id": 1}
        agent.store.put.assert_called_once_with("device", agent.tokens)


def test_https_default_port_uses_plain_host_header(monkeypatch):
    from unittest.mock import MagicMock

    transport = Mock(host="example.test", port=443, default_port=443)
    monkeypatch.setattr(realtime, "connection", Mock(return_value=transport))
    connector = MagicMock()
    monkeypatch.setattr(realtime, "connect", connector)
    with realtime.command_socket("https://example.test", "token"):
        assert connector.call_args.args[0] == "ws://example.test/api/v1/ws"
        assert connector.call_args.kwargs["sock"] is transport.sock


def test_idle_connection_resets_reconnect_delay(monkeypatch):
    from contextlib import nullcontext

    agent = Mock(tokens={"access_token": "token"}, rejected_token=None, cached=True)
    socket = Mock()
    socket.recv.side_effect = [TimeoutError, OSError]
    monkeypatch.setattr(
        realtime, "command_socket", Mock(side_effect=[OSError, nullcontext(socket)])
    )
    stop = Mock()
    stop.is_set.return_value = False
    stop.wait.side_effect = [False, True]
    realtime.listen(agent, stop)
    assert [call.args[0] for call in stop.wait.call_args_list] == [1, 1]
