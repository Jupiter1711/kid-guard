import http.client
import json
import secrets
from unittest.mock import Mock

import pytest

from agent import device, ipc

PATH = "/child/open?code=" + secrets.token_urlsafe(32)


def test_report_uses_device_token_only_on_server(monkeypatch):
    agent = device.Device.__new__(device.Device)
    agent.tokens = {"access_token": "private"}
    agent.server = "http://10.0.2.2:8000/"
    request = Mock(return_value={"path": PATH, "other": "private"})
    monkeypatch.setattr(device, "request", request)
    token = secrets.token_urlsafe()
    with ipc.serve(token, 0, device=agent) as server:
        conn = http.client.HTTPConnection(*server.server_address, timeout=2)
        try:
            conn.request("POST", "/child-view", b"{}", {"Authorization": "Bearer " + token})
            response = conn.getresponse()
            assert response.status == 200
            data = json.loads(response.read())
            assert data == {"server": agent.server, "path": PATH}
            assert ipc.report_url(**data) == "http://10.0.2.2:8000" + PATH
        finally:
            conn.close()
    request.assert_called_once_with(agent.server, "/child-view", {}, "private")


@pytest.mark.parametrize("path", ["//evil.test" + PATH, PATH + "&next=bad", "/admin", None])
def test_report_rejects_unexpected_server_path(path):
    with pytest.raises(ValueError):
        ipc.report_url("https://example.org", path)


@pytest.mark.parametrize("server", ["file:///tmp", "https://user@host", "https://host\\@evil"])
def test_tray_rejects_unsafe_destination(server):
    with pytest.raises(ValueError):
        ipc.report_url(server, PATH)


def test_revoked_device_cannot_request_a_report(monkeypatch):
    agent = device.Device.__new__(device.Device)
    agent.tokens = {"revoked": True}
    request = Mock()
    monkeypatch.setattr(device, "request", request)
    with pytest.raises(device.Unauthorized):
        agent.child_report()
    request.assert_not_called()


def test_expired_token_returns_retryable_ipc_error():
    agent = Mock()
    agent.child_report.side_effect = device.Unauthorized("token_expired")
    token = secrets.token_urlsafe()
    with ipc.serve(token, 0, device=agent) as server:
        conn = http.client.HTTPConnection(*server.server_address, timeout=2)
        try:
            conn.request("POST", "/child-view", b"{}", {"Authorization": "Bearer " + token})
            assert conn.getresponse().status == 503
        finally:
            conn.close()


def test_child_view_consumes_body_before_requesting_code():
    from io import BytesIO

    handler = Mock(path="/child-view", headers={"Content-Length": "2"}, rfile=BytesIO(b"{}"))

    def issue_code():
        assert handler.rfile.tell() == 2
        return PATH

    handler.server.device.child_report.side_effect = issue_code
    ipc.Handler.do_POST(handler)
    handler.server.device.child_report.assert_called_once()
