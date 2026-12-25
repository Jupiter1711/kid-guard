import http.client
import json
import secrets

from agent.ipc import serve


def test_status_requires_token_and_loopback_host():
    token = secrets.token_urlsafe()
    with serve(token, 0) as server:
        server.status = {"title": "Còn 1 phút"}

        def get(**headers):
            conn = http.client.HTTPConnection(*server.server_address, timeout=2)
            try:
                conn.request("GET", "/status", headers=headers)
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()

        assert get()[0] == 401
        assert get(Authorization="Bearer bad")[0] == 401
        auth = "Bearer " + token
        assert get(Authorization=auth, Origin="https://example.org")[0] == 403
        assert get(Authorization=auth, Host="example.org")[0] == 403
        code, data = get(Authorization=auth)
        assert code == 200 and json.loads(data) == server.status


def test_unauthorized_request_cannot_write_to_queue(tmp_path):
    from agent.cache import Store

    store = Store(tmp_path / "ipc.db")
    with serve(secrets.token_urlsafe(), 0, store) as server:
        conn = http.client.HTTPConnection(*server.server_address, timeout=2)
        try:
            conn.request("POST", "/requests", body=b"{}")
            assert conn.getresponse().status == 401
        finally:
            conn.close()
    assert store.requests() == []
