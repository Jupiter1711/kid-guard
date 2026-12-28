"""5 kịch bản tích hợp: server thật, dashboard thật, agent giả nói chuyện qua mạng.

Chạy để chụp ảnh kết quả: python -m pytest tests/test_integration.py -v -rP
"""

import copy
import json
import time
from uuid import uuid4

import httpx2
import pytest
from cryptography.exceptions import InvalidSignature

from tests.live_system import PARENT_EMAIL, AgentSim, LiveServer, ParentBrowser
from tests.test_rules import rules_form


@pytest.fixture
def server(tmp_path):
    live = LiveServer(tmp_path)
    live.start()
    yield live
    live.stop()


@pytest.fixture
def parent(server):
    return ParentBrowser(server.url)


@pytest.fixture
def agent(server, parent):
    paired = AgentSim(server, parent.new_pairing_code())
    paired.heartbeat()
    return paired


def seconds_until(agent, socket, click, done, limit_sec):
    """Đo từ lúc phụ huynh bấm tới lúc máy của trẻ làm xong và báo lại server."""
    started = time.monotonic()
    click()
    while not done():
        left = limit_sec - (time.monotonic() - started)
        agent.apply(json.loads(socket.recv(timeout=max(0, left))))
    agent.heartbeat()
    return time.monotonic() - started


def test_1_pairing(server, parent):
    code = parent.new_pairing_code()
    agent = AgentSim(server, code)
    assert "PC của An" in parent.read()
    reuse = {"code": code, "device_name": "Máy lạ", "fingerprint": "x" * 32}
    refused = httpx2.post(f"{server.url}/api/v1/enroll", json=reuse)
    assert (refused.status_code, refused.json()["error"]) == (400, "invalid_code")

    agent.heartbeat()
    assert (agent.version, agent.policy["child_id"]) == (1, parent.child_id)

    parent.post(f"/devices/{agent.identity['device_id']}/revoke")
    with pytest.raises(httpx2.HTTPStatusError) as caught:
        agent.heartbeat()
    assert caught.value.response.json()["error"] == "revoked"
    assert agent.version == 1


def test_2_new_rules_reach_the_device_within_60_seconds(parent, agent):
    url = f"/children/{parent.child_id}/rules"
    with agent.listen() as socket:
        agent.apply(json.loads(socket.recv(timeout=5)))
        form = rules_form(parent.http.get(url).text, quota_weekday_min="30")
        seconds = seconds_until(
            agent, socket, lambda: parent.post(url, **form), lambda: agent.version == 2, 60
        )
    print(f"Luật mới: máy áp dụng sau {seconds:.2f} giây (yêu cầu dưới 60 giây)")
    assert seconds < 60
    assert agent.policy["time"]["quota_weekday_min"] == 30

    form = rules_form(parent.http.get(url).text, blocked_domains="example.com")
    parent.post(url, **form)
    assert agent.heartbeat()["next_heartbeat_sec"] <= 60
    assert (agent.version, agent.policy["web"]["blocked_domains"]) == (3, ["example.com"])

    forged = copy.deepcopy(agent.http.get("/policy").json())
    forged["policy"]["time"]["quota_weekday_min"] = 1440
    with pytest.raises(InvalidSignature):
        agent.accept_policy(forged)
    assert agent.policy["time"]["quota_weekday_min"] == 30


def test_3_urgent_commands_arrive_within_5_seconds(parent, agent):
    url = f"/devices/{agent.identity['device_id']}/commands"
    with agent.listen() as socket:
        for kind, done in (
            ("lock_now", lambda: agent.locked),
            ("unlock", lambda: not agent.locked),
            ("add_minutes", lambda: agent.bonus_minutes == 15),
        ):
            seconds = seconds_until(
                agent, socket, lambda kind=kind: parent.post(url, type=kind), done, 5
            )
            print(f"{kind}: máy làm xong sau {seconds:.2f} giây (yêu cầu dưới 5 giây)")
            assert seconds < 5
    assert agent.heartbeat()["commands"] == []
    assert agent.bonus_minutes == 15


def test_4_offline_then_sync_without_double_counting(server, parent, agent):
    parent.post(f"/devices/{agent.identity['device_id']}/commands", type="lock_now")
    server.stop()
    with pytest.raises(httpx2.TransportError):
        agent.heartbeat()
    assert agent.version == 1 and not agent.locked
    agent.record("blocked_app", subject="game.exe", policy_version=1)
    agent.record("app_stop", subject="paint.exe", duration_sec=600, policy_version=1)
    agent.record("clock_changed", value=-10800)

    server.start()
    first, again = agent.send_events(), agent.send_events()
    assert first == again == {"accepted_ids": [e["event_id"] for e in agent.queue], "rejected": []}
    report = parent.read(f"/children/{parent.child_id}/report?range=today")
    assert "Ứng dụng bị chặn 1 lần" in report
    assert "paint.exe 10 phút" in report
    assert "lùi 180 phút" in report
    agent.heartbeat()
    assert agent.locked


def test_5_child_asks_for_more_time(parent, agent):
    reason = "Em làm nốt bài tập"
    ask = {"id": str(uuid4()), "kind": "extra_time", "minutes": 15, "reason": reason}
    assert agent.sync_request(ask)["state"] == "pending"
    dashboard = parent.http.get("/").text
    assert reason in dashboard and "xin thêm 15 phút" in dashboard
    request_id = dashboard.split('action="/requests/')[1].split("/")[0]

    with agent.listen() as socket:
        answer = {"decision": "approve", "minutes": "10", "message": "Xong bài rồi nghỉ nhé"}
        seconds_until(
            agent,
            socket,
            lambda: parent.post(f"/requests/{request_id}/decision", **answer),
            lambda: agent.bonus_minutes == 10,
            5,
        )
    reply = agent.sync_request(ask)
    assert (reply["state"], reply["message"]) == ("approved", "Xong bài rồi nghỉ nhé")

    report, audit = agent.open_child_page()
    assert "Bố mẹ đã cho thêm 10 phút" in report
    assert "Đồng ý yêu cầu của con" in audit
    assert PARENT_EMAIL not in audit
