import re
from datetime import timedelta
from uuid import uuid4

from server.models import AuditLog, ChildRequest, Command, Event
from tests.conftest import assert_private, bearer, login_as, text_of
from tests.test_heartbeat import beat


def item(kind="extra_time", **fields):
    minutes = 15 if kind == "extra_time" else None
    base = {"id": str(uuid4()), "kind": kind, "minutes": minutes, "reason": "Em làm nốt bài tập"}
    return base | fields


def sync(client, device, *items):
    return client.post(
        "/api/v1/child-requests/sync", json={"requests": items}, headers=bearer(device)
    )


def pending(client):
    return client.get("/api/v1/child-requests?state=pending").json()["requests"]


def decide(client, request_id, **body):
    return client.post(f"/api/v1/child-requests/{request_id}/decision", json=body)


def test_request_approve_and_child_sees_reply(client, db, device):
    ask = item()
    for _ in range(2):
        r = sync(client, device, ask)
        assert r.json() == {"responses": [{"id": ask["id"], "state": "pending", "message": ""}]}
    [row] = pending(client)
    assert (row["reason"], row["minutes"]) == ("Em làm nốt bài tập", 15)

    r = decide(client, row["request_id"], decision="approve", minutes=10)
    assert r.json() == {"request_id": row["request_id"], "state": "approved"}
    reply = sync(client, device, ask).json()["responses"][0]
    assert (reply["state"], reply["message"]) == ("approved", "Bố mẹ cho em thêm 10 phút.")
    [command] = beat(client, device).json()["commands"]
    assert (command["type"], command["value"]) == ("add_minutes", 10)
    assert [e.type for e in db.query(Event).order_by(Event.id)] == [
        "unlock_request",
        "override_granted",
    ]
    assert db.query(AuditLog).filter_by(action="request.approve").one().child_id == row["child_id"]


def test_second_decision_is_refused_and_adds_no_time(client, db, device):
    sync(client, device, item())
    [row] = pending(client)
    assert decide(client, row["request_id"], decision="approve").status_code == 200
    r = decide(client, row["request_id"], decision="approve")
    assert (r.status_code, r.json()["error"]) == (409, "already_decided")
    assert db.query(Command).count() == 1


def test_false_block_keeps_subject_but_no_url(client, db, device):
    sync(
        client,
        device,
        item("false_block", subject="www.khanacademy.org"),
        item("false_block", subject="My.Game.exe"),
        item("false_block", subject="https://example.com/bai?id=1"),
    )
    assert [r["subject"] for r in pending(client)] == [None, "my.game.exe", "khanacademy.org"]
    request_id = pending(client)[-1]["request_id"]
    assert decide(client, request_id, decision="approve", minutes=5).status_code == 422
    assert decide(client, request_id, decision="approve").status_code == 200
    assert db.query(Command).count() == 0


def test_text_is_encrypted_at_rest(client, db, device):
    sync(client, device, item(reason="bí mật của em"))
    row = db.query(ChildRequest).one()
    assert "bí mật" not in row.reason_enc
    assert pending(client)[0]["reason"] == "bí mật của em"
    other = item(reason="lời khác")
    sync(client, device, other)
    copied = db.query(ChildRequest).filter_by(client_id=other["id"]).one()
    copied.reason_enc = row.reason_enc
    db.commit()
    assert pending(client)[0]["reason"] == "(không giải mã được)"


def test_extra_time_expires_at_midnight_but_false_block_stays(client, db, device):
    ask, report = item(), item("false_block")
    sync(client, device, ask, report)
    for row in db.query(ChildRequest):
        row.created_at -= timedelta(days=1)
    db.commit()
    first, second = sync(client, device, ask, report).json()["responses"]
    assert first["state"] == "rejected"
    assert "gửi lại" in first["message"]
    assert second["state"] == "pending"


def test_other_family_cannot_see_or_decide(client, db, device):
    sync(client, device, item())
    [row] = pending(client)
    login_as(client, "b@example.test")
    assert pending(client) == []
    assert decide(client, row["request_id"], decision="approve").status_code == 404
    assert db.query(Command).count() == 0


def test_decision_needs_login_and_csrf(client, device):
    sync(client, device, item())
    [row] = pending(client)
    del client.headers["X-CSRF-Token"]
    assert decide(client, row["request_id"], decision="reject").status_code == 403
    client.cookies.clear()
    assert decide(client, row["request_id"], decision="reject").status_code == 401


def test_invalid_requests(client, device):
    for bad in (
        item(minutes=None),
        item(minutes=241),
        item("false_block", minutes=5),
        item(reason="   "),
        item(reason="a" * 301),
        item(id="khong-phai-uuid"),
    ):
        assert sync(client, device, bad).status_code == 422, bad
    assert sync(client, device, *(item() for _ in range(21))).status_code == 422
    assert decide(client, "req_abc", decision="reject").status_code == 404


def test_list_is_paginated(client, device):
    for _ in range(3):
        sync(client, device, *(item() for _ in range(20)))
    first = client.get("/api/v1/child-requests").json()
    rest = client.get(f"/api/v1/child-requests?before={first['next_before']}").json()
    assert (len(first["requests"]), len(rest["requests"])) == (50, 10)
    assert rest["next_before"] is None
    ids = {r["request_id"] for r in first["requests"] + rest["requests"]}
    assert len(ids) == 60


def test_parent_answers_on_dashboard(client, device):
    sync(client, device, item(reason="Em <b>xin</b> thêm"))
    page = client.get("/").text
    assert "Em &lt;b&gt;xin&lt;/b&gt; thêm" in page
    path = re.search(r'action="(/requests/req_\d+/decision)"', page).group(1)
    form = {"csrf_token": client.headers["X-CSRF-Token"], "decision": "approve", "minutes": "999"}
    assert "từ 1 đến 240" in text_of(client.post(path, data=form))
    form["minutes"] = "20"
    assert "Đã đồng ý" in text_of(client.post(path, data=form))
    assert "đã được trả lời" in text_of(client.post(path, data=form))
    [command] = beat(client, device).json()["commands"]
    assert (command["type"], command["value"]) == ("add_minutes", 20)


def test_dashboard_answer_is_private(client, db, device):
    sync(client, device, item())
    path = f"/requests/{pending(client)[0]['request_id']}/decision"
    assert_private(client, writes=[path], form={"decision": "approve"})
    assert db.query(ChildRequest).one().state == "pending"
